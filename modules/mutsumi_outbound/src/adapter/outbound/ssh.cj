package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/ssh.go：共享一条 SSH 连接，按需打开 direct-tcpip 通道。
// 当前认证：password（private-key 待补）；kex curve25519-sha256；cipher aes-gcm。

import std.collection.ArrayList
import std.convert.*
import std.fs
import std.sync.{AtomicOptionReference, Mutex}

import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_contract.constant
import mutsumi_proto.transport.ssh as ssht

public class SshOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["username"]
    public var UserName: String = ""
    @Tag["password,omitempty"]
    public var Password: String = ""
    @Tag["private-key,omitempty"]
    public var PrivateKey: String = ""
    @Tag["private-key-passphrase,omitempty"]
    public var PrivateKeyPassphrase: String = ""
    @Tag["host-key,omitempty"]
    public var HostKey: ArrayList<String> = ArrayList<String>()
    @Tag["host-key-algorithms,omitempty"]
    public var HostKeyAlgorithms: ArrayList<String> = ArrayList<String>()

    public init() {
    }
}

public class Ssh <: Base {
    private let option: SshOption
    private let dialerV: constant.Dialer
    private let sessMux: Mutex = Mutex()
    // #170（红线① / 挂账 #106 同族形状）：会话指针放无锁原子槽，sessMux 只剩"装指针 / 摘指针"这一小段。
    private let session: AtomicOptionReference<ssht.SshSession> = AtomicOptionReference<ssht.SshSession>()
    // 批 194（挂账 #176 补牙 C 档，工单 stage/SSH-197.md §9b）：None=生产路径，Some 只由测试注入假会话；
    // 判定逻辑（早退复用 / swapIn 装不上者锁外关 / dropSession 后重建）三格逐字不变。
    public var sessionFactory: Option<(net.Conn, String, String) -> (Option<ssht.SshSession>, Option<Exception>)> = None
    var key: Option<ssht.Ed25519Key> = None
    var hostKeys: Array<Array<Byte>> = Array<Array<Byte>>(0, repeat: Array<Byte>(0, repeat: 0))
    var algList: Array<String> = Array<String>(0, repeat: "")

    init(baseOpt: BaseOption, option: SshOption, dOpts: Array<dialer.DialOption>) {
        super(baseOpt)
        this.option = option
        this.dialerV = option.Basic.NewDialer(dOpts)
    }

    // sessMux 只护"装指针 / 摘指针"这一小段纯内存操作（#170，红线① / 挂账 #106 同族形状）：
    // 原先它横跨 DialContext + SSH 握手，于是"首个连接在建会话"会把随后所有连接全挂在两次网络
    // 往返上——和 tunnel.cj 的 matchRules 是同一个问题，只是这里在出站适配器里。
    // 代价是冷启动并发首建可能各自拨一条：装不上去的那条自己关掉，绝不留悬垂会话。
    private func ensureSession(ctx: context.Context): (Option<ssht.SshSession>, Option<Exception>) {
        if (let Some(s) <- session.load()) {
            if (!s.IsClosed()) {
                return (Some(s), None)
            }
        }
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addrV)
        } catch (e: Exception) {
            return (None, Some(Exception("${addrV} connect error: ${e.message}")))
        }
        var keyPub: Option<Array<Byte>> = None<Array<Byte>>
        var keySeed: Option<Array<Byte>> = None<Array<Byte>>
        if (let Some(k) <- key) {
            keyPub = Some(k.pubBlob)
            keySeed = Some(k.seed)
        }
        let (sOpt, e) = match (sessionFactory) {
            case Some(f) => f(c, option.UserName, option.Password)
            case None => ssht.SshClient.Connect(c, option.UserName, option.Password,
                keyPubBlob: keyPub, keySeed: keySeed, hostKeys: this.hostKeys,
                hostKeyAlgs: this.algList)
        }
        if (e.isSome()) {
            return (None, e)
        }
        let fresh = sOpt.getOrThrow()
        var winner: Option<ssht.SshSession> = sOpt
        var loser: Option<ssht.SshSession> = None<ssht.SshSession>
        sessMux.lock()
        try {
            var swapIn = true
            if (let Some(s0) <- session.load()) {
                if (!s0.IsClosed()) {
                    winner = Some(s0)
                    loser = Some(fresh)
                    swapIn = false
                }
            }
            if (swapIn) {
                session.store(sOpt)
            }
        } finally {
            sessMux.unlock()
        }
        // 冗余那条必须在锁外关：Close() 里有 conn 写，抱着 sessMux 关就又回到持锁跨网络。
        if (let Some(lc) <- loser) {
            lc.Close()
        }
        return (winner, None<Exception>)
    }

    private func dropSession(): Unit {
        var old: Option<ssht.SshSession> = None<ssht.SshSession>
        sessMux.lock()
        try {
            old = session.load()
            session.store(None<ssht.SshSession>)
        } finally {
            sessMux.unlock()
        }
        // 摘指针与关连接也分两段：Close() 要往 conn 上写 disconnect 报文，同样不许跨网络持锁。
        if (let Some(s) <- old) {
            s.Close()
        }
    }

    private func dialOnce(ctx: context.Context, target: String): (Option<net.Conn>, Option<Exception>) {
        let (sOpt, se) = ensureSession(ctx)
        if (se.isSome()) { return (None, se) }
        let s = sOpt.getOrThrow()
        let hp = try {
            net.SplitHostPort(target)
        } catch (e: Exception) {
            return (None, Some(Exception("ssh: invalid target ${target}")))
        }
        let portOpt = Int64.tryParse(hp.Port)
        if (portOpt.isNone()) {
            return (None, Some(Exception("ssh: invalid target port ${target}")))
        }
        let (chOpt, ce) = s.OpenDirectTcpip(hp.Host, portOpt.getOrThrow())
        if (ce.isSome()) {
            return (None, ce)
        }
        let ch = chOpt.getOrThrow()
        return (Some(ch), None<Exception>)
    }

    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let target = metadata.RemoteAddress()
        let (c1, e1) = dialOnce(ctx, target)
        if (e1.isNone()) {
            return NewConn(c1.getOrThrow(), this)
        }
        // 连接可能已被服务端关闭：丢弃后重试一次。
        dropSession()
        let (c2, e2) = dialOnce(ctx, target)
        if (e2.isSome()) {
            throw Exception("${addrV} ssh dial ${target} error: ${e2.getOrThrow().message}")
        }
        return NewConn(c2.getOrThrow(), this)
    }

    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }

    public func Close(): Unit {
        dropSession()
    }
}

public func NewSsh(option: SshOption): (Ssh, Option<Exception>) {
    if (option.Server == "" || option.Port <= 0 || option.Port > 0xffff) {
        let bad = BaseOption()
        bad.Name = option.Name
        return (Ssh(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0))),
            Some(Exception("ssh ${option.Name} requires a valid server and port")))
    }
    var keyOpt: Option<ssht.Ed25519Key> = None
    if (option.PrivateKey != "") {
        var pem = option.PrivateKey
        if (!pem.contains("PRIVATE KEY")) {
            let path = constant.Path.Resolve(pem)
            pem = try {
                String.fromUtf8(fs.File.readFrom(path))
            } catch (e: Exception) {
                return (Ssh(BaseOption(), option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0))),
                    Some(Exception("ssh: read private key ${path} failed: ${e.message}")))
            }
        }
        let (kOpt, kerr) = ssht.ParseOpenSSHEd25519(pem)
        if (kerr.isSome()) {
            let bad = BaseOption()
            bad.Name = option.Name
            return (Ssh(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0))), kerr)
        }
        keyOpt = kOpt
    }
    if (keyOpt.isNone() && option.Password == "") {
        let bad = BaseOption()
        bad.Name = option.Name
        return (Ssh(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0))),
            Some(Exception("ssh: password or private-key is required")))
    }
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.Ssh
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = false
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    let dOpts = Base(opt).DialOptions()
    let client = Ssh(opt, option, dOpts)
    client.key = keyOpt
    let hkeys = ArrayList<Array<Byte>>()
    for (line in option.HostKey) {
        let parts = line.split(" ")
        var b64 = ""
        for (p in parts) {
            if (p.startsWith("AAAA") || p.startsWith("AAAAB")) {
                b64 = p
                break
            }
        }
        if (b64 == "") {
            return (client, Some(Exception("ssh: invalid host-key entry")))
        }
        try {
            hkeys.add(StdEncoding.decode(b64))
        } catch (e: Exception) {
            return (client, Some(Exception("ssh: invalid host-key base64")))
        }
    }
    client.hostKeys = hkeys.toArray()
    client.algList = option.HostKeyAlgorithms.toArray()
    return (client, None)
}
package mutsumi_inbound.listener.trojan

// 对齐 mihomo listener/trojan/server.go + packet.go（批 36：trojan 入站 + TLS 网关）。
//
// 实现要点：
//   - 认证：SHA224(password) 56 字节 key hex → username 映射（trojan.Key）
//   - TLS 网关：Certificate/PrivateKey 非空 → 每连接 tls.Server 握手
//     （上游 tls.NewListener 包装等价；批 32 mutsumi_core.component.tls）
//   - 无证书且未 AllowInsecure → 构造期拒绝（对照上游 security modes 校验）
//   - 命令：CommandTCP（tunnel.HandleTCPConn）/ CommandUDP（trojan.PacketConn
//     + WaitReadFrom 循环 + CustomAddr SNAT 键）
//
// 差异（[-]）：
//   - ech/restls/jls/ws-path/grpc/mux(smux)/
//     client-auth(mTLS)/ntp 均未移植，对应配置分支省略；
//     shadow-tls 自批 154-G 起接线（listener 层包装，见 listener/shadowtls）
//   - 上游 HandleConn 经 sing.ListenerHandler（MuxOption 消费）→ 本实现直接
//     tunnel.HandleTCPConn/HandleUDPPacket

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.utils
import mutsumi_core.component.http2
import mutsumi_core.component.resolver
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.reality as reality
import mutsumi_inbound.listener.shadowtls as stlsListener
import mutsumi_log.log
import mutsumi_proto.transport.gun
import mutsumi_proto.transport.shadowsocks
import mutsumi_proto.transport.smux
import mutsumi_proto.transport.socks5
import mutsumi_proto.transport.trojan

// Listener：trojan 入站监听器（对照 Go trojan.Listener，MultiAddrListener 简化）。
public class Listener {
    let mux: Mutex
    var closed: Bool = false
    let config: LC.TrojanServer
    let listeners: ArrayList<net.Listener>
    // key hex（SHA224(password) 56B）→ username
    let keys: HashMap<String, String>
    // TLS 网关配置（Certificate/PrivateKey 非空时 Some）
    let tlsConfig: Option<tls.TLSConfig>
    // trojan-go shadowsocks 二次加密（ss-option）
    let ssCipher: Option<shadowsocks.Cipher>
    let wsPath: String

    init(config!: LC.TrojanServer, keys!: HashMap<String, String>,
        tlsConfig!: Option<tls.TLSConfig>, ssCipher!: Option<shadowsocks.Cipher>) {
        this.mux = Mutex()
        this.config = config
        this.listeners = ArrayList<net.Listener>()
        this.keys = keys
        this.tlsConfig = tlsConfig
        this.ssCipher = ssCipher
        this.wsPath = config.WsPath
    }

    // Close 关闭全部监听（对照 Go Close；错误仅记日志）。
    public func Close(): Unit {
        mux.lock()
        this.closed = true
        mux.unlock()
        for (lis in this.listeners) {
            try {
                lis.Close()
            } catch (e: Exception) {
                log.Debugln("trojan listener close error: ${e.message}")
            }
        }
    }

    // AddressList 监听地址列表。
    public func AddressList(): Array<net.Addr> {
        let out = ArrayList<net.Addr>()
        for (lis in this.listeners) {
            out.add(lis.Addr())
        }
        return out.toArray()
    }

    // Config 配置序列化（对照 Go l.config.String()；JSON 简化为规范串）。
    public func Config(): String {
        let users = ArrayList<String>()
        for (u in this.config.Users) {
            users.add("${u.Username}:${u.Password}")
        }
        return "trojan{listen=${this.config.Listen},users=[${String.join(users.toArray(), delimiter: ",")}],allow-insecure=${this.config.AllowInsecure}}"
    }
}

// New 对照 Go trojan.New：构建 key 表 + TLS 配置 + 逐地址监听。
public func New(config: LC.TrojanServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    let keys = HashMap<String, String>()
    for (user in config.Users) {
        keys.add(utils.HexEncode(trojan.Key(user.Password)), user.Username)
    }

    // TLS 网关：证书 + 私钥（PEM 文本）
    var tlsConfig: Option<tls.TLSConfig> = None
    if (config.Certificate != "" && config.PrivateKey != "") {
        let cfg = tls.TLSConfig()
        cfg.CertificatePem = config.Certificate
        cfg.KeyPem = config.PrivateKey
        if (config.GrpcServiceName != "") {
            cfg.NextProtos.add("h2")
        }
        tlsConfig = Some(cfg)
    }
    // SSOption：trojan-go shadowsocks 二次加密（对照上游 PickCipher）
    var ssCipher: Option<shadowsocks.Cipher> = None
    if (config.SSOption.Enabled) {
        if (config.SSOption.Password == "") {
            return (None, Some(Exception("empty password")))
        }
        var method = config.SSOption.Method
        if (method == "") {
            method = "AES-128-GCM"
        }
        let (ciph, cerr) = shadowsocks.PickCipher(method, Array<Byte>(0, repeat: 0),
            config.SSOption.Password)
        if (cerr.isSome()) {
            return (None, cerr)
        }
        ssCipher = Some(ciph)
    }
    // 安全模式互斥（对照 trojan/server.go:123-140：顺序 certificate, reality,
    // shadow-tls, res-tls, jls；res-tls/jls [-] 未移植）
    let securityModes = ArrayList<String>()
    if (tlsConfig.isSome()) {
        securityModes.add("certificate")
    }
    if (config.Reality.Enabled()) {
        securityModes.add("reality")
    }
    if (config.ShadowTLS.Enable) {
        securityModes.add("shadow-tls")
    }
    if (securityModes.size > 1) {
        return (None, Some(Exception("security modes are mutually exclusive: " +
            String.join(securityModes.toArray(), delimiter: ", "))))
    }
    // REALITY 网关（批 150-E4，对照上游 trojan.New）
    var realityBuilder: Option<reality.Builder> = None
    if (config.Reality.Enabled()) {
        let (b, berr) = reality.Build(tunnel, config.Reality.Dest, config.Reality.PrivateKey,
            config.Reality.ShortId.toArray(), config.Reality.ServerNames.toArray(),
            config.Reality.MaxTimeDifference, config.Reality.Proxy,
            config.Reality.LimitFallbackUpload, config.Reality.LimitFallbackDownload)
        match (berr) {
            case Some(e) =>
                return (None, Some(e))
            case None =>
                realityBuilder = b
        }
    }
    // shadow-tls Builder（对照 trojan/server.go:146-150：中继模型，不需要证书）
    var shadowBuilder: Option<stlsListener.Builder> = None
    if (config.ShadowTLS.Enable) {
        let (b, berr) = stlsListener.New(config.ShadowTLS, tunnel)
        if (berr.isSome()) {
            return (None, berr)
        }
        shadowBuilder = b
    }
    // 安全模式校验（对照上游）：无任何安全配置且未显式放行 → 拒绝
    if (tlsConfig.isNone() && realityBuilder.isNone() && shadowBuilder.isNone() &&
        !config.AllowInsecure && ssCipher.isNone()) {
        return (None, Some(Exception(
            "disallow using Trojan without any certificates/shadow-tls/res-tls/jls/reality/ss/allow-insecure config")))
    }

    var adds = additions
    if (adds.size == 0) {
        adds = [inbound.WithInName("DEFAULT-TROJAN"), inbound.WithSpecialRules("")]
    }
    let finalAdds = adds

    let sl = Listener(config: config, keys: keys, tlsConfig: tlsConfig, ssCipher: ssCipher)
    let tlsFinal = tlsConfig

    for (addr in config.Listen.split(",")) {
        let raw: net.Listener
        try {
            raw = lc.Listen(context.Background(), "tcp", addr)
        } catch (e: Exception) {
            sl.Close()
            return (None, Some(e))
        }
        // 对照 trojan/server.go:205-214：shadow-tls 包在最外层，其次 reality
        // （证书 TLS 升级在本仓 HandleConn 内联，与上游 tls.NewListener 等价）
        let l: net.Listener = match (shadowBuilder) {
            case Some(sb) =>
                sb.NewListener(raw)
            case None =>
                match (realityBuilder) {
                    case Some(rb) =>
                        rb.NewListener(raw)
                    case None =>
                        raw
                }
        }
        sl.listeners.add(l)

        spawn {
            while (true) {
                let conn: net.Conn
                try {
                    conn = l.Accept()
                } catch (e: Exception) {
                    if (sl.closed) {
                        break
                    }
                    continue
                }
                spawn {
                    if (sl.config.GrpcServiceName != "") {
                        serveGrpcConn(sl, conn, tunnel, tlsFinal, finalAdds)
                    } else {
                        HandleConn(sl, conn, tunnel, tlsFinal, finalAdds)
                    }
                }
            }
        }
    }
    return (Some(sl), None)
}

// HandleConn 对照 Go Listener.HandleConn：TLS 网关 + key 认证 + CRLF + handleConn。
public func HandleConn(l: Listener, conn0: net.Conn, tunnel: constant.Tunnel,
    tlsConfig: Option<tls.TLSConfig>, additions: Array<inbound.Addition>): Unit {
    var conn = conn0
    // TLS 网关（上游 tls.NewListener 包装的等价内联实现）
    match (tlsConfig) {
        case Some(cfg) =>
            let (sOpt, serr) = tls.Server(conn, cfg)
            match (sOpt) {
                case Some(s) =>
                    conn = s
                case None =>
                    conn.Close()
                    return
            }
        case None =>
            ()
    }

    if (l.wsPath != "") {
        let (wcOpt, status, werr) = net.AcceptWebsocket(conn, l.wsPath)
        match (wcOpt) {
            case Some(wc) =>
                conn = wc
            case None =>
                // 上游 4ffa6eea：拒绝走 http.Error 形态（400 "Bad Request" / mux 404），
                // 且所有校验都排在写 101 之前。
                net.WriteWebsocketError(conn, status, werr)
                conn.Close()
                return
        }
    }

    handleAuthenticated(l, conn, tunnel, additions)
}

// handleAuthenticated：传输层就绪后的 56B key 认证 + CRLF + 命令分发
// （grpc 路径在 gun 帧解码后直接复用）。
func handleAuthenticated(l: Listener, connIn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): Unit {
    // ss-option：传输层就绪后先套 shadowsocks（对照上游 HandleConn 首行）
    var conn = connIn
    if (let Some(ciph) <- l.ssCipher) {
        conn = ciph.StreamConn(conn)
    }
    // 56 字节 key 认证
    let keyBuf = Array<Byte>(trojan.KeyLength, repeat: 0)
    let (_, kerr) = io.ReadFull(conn, keyBuf, 0, trojan.KeyLength)
    if (kerr.isSome()) {
        conn.Close()
        return
    }
    let userOpt = l.keys.get(utils.HexEncode(keyBuf))
    if (userOpt.isNone()) {
        conn.Close()
        return
    }
    let user = userOpt.getOrThrow()

    // CRLF
    let crlf = Array<Byte>(2, repeat: 0)
    let (_, cerr) = io.ReadFull(conn, crlf, 0, 2)
    if (cerr.isSome()) {
        conn.Close()
        return
    }

    handleConn(l, conn, tunnel, user, additions)
}

// handleConn 对照 Go Listener.handleConn：命令分发（TCP/UDP；Mux [-]）。
func handleConn(l: Listener, conn: net.Conn, tunnel: constant.Tunnel,
    user: String, additions: Array<inbound.Addition>): Unit {
    // 命令字节
    let cmdBuf = Array<Byte>(1, repeat: 0)
    let (_, rerr) = io.ReadFull(conn, cmdBuf, 0, 1)
    if (rerr.isSome()) {
        conn.Close()
        return
    }
    let command = cmdBuf[0]
    if (command != trojan.CommandTCP && command != trojan.CommandUDP && command != trojan.CommandMux) {
        conn.Close()
        return
    }

    // 目标地址
    let (targetOpt, aerr) = socks5.ReadAddr(conn)
    if (aerr.isSome() || targetOpt.isNone()) {
        conn.Close()
        return
    }
    let target = targetOpt.getOrThrow()

    // CRLF
    let crlf = Array<Byte>(2, repeat: 0)
    let (_, cerr) = io.ReadFull(conn, crlf, 0, 2)
    if (cerr.isSome()) {
        conn.Close()
        return
    }

    let adds = ArrayList<inbound.Addition>(additions)
    adds.add(inbound.WithInUser(user))
    let finalAdds = adds.toArray()

    if (command == trojan.CommandTCP && smux.IsMagicAddr(target)) {
        // sing-mux MagicDestination
        smux.ServeConn(conn, tunnel, constant.Type.TROJAN, finalAdds)
        return
    }

    if (command == trojan.CommandTCP) {
        let (c, metadata) = inbound.NewSocket(target, conn, constant.Type.TROJAN, finalAdds)
        tunnel.HandleTCPConn(c, metadata)
        return
    }
    if (command == trojan.CommandUDP) {
        let pc = trojan.NewPacketConn(conn)
        let remoteAddr = conn.RemoteAddr()
        let connID = utils.NewUUIDV4().toString() // 新 SNAT 键
        while (true) {
            let result = pc.WaitReadFrom()
            if (result.Err.isSome()) {
                break
            }
            let targetOpt2 = socks5.ParseAddrToSocksAddr(result.Addr)
            if (targetOpt2.isNone()) {
                result.Put()
                continue
            }
            let cPacket = Packet(pc: pc, rAddr: net.NewCustomAddr(constant.Type.TROJAN.toString(), connID, remoteAddr),
                payload: result.Data)
            let (_, metadata) = inbound.NewPacket(targetOpt2.getOrThrow(), cPacket,
                constant.Type.TROJAN, finalAdds)
            tunnel.HandleUDPPacket(cPacket, metadata)
        }
        return
    }
    // CommandMux [-]（smux 未移植）
    conn.Close()
}

// serveGrpcConn：TLS(可选) → HTTP/2 服务端 → 每 stream gun 帧 → trojan 认证。
// h2c（无证书 + allow-insecure）供 Go gun 客户端 tls:false 使用；TLS 场景
// 本机 tls.Server 未实现 ALPN select 回调（Go TLS 客户端会校验 h2 [-]）。
func serveGrpcConn(l: Listener, conn0: net.Conn, tunnel: constant.Tunnel,
    tlsConfig: Option<tls.TLSConfig>, additions: Array<inbound.Addition>): Unit {
    var conn = conn0
    match (tlsConfig) {
        case Some(cfg) =>
            let (sOpt, _) = tls.Server(conn, cfg)
            match (sOpt) {
                case Some(s) =>
                    conn = s
                case None =>
                    conn.Close()
                    return
            }
        case None =>
            ()
    }
    let service = l.config.GrpcServiceName
    let (_, serr) = http2.NewH2Server(conn, { path: String, st: net.Conn =>
        handleGrpcStream(l, st, path, service, tunnel, additions)
    })
    if (serr.isSome()) {
        try {
            conn.Close()
        } catch (_: Exception) {
        }
    }
}

// handleGrpcStream：路径匹配 gun service → gun 帧解码 → trojan 认证/分发。
func handleGrpcStream(l: Listener, st: net.Conn, path: String, service: String,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): Unit {
    var name = service
    if (name == "") {
        name = "GunService"
    }
    if (path != gun.ServiceNameToPath(name)) {
        st.Close()
        return
    }
    let g = gun.GunConn(st)
    handleAuthenticated(l, g, tunnel, additions)
}

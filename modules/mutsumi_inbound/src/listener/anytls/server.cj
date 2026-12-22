package mutsumi_inbound.listener.anytls

// 对照 mihomo listener/anytls/server.go（子集）：
// TLS 网关 → [sha256(password) 32B][paddingLen BE16][padding] → 用户认证 →
// anytls 服务端 session，新流读目标地址 → SYNACK → tunnel。
// 差异：[-] restls/jls/ECH/client-auth；allow-insecure 之外自批 154-G 起
// shadow-tls 接线（listener 层包装，见 listener/shadowtls）；
// 服务端 padding 方案固定为 config 或默认。

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.crypto.SHA256
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.shadowtls as stlsListener
import mutsumi_log.log
import mutsumi_proto.transport.anytls as anytls
import mutsumi_proto.transport.socks5
import mutsumi_proto.transport.uot
import mutsumi_base.common.utils

public class Listener {
    let mux: Mutex
    var closed: Bool = false
    let config: LC.AnyTLSServer
    let listeners: ArrayList<net.Listener>
    let userMap: HashMap<String, String>
    let paddingRaw: String

    init(config: LC.AnyTLSServer, userMap: HashMap<String, String>, paddingRaw: String) {
        this.mux = Mutex()
        this.config = config
        this.listeners = ArrayList<net.Listener>()
        this.userMap = userMap
        this.paddingRaw = paddingRaw
    }

    public func Close(): Unit {
        mux.lock()
        closed = true
        mux.unlock()
        for (l in listeners) {
            try {
                l.Close()
            } catch (_: Exception) {
                ()
            }
        }
    }

    public func AddressList(): Array<net.Addr> {
        let out = ArrayList<net.Addr>()
        for (l in listeners) {
            out.add(l.Addr())
        }
        return out.toArray()
    }

    public func Config(): String {
        return "anytls{listen=${config.Listen},users=${userMap.size},insecure=${config.AllowInsecure}}"
    }
}

func sha256Hex(s: String): String {
    let h = SHA256()
    h.write(s.toArray())
    return utils.HexEncode(h.finish())
}

// New：用户表 + TLS 配置 + 监听。
public func New(config: LC.AnyTLSServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    if (config.Users.size == 0) {
        return (None, Some(Exception("anytls: missing users")))
    }
    let userMap = HashMap<String, String>()
    for (u in config.Users.keys()) {
        userMap.add(sha256Hex(config.Users.get(u).getOrThrow()), u)
    }
    var tlsConfig: Option<tls.TLSConfig> = None
    if (config.Certificate != "" && config.PrivateKey != "") {
        let cfg = tls.TLSConfig()
        cfg.CertificatePem = config.Certificate
        cfg.KeyPem = config.PrivateKey
        tlsConfig = Some(cfg)
    }
    // 安全模式互斥（对照 anytls/server.go:102-113：顺序 certificate,
    // shadow-tls, res-tls, jls；res-tls/jls [-] 未移植）
    let securityModes = ArrayList<String>()
    if (tlsConfig.isSome()) {
        securityModes.add("certificate")
    }
    if (config.ShadowTLS.Enable) {
        securityModes.add("shadow-tls")
    }
    if (securityModes.size > 1) {
        return (None, Some(Exception("security modes are mutually exclusive: " +
            String.join(securityModes.toArray(), delimiter: ", "))))
    }
    // shadow-tls Builder（对照 anytls/server.go:114-119：中继模型，不需要证书）
    var shadowBuilder: Option<stlsListener.Builder> = None
    if (config.ShadowTLS.Enable) {
        let (b, berr) = stlsListener.New(config.ShadowTLS, tunnel)
        if (berr.isSome()) {
            return (None, berr)
        }
        shadowBuilder = b
    }
    if (tlsConfig.isNone() && shadowBuilder.isNone() && !config.AllowInsecure) {
        return (None, Some(Exception(
            "disallow using AnyTLS without certificates/shadow-tls/res-tls/jls/allow-insecure config")))
    }

    var adds = additions
    if (adds.size == 0) {
        adds = [inbound.WithInName("DEFAULT-ANYTLS"), inbound.WithSpecialRules("")]
    }
    let finalAdds = adds
    let paddingRaw = if (config.PaddingScheme != "") {
        config.PaddingScheme
    } else {
        anytls.DefaultPaddingScheme()
    }
    let sl = Listener(config, userMap, paddingRaw)
    let tlsFinal = tlsConfig

    for (addr in config.Listen.split(",")) {
        var l: net.Listener = try {
            lc.Listen(context.Background(), "tcp", addr)
        } catch (e: Exception) {
            sl.Close()
            return (None, Some(e))
        }
        // 对照 anytls/server.go:154-157：shadow-tls 包在监听器链最外层
        // （证书 TLS 升级在 HandleConn 内联，与上游 tls.NewListener 等价）
        match (shadowBuilder) {
            case Some(sb) =>
                l = sb.NewListener(l)
            case None =>
                ()
        }
        sl.listeners.add(l)
        // spawn 的 lambda 不能捕获可变变量（对照 shadowsocks/server.cj 的 acceptL）
        let acceptL = l
        spawn {
            while (true) {
                let conn: net.Conn
                try {
                    conn = acceptL.Accept()
                } catch (e: Exception) {
                    if (sl.closed) {
                        break
                    }
                    continue
                }
                spawn {
                    HandleConn(sl, conn, tunnel, tlsFinal, finalAdds)
                }
            }
        }
    }
    if (sl.listeners.size == 0) {
        return (None, Some(Exception("anytls: empty listen address")))
    }
    return (Some(sl), None)
}

// readAddressBytes：从流读 socks5 addrport（atyp + addr + port）。
func readAddressBytes(conn: net.Conn): (Array<Byte>, Option<Exception>) {
    let atyp = Array<Byte>(1, repeat: 0)
    let (_, e0) = io.ReadFull(conn, atyp, 0, 1)
    if (e0.isSome()) {
        return (atyp, e0)
    }
    var restLen: Int64 = 0
    if (atyp[0] == socks5.AtypIPv4) {
        restLen = 4 + 2
    } else if (atyp[0] == socks5.AtypIPv6) {
        restLen = 16 + 2
    } else if (atyp[0] == socks5.AtypDomainName) {
        let lb = Array<Byte>(1, repeat: 0)
        let (_, le) = io.ReadFull(conn, lb, 0, 1)
        if (le.isSome()) {
            return (atyp, le)
        }
        restLen = Int64(lb[0]) + 2
        let rest = Array<Byte>(restLen, repeat: 0)
        let (_, re) = io.ReadFull(conn, rest, 0, restLen)
        if (re.isSome()) {
            return (atyp, re)
        }
        let out = Array<Byte>(2 + restLen, repeat: 0)
        out[0] = atyp[0]
        out[1] = lb[0]
        out[2..out.size] = rest[0..restLen]
        return (out, None)
    } else {
        return (atyp, Some(Exception("anytls: unsupported atyp ${atyp[0]}")))
    }
    let rest = Array<Byte>(restLen, repeat: 0)
    let (_, re) = io.ReadFull(conn, rest, 0, restLen)
    if (re.isSome()) {
        return (atyp, re)
    }
    let out = Array<Byte>(1 + restLen, repeat: 0)
    out[0] = atyp[0]
    out[1..out.size] = rest[0..restLen]
    return (out, None)
}

// UOTWriteState：UOT 响应写串行化（多个回包线程共享一个流）。
class UOTWriteState {
    let mux: Mutex = Mutex()
}

// AnyTLSUDPPacket：anytls/UOT 入站 UDP 包。
// connect 模式回包 [len][payload]；非 connect 回包 [addrport][len][payload]。
class AnyTLSUDPPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let stream: net.Conn
    private let ws: UOTWriteState
    private let payload: Array<Byte>
    private let dst: Array<Byte>
    private let isConnect: Bool

    init(stream: net.Conn, ws: UOTWriteState, payload: Array<Byte>, dst: Array<Byte>,
        isConnect: Bool) {
        this.stream = stream
        this.ws = ws
        this.payload = payload
        this.dst = dst
        this.isConnect = isConnect
    }

    public func Data(): Array<Byte> {
        return payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        let _ = addr
        ws.mux.lock()
        try {
            let e = if (this.isConnect) {
                uot.WritePacket(this.stream, b)
            } else {
                uot.WritePacketAddr(this.stream, this.dst, b)
            }
            if (e.isSome()) {
                return (0, e)
            }
            return (b.size, None)
        } finally {
            ws.mux.unlock()
        }
    }

    public func LocalAddr(): net.Addr {
        return stream.RemoteAddr()
    }

    public func InAddr(): net.Addr {
        return stream.RemoteAddr()
    }

    public func Drop(): Unit {
    }
}

// handleUOTStream：UOT 包循环（connect / 逐包地址两种模式，sing uot v2 语义）。
func handleUOTStream(st: anytls.Stream, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>, user: String): Unit {
    let (isConnect, targetBytes, re) = uot.ReadRequest(st)
    if (re.isSome()) {
        st.Close()
        return
    }
    let _ = st.HandshakeSuccess()
    let adds = ArrayList<inbound.Addition>(additions)
    if (user != "") {
        adds.add(inbound.WithInUser(user))
    }
    let finalAdds = adds.toArray()
    let ws = UOTWriteState()
    while (true) {
        var payload: Array<Byte>
        var dstBytes: Array<Byte> = targetBytes
        if (isConnect) {
            let (p, pe) = uot.ReadPacket(st)
            if (pe.isSome()) {
                break
            }
            payload = p
        } else {
            let (p, d, pe) = uot.ReadPacketAddr(st)
            if (pe.isSome()) {
                break
            }
            payload = p
            dstBytes = d
        }
        let pkt = AnyTLSUDPPacket(st, ws, payload, dstBytes, isConnect)
        let (p, metadata) = inbound.NewPacket(socks5.Addr(dstBytes), pkt,
            constant.Type.ANYTLS, finalAdds)
        tunnel.HandleUDPPacket(p, metadata)
    }
    st.Close()
}

// HandleConn：TLS 网关 + 密码头认证 + session 服务。
func HandleConn(l: Listener, conn0: net.Conn, tunnel: constant.Tunnel,
    tlsConfig: Option<tls.TLSConfig>, additions: Array<inbound.Addition>): Unit {
    var conn = conn0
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
    // [sha256(password) 32B][paddingLen BE16][padding]
    let head = Array<Byte>(32, repeat: 0)
    let (_, he) = io.ReadFull(conn, head, 0, 32)
    if (he.isSome()) {
        conn.Close()
        return
    }
    let key = utils.HexEncode(head)
    var user = ""
    if (let Some(u) <- l.userMap.get(key)) {
        user = u
    } else {
        conn.Close()
        return
    }
    let plb = Array<Byte>(2, repeat: 0)
    let (_, pe) = io.ReadFull(conn, plb, 0, 2)
    if (pe.isSome()) {
        conn.Close()
        return
    }
    let padLen = Int64(plb[0]) << 8 | Int64(plb[1])
    if (padLen > 0) {
        let pad = Array<Byte>(padLen, repeat: 0)
        let (_, pde) = io.ReadFull(conn, pad, 0, padLen)
        if (pde.isSome()) {
            conn.Close()
            return
        }
    }
    let userFinal = user
    let adds = additions
    let sess = anytls.NewServerSessionRaw(conn, l.paddingRaw.toArray(), { st =>
        let (addrBytes, ae) = readAddressBytes(st)
        if (ae.isSome()) {
            st.Close()
            return
        }
        if (uot.IsMagicAddr(addrBytes)) {
            handleUOTStream(st, tunnel, adds, userFinal)
            return
        }
        let _ = st.HandshakeSuccess()
        let adds2 = ArrayList<inbound.Addition>(adds)
        if (userFinal != "") {
            adds2.add(inbound.WithInUser(userFinal))
        }
        let (c2, metadata) = inbound.NewSocket(socks5.Addr(addrBytes), st,
            constant.Type.ANYTLS, adds2.toArray())
        tunnel.HandleTCPConn(c2, metadata)
    })
    sess.Run()
    sess.Close()
    conn.Close()
}
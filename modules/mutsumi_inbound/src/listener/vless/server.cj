package mutsumi_inbound.listener.vless

// 对齐 mihomo listener/sing_vless/{server.go,service.go}（批 37：vless 入站）。
//
// 实现要点（对照上游）：
//   - 请求帧：[Ver=0][UUID 16B][addonsLen][addons proto][cmd][port BE16][atyp][addr]
//     （port 先于 atyp/addr——vmess.AddressSerializer 序；atyp 1=IPv4/2=Domain/3=IPv6）
//   - 认证：UUID 16B → hex → username 映射（utils.UUIDMap）
//   - flow 校验：requestFlow != userFlow 且 requestFlow != "" → 拒（上游语义）；
//     XRV vision 连接期拒（TLS 层 padding 未移植 [-]）
//   - 响应头：请求解析完成后统一预写 [Ver 0x00, 0x00]（TCP/UDP/XUDP 全覆盖，
//     对齐 sing-vless serverConn/serverPacketConn 首写语义）
//   - UDP 帧：[BE16 len][payload]（目标固定为请求头 destination，帧内不带地址）
//   - TLS 网关：Certificate/PrivateKey 非空 → 每连接 tls.Server 握手（批 32）
//   - 无证书且未 AllowInsecure → 构造期拒绝（上游 security modes 校验）
//
// 差异（[-]）：
//   - sing ListenerHandler 层不移植——TCP/UDP 直接派发 tunnel.HandleTCPConn/
//     HandleUDPPacket（trojan 批 36 同构）
//   - XRV vision/encryption(decryption)/ech/restls/jls/
//     ws/grpc/xhttp/mux(smux)/client-auth(mTLS)/ntp 均未移植
//   - REALITY 自批 150-E4 接线（见 listener/reality），与 certificate 互斥
//   - shadow-tls 自批 154-G 接线（listener 层包装，见 listener/shadowtls）
//   - 上游 E.Handler NewError 日志钩子省略（错误直接关连接 + Debugln）

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.utils
import mutsumi_core.component.http2
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.reality as reality
import mutsumi_inbound.listener.shadowtls as stlsListener
import mutsumi_log.log
import mutsumi_proto.transport.gun
import mutsumi_proto.transport.smux
import mutsumi_proto.transport.socks5
import mutsumi_proto.transport.vless

// Listener：vless 入站监听器（对照 Go sing_vless.Listener）。
public class Listener {
    let mux: Mutex
    var closed: Bool = false
    let config: LC.VlessServer
    let listeners: ArrayList<net.Listener>
    // uuid hex（16B）→ username
    let userHex: HashMap<String, String>
    // username → flow
    let userFlow: HashMap<String, String>
    // TLS 网关配置（Certificate/PrivateKey 非空时 Some）
    let tlsConfig: Option<tls.TLSConfig>
    let wsPath: String

    init(config!: LC.VlessServer, userHex!: HashMap<String, String>,
        userFlow!: HashMap<String, String>, tlsConfig!: Option<tls.TLSConfig>) {
        this.mux = Mutex()
        this.config = config
        this.listeners = ArrayList<net.Listener>()
        this.userHex = userHex
        this.userFlow = userFlow
        this.tlsConfig = tlsConfig
        this.wsPath = config.WsPath
    }

    // Close 关闭全部监听（错误仅记日志）。
    public func Close(): Unit {
        mux.lock()
        this.closed = true
        mux.unlock()
        for (lis in this.listeners) {
            try {
                lis.Close()
            } catch (e: Exception) {
                log.Debugln("vless listener close error: ${e.message}")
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
            users.add("${u.Username}:${u.UUID}")
        }
        return "vless{listen=${this.config.Listen},users=[${String.join(users.toArray(), delimiter: ",")}],allow-insecure=${this.config.AllowInsecure}}"
    }
}

// New 对照 Go sing_vless.New：构建用户表 + TLS 配置 + 逐地址监听。
public func New(config: LC.VlessServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    let userHex = HashMap<String, String>()
    let userFlow = HashMap<String, String>()
    for (user in config.Users) {
        let uuid = utils.UUIDMap(user.UUID)
        userHex.add(utils.HexEncode(uuid.bytes), user.Username)
        userFlow.add(user.Username, user.Flow)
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
    // 安全模式互斥（对照 sing_vless/server.go:124-146：顺序 certificate,
    // reality, shadow-tls, res-tls, jls；res-tls/jls [-] 未移植）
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
    // REALITY 网关（批 150-E4）：
    //   - 启用后由 listener 包装完成 TLS+REALITY 升级，HandleConn 不再做 tls.Server；
    //   - 非我方流量在 realityServer 内部已双向直传给 dest， listener 直接丢弃。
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
    // shadow-tls Builder（对照 sing_vless/server.go:152-157：中继模型，不需要证书）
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
        !config.AllowInsecure) {
        return (None, Some(Exception(
            "disallow using Vless without any certificates/shadow-tls/res-tls/jls/reality/decryption/allow-insecure config")))
    }

    var adds = additions
    if (adds.size == 0) {
        adds = [inbound.WithInName("DEFAULT-VLESS"), inbound.WithSpecialRules("")]
    }
    let finalAdds = adds

    let sl = Listener(config: config, userHex: userHex, userFlow: userFlow, tlsConfig: tlsConfig)
    let tlsFinal = tlsConfig

    for (addr in config.Listen.split(",")) {
        let raw: net.Listener
        try {
            raw = lc.Listen(context.Background(), "tcp", addr)
        } catch (e: Exception) {
            sl.Close()
            return (None, Some(e))
        }
        // 对照 sing_vless/server.go:265-272：shadow-tls 包在最外层，其次 reality
        // （证书 TLS 升级在 HandleConn 内联，与上游 tls.NewListener 等价）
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

// HandleConn 对照 Go Listener.HandleConn：TLS 网关 + NewConnection 派发。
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

    let (_, err) = NewConnection(l, conn, tunnel, additions)
    if (err.isSome()) {
        conn.Close()
    }
}

// NewConnection 对照 Go Service.NewConnection：请求帧解析 + 命令分发。
public func NewConnection(l: Listener, conn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Bool, Option<Exception>) {
    // 1 字节协议版本
    let verBuf = Array<Byte>(1, repeat: 0)
    let (_, verr) = io.ReadFull(conn, verBuf, 0, 1)
    if (verr.isSome()) {
        return (false, verr)
    }
    if (verBuf[0] != vless.VERSION) {
        return (false, Some(Exception("unknown version: ${verBuf[0]}")))
    }

    // 16 字节 UUID 认证
    let uuidBuf = Array<Byte>(16, repeat: 0)
    let (_, uerr) = io.ReadFull(conn, uuidBuf, 0, 16)
    if (uerr.isSome()) {
        return (false, uerr)
    }
    let userOpt = l.userHex.get(utils.HexEncode(uuidBuf))
    if (userOpt.isNone()) {
        return (false, Some(Exception("unknown UUID: ${utils.UUID(uuidBuf).toString()}")))
    }
    let user = userOpt.getOrThrow()

    // addons（proto3 wire，批 29 ReadAddons 复用）
    let alenBuf = Array<Byte>(1, repeat: 0)
    let (_, aerr) = io.ReadFull(conn, alenBuf, 0, 1)
    if (aerr.isSome()) {
        return (false, aerr)
    }
    let addonsLen = Int64(alenBuf[0])
    var requestFlow = ""
    if (addonsLen > 0) {
        let addonsBytes = Array<Byte>(addonsLen, repeat: 0)
        let (_, derr) = io.ReadFull(conn, addonsBytes, 0, addonsLen)
        if (derr.isSome()) {
            return (false, derr)
        }
        let (addons, perr) = vless.ReadAddons(addonsBytes)
        if (perr.isSome()) {
            return (false, perr)
        }
        requestFlow = addons.Flow
    }

    // 1 字节命令
    let cmdBuf = Array<Byte>(1, repeat: 0)
    let (_, cerr) = io.ReadFull(conn, cmdBuf, 0, 1)
    if (cerr.isSome()) {
        return (false, cerr)
    }
    let command = cmdBuf[0]

    // 目标地址（Mux 无地址段）
    var targetOpt: Option<socks5.Addr> = None
    if (command != vless.COMMAND_MUX) {
        let (tOpt, rerr) = readVlessAddr(conn)
        if (rerr.isSome()) {
            return (false, rerr)
        }
        targetOpt = tOpt
        if (tOpt.isNone()) {
            return (false, Some(Exception("read addr error")))
        }
    }

    // flow 校验（对照上游：requestFlow != userFlow 且 requestFlow != "" → 拒）
    let userFlow = l.userFlow.get(user)
    if (userFlow.isSome()) {
        let uf = userFlow.getOrThrow()
        if (requestFlow != uf && requestFlow != "") {
            return (false, Some(Exception("flow mismatch: expected ${flowName(uf)}, but got ${flowName(requestFlow)}")))
        }
    }
    // flow 分派：仅支持空 flow（XRV vision 依赖 TLS 层 padding [-]）
    if (requestFlow != "") {
        if (requestFlow == vless.XRV) {
            return (false, Some(Exception("vless xtls-rprx-vision (vision) is not supported [-]")))
        }
        return (false, Some(Exception("unknown flow: ${requestFlow}")))
    }

    let adds = ArrayList<inbound.Addition>(additions)
    adds.add(inbound.WithInUser(user))
    let finalAdds = adds.toArray()

    // 响应头：所有命令首包前均回 [Ver 0x00, 0x00]
    // （sing-vless serverConn/serverPacketConn 语义；客户端首读统一消费）
    let respHdr = Array<Byte>(2, repeat: 0)
    let (_, hdrErr) = conn.Write(respHdr, 0, 2)
    if (hdrErr.isSome()) {
        return (false, hdrErr)
    }

    // sing-mux MagicDestination：在 vless 流上承载 mux 会话
    if (command == vless.COMMAND_TCP && targetAddrIsMagic(targetOpt)) {
        smux.ServeConn(conn, tunnel, constant.Type.VLESS, finalAdds)
        return (true, None)
    }

    // COMMAND_MUX：XUDP 会话帧（无请求目标地址段）
    if (command == vless.COMMAND_MUX) {
        let (_, err) = handleXUDPConn(l, conn, tunnel, finalAdds)
        return (true, err)
    }

    let target = targetOpt.getOrThrow()

    if (command == vless.COMMAND_TCP) {
        let serverConn = VlessServerConn(inner: conn)
        let (c, metadata) = inbound.NewSocket(target, serverConn, constant.Type.VLESS, finalAdds)
        tunnel.HandleTCPConn(c, metadata)
        return (true, None)
    }
    if (command == vless.COMMAND_UDP) {
        // 上游：requestFlow == XRV 不支持 UDP（此处 requestFlow 恒 ""，天然满足）
        if (isPacketAddrTarget(target)) {
            let (_, err) = handlePacketAddrConn(l, conn, tunnel, finalAdds)
            return (true, err)
        }
        let (_, err) = handleUDPConn(l, conn, tunnel, target, finalAdds)
        return (true, err)
    }
    // 其它 MUX [-]
    return (false, Some(Exception("vless mux inbound is not supported [-]")))
}

// targetAddrIsMagic：可选目标是否为 smux magic 域名。
func targetAddrIsMagic(t: Option<socks5.Addr>): Bool {
    match (t) {
        case Some(a) =>
            return smux.IsMagicAddr(a)
        case None =>
            return false
    }
}

// flowName 对照上游 flowName：空 → "none"。
func flowName(value: String): String {
    if (value == "") {
        return "none"
    }
    return value
}

// readVlessAddr：vless 目标地址解析（[port BE16][atyp][addr]——vmess 序，
// atyp 1=IPv4/2=Domain/3=IPv6）→ socks5.Addr（socks5 atyp 1/3/4 转换）。
func readVlessAddr(r: io.Reader): (Option<socks5.Addr>, Option<Exception>) {
    let portBuf = Array<Byte>(2, repeat: 0)
    let (_, perr) = io.ReadFull(r, portBuf, 0, 2)
    if (perr.isSome()) {
        return (None, perr)
    }
    let port = (Int64(portBuf[0]) << 8) | Int64(portBuf[1])

    let atypBuf = Array<Byte>(1, repeat: 0)
    let (_, aerr) = io.ReadFull(r, atypBuf, 0, 1)
    if (aerr.isSome()) {
        return (None, aerr)
    }

    let out = ArrayList<Byte>()
    if (atypBuf[0] == vless.ATYP_IPV4) {
        let ip = Array<Byte>(4, repeat: 0)
        let (_, e1) = io.ReadFull(r, ip, 0, 4)
        if (e1.isSome()) {
            return (None, e1)
        }
        out.add(socks5.AtypIPv4)
        for (b in ip) {
            out.add(b)
        }
    } else if (atypBuf[0] == vless.ATYP_DOMAIN_NAME) {
        let lenBuf = Array<Byte>(1, repeat: 0)
        let (_, e1) = io.ReadFull(r, lenBuf, 0, 1)
        if (e1.isSome()) {
            return (None, e1)
        }
        let domain = Array<Byte>(Int64(lenBuf[0]), repeat: 0)
        let (_, e2) = io.ReadFull(r, domain, 0, domain.size)
        if (e2.isSome()) {
            return (None, e2)
        }
        out.add(socks5.AtypDomainName)
        out.add(lenBuf[0])
        for (b in domain) {
            out.add(b)
        }
    } else if (atypBuf[0] == vless.ATYP_IPV6) {
        let ip = Array<Byte>(16, repeat: 0)
        let (_, e1) = io.ReadFull(r, ip, 0, 16)
        if (e1.isSome()) {
            return (None, e1)
        }
        out.add(socks5.AtypIPv6)
        for (b in ip) {
            out.add(b)
        }
    } else {
        return (None, Some(Exception("unknown atyp: ${atypBuf[0]}")))
    }
    out.add(UInt8((port >> 8) & 0xFF))
    out.add(UInt8(port & 0xFF))
    return (Some(socks5.Addr(out.toArray())), None)
}

// ===== packetaddr 入站（magic 目标 + 每包 [atyp][IP][port]） =====

func isPacketAddrTarget(target: socks5.Addr): Bool {
    let b = target.B
    if (b.size < 2 || b[0] != 3) {
        return false
    }
    let n = Int64(b[1])
    if (b.size < 2 + n) {
        return false
    }
    return String.fromUtf8(b[2..(2 + n)]) == vless.SeqPacketMagicAddress
}

class PacketAddrPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let conn: net.Conn
    private let writeMu: Mutex
    private let rAddr: net.Addr
    private let inAddr: net.Addr
    private let target: net.UDPAddr
    private let payload: Array<Byte>

    init(conn: net.Conn, writeMu: Mutex, rAddr: net.Addr, inAddr: net.Addr,
        target: net.UDPAddr, payload: Array<Byte>) {
        this.conn = conn
        this.writeMu = writeMu
        this.rAddr = rAddr
        this.inAddr = inAddr
        this.target = target
        this.payload = payload
    }

    public func Data(): Array<Byte> {
        return payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        var src = target
        if (let Some(ua) <- (addr as net.UDPAddr)) {
            src = ua
        }
        let (ser, serr) = vless.SerializePacket(src, b, 0, b.size)
        if (serr.isSome()) {
            return (0, serr)
        }
        let out = Array<Byte>(2 + ser.size, repeat: 0)
        out[0] = UInt8((UInt32(ser.size) >> 8) & 0xff)
        out[1] = UInt8(UInt32(ser.size) & 0xff)
        out[2..out.size] = ser[0..ser.size]
        writeMu.lock()
        try {
            let (_, err) = conn.Write(out, 0, out.size)
            if (err.isSome()) {
                return (0, err)
            }
            return (b.size, None)
        } finally {
            writeMu.unlock()
        }
    }

    public func LocalAddr(): net.Addr {
        return rAddr
    }

    public func InAddr(): net.Addr {
        return inAddr
    }

    public func Drop(): Unit {
    }
}

func handlePacketAddrConn(l: Listener, conn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Bool, Option<Exception>) {
    let writeMu = Mutex()
    let inAddr = conn.LocalAddr()
    let snatAddr = net.NewCustomAddr(constant.Type.VLESS.toString(),
        utils.NewUUIDV4().toString(), conn.RemoteAddr())
    while (true) {
        let lb = Array<Byte>(2, repeat: 0)
        let (_, le) = io.ReadFull(conn, lb, 0, 2)
        if (le.isSome()) {
            break
        }
        let plen = Int64(lb[0]) << 8 | Int64(lb[1])
        if (plen == 0) {
            continue
        }
        let pktBytes = Array<Byte>(plen, repeat: 0)
        let (_, pe) = io.ReadFull(conn, pktBytes, 0, plen)
        if (pe.isSome()) {
            break
        }
        let (uaddr, poff, derr) = vless.DeserializePacket(pktBytes, 0)
        if (derr.isSome()) {
            continue
        }
        if (poff >= pktBytes.size) {
            continue
        }
        let payload = Array<Byte>(pktBytes.size - poff, repeat: 0)
        payload[0..payload.size] = pktBytes[poff..pktBytes.size]
        var target: Array<Byte>
        if (uaddr.IP.Is4()) {
            target = xuSocksTarget(1, uaddr.IP.AsSlice(), uaddr.Port)
        } else {
            target = xuSocksTarget(4, uaddr.IP.As16(), uaddr.Port)
        }
        let pkt = PacketAddrPacket(conn, writeMu, snatAddr, inAddr, uaddr, payload)
        let (_, metadata) = inbound.NewPacket(socks5.Addr(target), pkt,
            constant.Type.VLESS, additions)
        tunnel.HandleUDPPacket(pkt, metadata)
    }
    return (true, None)
}

// ===== XUDP 入站（COMMAND_MUX；对照 sing-vmess xudp.go/mux.go 服务端） =====
// 帧：[frameLen BE16][sid BE16][status 1][option 1] +（frameLen>4）[network][port2][atyp][addr][gid?]
//      +（option&1）[dataLen BE16][data]；addrport 为 vmess 端口先行。
// 响应：[frameLen=5+addrLen][sid][KEEP][DATA][network=2][port2][atyp][addr][dataLen][data]。

class XUDPSessionState {
    let targets: HashMap<UInt16, Array<Byte>> = HashMap<UInt16, Array<Byte>>()
    let writeMu: Mutex = Mutex()
}

func xuParseAtypLen(atyp: Byte, sect: Array<Byte>, off: Int64): Int64 {
    if (atyp == 1) {
        return 4
    }
    if (atyp == 3) {
        if (off >= sect.size) {
            return -1
        }
        return Int64(sect[off])
    }
    if (atyp == 4) {
        return 16
    }
    return -1
}

// xuParseFrameAddr：sect 从 0 起 [network][port2][atyp][addr...] → socks5 target 字节。
func xuParseFrameAddr(sect: Array<Byte>): (Option<Array<Byte>>, Option<Exception>) {
    if (sect.size < 4) {
        return (None, Some(Exception("xudp: short frame addr")))
    }
    let port = UInt16(Int64(sect[1]) << 8 | Int64(sect[2]))
    let atyp = sect[3]
    let alen = xuParseAtypLen(atyp, sect, 4)
    if (alen < 0 || 4 + alen > sect.size) {
        return (None, Some(Exception("xudp: bad frame addr")))
    }
    let addrBytes = Array<Byte>(alen, repeat: 0)
    addrBytes[0..alen] = sect[4..(4 + alen)]
    // vmess atyp(1/2/3 IPv4/Fqdn/IPv6) → socks5 atyp(1/3/4)
    var sa: Byte = 1
    if (atyp == 2) {
        sa = 3
    } else if (atyp == 3) {
        sa = 4
    }
    return (Some(xuSocksTarget(sa, addrBytes, port)), None)
}

// xuSocksTarget：socks5 addrport 字节（atyp 先行、port 后置）。
func xuSocksTarget(atyp: Byte, addr: Array<Byte>, port: UInt16): Array<Byte> {
    let out = Array<Byte>(1 + addr.size + 2, repeat: 0)
    out[0] = atyp
    out[1..(1 + addr.size)] = addr[0..addr.size]
    let po = 1 + addr.size
    out[po] = UInt8((UInt32(port) >> 8) & 0xff)
    out[po + 1] = UInt8(UInt32(port) & 0xff)
    return out
}

func xuSerializeAddrPort(addr: net.Addr, fallback: Array<Byte>): Array<Byte> {
    if (let Some(ua) <- (addr as net.UDPAddr)) {
        if (ua.IP.IsValid() && ua.IP.Is4()) {
            let out = Array<Byte>(7, repeat: 0)
            out[0] = UInt8((UInt32(ua.Port) >> 8) & 0xff)
            out[1] = UInt8(UInt32(ua.Port) & 0xff)
            out[2] = 1
            out[3..7] = ua.IP.AsSlice()
            return out
        }
        if (ua.IP.IsValid()) {
            let out = Array<Byte>(19, repeat: 0)
            out[0] = UInt8((UInt32(ua.Port) >> 8) & 0xff)
            out[1] = UInt8(UInt32(ua.Port) & 0xff)
            out[2] = 4
            out[3..19] = ua.IP.AsSlice()
            return out
        }
    }
    return fallback
}

// XUDPPacket：服务端 UDP 回包 → XUDP KEEP 数据帧。
class XUDPPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let conn: net.Conn
    private let state: XUDPSessionState
    private let sid: UInt16
    private let target: Array<Byte>
    private let rAddr: net.Addr
    private let inAddr: net.Addr
    private let payload: Array<Byte>

    init(conn: net.Conn, state: XUDPSessionState, sid: UInt16, target: Array<Byte>,
        rAddr: net.Addr, inAddr: net.Addr, payload: Array<Byte>) {
        this.conn = conn
        this.state = state
        this.sid = sid
        this.target = target
        this.rAddr = rAddr
        this.inAddr = inAddr
        this.payload = payload
    }

    public func Data(): Array<Byte> {
        return payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        let ap = xuSerializeAddrPort(addr, target)
        let frameLen = 5 + ap.size
        let out = Array<Byte>(2 + frameLen + 2 + b.size, repeat: 0)
        out[0] = UInt8((UInt32(frameLen) >> 8) & 0xff)
        out[1] = UInt8(UInt32(frameLen) & 0xff)
        out[2] = UInt8((UInt32(sid) >> 8) & 0xff)
        out[3] = UInt8(UInt32(sid) & 0xff)
        out[4] = vless.XUDP_STATUS_KEEP
        out[5] = 1 // option data
        out[6] = vless.XUDP_NETWORK_UDP
        out[7..(7 + ap.size)] = ap[0..ap.size]
        let lo = 7 + ap.size
        out[lo] = UInt8((UInt32(b.size) >> 8) & 0xff)
        out[lo + 1] = UInt8(UInt32(b.size) & 0xff)
        out[(lo + 2)..out.size] = b[0..b.size]
        var oh = ""
        for (i in 0..(if (out.size < 14) { out.size } else { 14 })) {
            oh += "${UInt32(out[i])} "
        }
        state.writeMu.lock()
        try {
            let (_, err) = conn.Write(out, 0, out.size)
            if (err.isSome()) {
                return (0, err)
            }
            return (b.size, None)
        } finally {
            state.writeMu.unlock()
        }
    }

    public func LocalAddr(): net.Addr {
        return rAddr
    }

    public func InAddr(): net.Addr {
        return inAddr
    }

    public func Drop(): Unit {
    }
}

func handleXUDPConn(l: Listener, conn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Bool, Option<Exception>) {
    let state = XUDPSessionState()
    let inAddr = conn.LocalAddr()
    let remoteAddr = conn.RemoteAddr()
    let snatAddr = net.NewCustomAddr(constant.Type.VLESS.toString(),
        utils.NewUUIDV4().toString(), remoteAddr)
    while (true) {
        let h = Array<Byte>(6, repeat: 0)
        let (_, he) = io.ReadFull(conn, h, 0, 6)
        if (he.isSome()) {
            return (true, None)
        }
        let frameLen = Int64(h[0]) << 8 | Int64(h[1])
        let sid = UInt16(Int64(h[2]) << 8 | Int64(h[3]))
        let status = h[4]
        let option = h[5]
        var sect: Array<Byte> = Array<Byte>(0, repeat: 0)
        if (frameLen > 4) {
            sect = Array<Byte>(frameLen - 4, repeat: 0)
            let (_, se) = io.ReadFull(conn, sect, 0, frameLen - 4)
            if (se.isSome()) {
                return (true, None)
            }
        }
        var target: Array<Byte> = Array<Byte>(0, repeat: 0)
        if (frameLen > 4) {
            let (tOpt, terr) = xuParseFrameAddr(sect)
            if (terr.isSome()) {
                return (true, terr)
            }
            target = tOpt.getOrThrow()
        }
        if (status == vless.XUDP_STATUS_NEW || status == vless.XUDP_STATUS_KEEP) {
            if (target.size > 0) {
                state.targets.add(sid, target)
            } else if (let Some(t) <- state.targets.get(sid)) {
                target = t
            }
        }
        if (status == vless.XUDP_STATUS_END) {
            state.targets.remove(sid)
            continue
        }
        if (status == vless.XUDP_STATUS_KEEP_ALIVE) {
            continue
        }
        if ((option & 2) == 2) {
            state.targets.remove(sid)
            continue
        }
        if ((option & 1) != 1) {
            continue
        }
        let lb = Array<Byte>(2, repeat: 0)
        let (_, le) = io.ReadFull(conn, lb, 0, 2)
        if (le.isSome()) {
            return (true, None)
        }
        let dlen = Int64(lb[0]) << 8 | Int64(lb[1])
        if (dlen == 0) {
            continue
        }
        let payload = Array<Byte>(dlen, repeat: 0)
        let (_, pe) = io.ReadFull(conn, payload, 0, dlen)
        if (pe.isSome()) {
            return (true, None)
        }
        if (target.size == 0) {
            continue
        }
        let pkt = XUDPPacket(conn, state, sid, target, snatAddr, inAddr, payload)
        let (_, metadata) = inbound.NewPacket(socks5.Addr(target), pkt,
            constant.Type.VLESS, additions)
        tunnel.HandleUDPPacket(pkt, metadata)
    }
    return (true, None)
}

// handleUDPConn 对照上游 NewPacketConnection：帧循环 + SNAT CustomAddr + HandleUDPPacket。
func handleUDPConn(l: Listener, conn: net.Conn, tunnel: constant.Tunnel,
    target: socks5.Addr, additions: Array<inbound.Addition>): (Bool, Option<Exception>) {
    let connID = utils.NewUUIDV4().toString() // 新 SNAT 键
    let remoteAddr = conn.RemoteAddr()
    let snatAddr = net.NewCustomAddr(constant.Type.VLESS.toString(), connID, remoteAddr)
    let inAddr = conn.LocalAddr()
    let writeMu = Mutex()

    while (true) {
        // [BE16 len][payload] 帧（目标固定为请求头 destination）
        let lenBuf = Array<Byte>(2, repeat: 0)
        let (_, lerr) = io.ReadFull(conn, lenBuf, 0, 2)
        if (lerr.isSome()) {
            break
        }
        let length = (Int64(lenBuf[0]) << 8) | Int64(lenBuf[1])
        if (length > 0) {
            let payload = Array<Byte>(length, repeat: 0)
            let (_, derr) = io.ReadFull(conn, payload, 0, length)
            if (derr.isSome()) {
                break
            }
            let cPacket = Packet(conn: conn, writeMu: writeMu, rAddr: snatAddr,
                inAddr: inAddr, payload: payload)
            let (_, metadata) = inbound.NewPacket(target, cPacket, constant.Type.VLESS, additions)
            tunnel.HandleUDPPacket(cPacket, metadata)
        }
    }
    return (true, None)
}

// serveGrpcConn：TLS(可选) → HTTP/2 服务端 → 每 stream gun 帧 → vless 请求帧。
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

// handleGrpcStream：路径匹配 gun service → gun 帧解码 → vless NewConnection。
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
    let (_, err) = NewConnection(l, g, tunnel, additions)
    if (err.isSome()) {
        log.Debugln("vless grpc: ${err.getOrThrow().message}")
        try {
            g.Close()
        } catch (_: Exception) {
        }
    }
}

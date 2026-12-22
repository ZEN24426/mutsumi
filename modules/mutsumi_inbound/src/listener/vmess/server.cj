package mutsumi_inbound.listener.vmess

// 对齐 mihomo listener/sing_vmess/server.go + sing-vmess service.go（批 38：vmess 入站）。
//
// 实现要点（对照上游 Service.NewConnection，mihomo 传
// ServiceWithDisableHeaderProtection → 读满 100 字节再解析）：
//   - authID 16B：逐用户 AES(kdf(cmdKey, AuthIDEncryptionKey)[:16]) 解密 →
//     BE64(timestamp) + random4 + BE32(crc32)；crc 校验 → 时间窗 ±120s →
//     replay filter（120s，hex 键 + 懒过期清理）
//   - AEAD 头：kdf(cmdKey, [LenKeySalt, authID, nonce8]) 两段 GCM Open
//     （len 18B + payload）；格式与客户端 sealVMessAEADHeader 对偶
//   - 请求体：[Ver][IV16][Key16][respV][opt][pad<<4|sec][0][cmd][addrport][padding][fnv1a32]
//     （fnv 不校验——上游 SkipN；padding 跳过）
//   - option 支持面：仅 ChunkStream(1)；Masking(4)/Padding(8)/AuthLen(16)/
//     ConnectionReuse(2) 拒（需 SHA3-Shake128，common.crypto 无 [-]）
//   - security：AES128GCM(3)/CHACHA20POLY1305(4)/None(5)；
//     Legacy(1)/Auto(2)/Zero(6) 拒（[-]）
//   - 响应：VmessServerConn 惰性 writeResponse（packet.cj）
//   - UDP：读循环（一个解密 chunk = 一个 UDP 包）+ SNAT CustomAddr("Vmess", connID)
//     + HandleUDPPacket；目标固定为请求头 destination
//
// 差异（[-]）：
//   - legacy（非 AEAD）协议与 alterID 全系不移植（alterId>0 仅 Warnln 忽略，
//     AEAD 客户端仍可用主 UUID）
//   - CommandMux 拒（smux 未移植）
//   - ws/grpc/ech/tlsmirror/restls/jls/mekya/mkcp/ntp/
//     client-auth(mTLS) 均未移植；reality 自批 150-E4 接线（见 listener/reality）；
//     shadow-tls 自批 154-G 接线（listener 层包装，见 listener/shadowtls）
//   - vmess 无 trojan/vless 式"无证书拒绝"校验（AEAD 自加密，明文监听合法）

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex
import std.time.DateTime

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.crypto.*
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
import mutsumi_proto.transport.socks5
import mutsumi_proto.transport.gun
import mutsumi_proto.transport.smux
import mutsumi_proto.transport.vmess

// 用户表条目：username → cmdKey + authID 解密块。
struct UserEntry {
    let username: String
    let cmdKey: Array<Byte>
    let block: AES

    init(username: String, cmdKey: Array<Byte>, block: AES) {
        this.username = username
        this.cmdKey = cmdKey
        this.block = block
    }
}

// ReplayFilter：decoded authID（16B）重放过滤器（上游 replay.NewSimple(120s)）。
// hex 键 + 懒过期清理（Check 时清过期项）。
class ReplayFilter {
    private let mu: Mutex
    private let entries: HashMap<String, Int64> // hex(decoded) → expiry unix sec

    init() {
        this.mu = Mutex()
        this.entries = HashMap<String, Int64>()
    }

    // check：首见记录返回 true；重放返回 false。
    func check(id: Array<Byte>, nowSec: Int64): Bool {
        this.mu.lock()
        try {
            let expired = ArrayList<String>()
            for ((k, v) in this.entries) {
                if (v < nowSec) {
                    expired.add(k)
                }
            }
            for (k in expired) {
                this.entries.remove(k)
            }
            let key = utils.HexEncode(id)
            if (this.entries.contains(key)) {
                return false
            }
            this.entries.add(key, nowSec + 120)
            return true
        } finally {
            this.mu.unlock()
        }
    }
}

// Listener：vmess 入站监听器（对照 Go sing_vmess.Listener + Service）。
public class Listener {
    let mux: Mutex
    var closed: Bool = false
    let config: LC.VmessServer
    let listeners: ArrayList<net.Listener>
    // 用户表（username → cmdKey + authID AES 解密块）
    let users: ArrayList<UserEntry>
    let replayFilter: ReplayFilter
    // TLS 网关配置（Certificate/PrivateKey 非空时 Some）
    let tlsConfig: Option<tls.TLSConfig>
    let wsPath: String

    init(config!: LC.VmessServer, users!: ArrayList<UserEntry>, replayFilter!: ReplayFilter,
        tlsConfig!: Option<tls.TLSConfig>) {
        this.mux = Mutex()
        this.config = config
        this.listeners = ArrayList<net.Listener>()
        this.users = users
        this.replayFilter = replayFilter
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
                log.Debugln("vmess listener close error: ${e.message}")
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
        return "vmess{listen=${this.config.Listen},users=[${String.join(users.toArray(), delimiter: ",")}]}"
    }
}

// New 对照 Go sing_vmess.New：构建用户表 + replay filter + TLS 配置 + 逐地址监听。
public func New(config: LC.VmessServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    let users = ArrayList<UserEntry>()
    for (user in config.Users) {
        let id = vmess.newID(utils.UUIDMap(user.UUID))
        let cmdKey = id.CmdKey
        let aesKey = vmess.kdf(cmdKey, [vmess.kdfSaltConstAuthIDEncryptionKey.toArray()])
        let block = AES(vSliceOf(aesKey, 0, 16))
        users.add(UserEntry(user.Username, cmdKey, block))
        if (user.AlterID > 0) {
            log.Warnln("vmess: user ${user.Username} alterID ${user.AlterID} is legacy-only and not supported [-]; AEAD clients keep using the primary UUID")
        }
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

    // 安全模式互斥（对照 sing_vmess/server.go:139-163：顺序 certificate,
    // reality, tlsmirror, shadow-tls, res-tls, jls；tlsmirror/res-tls/jls [-] 未移植；
    // 上游 "ShadowTLS only supports TCP transports"（:164-166）针对 MKCP [-]，本仓不适用）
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
    // REALITY 网关（批 150-E4，对照上游 sing_vmess.New）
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
    // shadow-tls Builder（对照 sing_vmess/server.go:186-191：中继模型，不需要证书；
    // mekya [-] 未移植，上游"先安全包装再 mekya"的次序无对应）
    var shadowBuilder: Option<stlsListener.Builder> = None
    if (config.ShadowTLS.Enable) {
        let (b, berr) = stlsListener.New(config.ShadowTLS, tunnel)
        if (berr.isSome()) {
            return (None, berr)
        }
        shadowBuilder = b
    }

    var adds = additions
    if (adds.size == 0) {
        adds = [inbound.WithInName("DEFAULT-VMESS"), inbound.WithSpecialRules("")]
    }
    let finalAdds = adds

    let sl = Listener(config: config, users: users, replayFilter: ReplayFilter(), tlsConfig: tlsConfig)
    let tlsFinal = tlsConfig

    for (addr in config.Listen.split(",")) {
        let raw: net.Listener
        try {
            raw = lc.Listen(context.Background(), "tcp", addr)
        } catch (e: Exception) {
            sl.Close()
            return (None, Some(e))
        }
        // 对照 sing_vmess/server.go:264-276：shadow-tls 包在最外层，其次 reality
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
                    try {
                        if (sl.config.GrpcServiceName != "") {
                            serveGrpcConn(sl, conn, tunnel, tlsFinal, finalAdds)
                        } else {
                            HandleConn(sl, conn, tunnel, tlsFinal, finalAdds)
                        }
                    } catch (e: Exception) {
                        // spawn 内异常杀整进程——全部消化（坑清单）
                        conn.Close()
                        log.Debugln("vmess handle conn error: ${e.message}")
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
                // 上游 4ffa6eea：拒绝响应是 http.Error 形态（400 "Bad Request" / mux 404），
                // 且所有校验都排在写 101 之前。
                net.WriteWebsocketError(conn, status, werr)
                conn.Close()
                return
        }
    }

    let (_, err) = NewConnection(l, conn, tunnel, additions)
    if (err.isSome()) {
        log.Debugln("vmess handle conn: ${err.getOrThrow().message}")
        conn.Close()
    }
}

// NewConnection 对照 Go Service.NewConnection（AEAD 路径）：
// authID 解密 → 时间窗/replay → AEAD 头两段 Open → 请求体解析 → 命令分派。
public func NewConnection(l: Listener, conn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Bool, Option<Exception>) {
    // 读满 100 字节（disableHeaderProtect=true → minHeaderLen = aeadMinHeaderLen = 100）
    let head = Array<Byte>(100, repeat: 0)
    let (_, herr) = io.ReadFull(conn, head, 0, 100)
    if (herr.isSome()) {
        return (false, Some(Exception("vmess: short header: ${herr.getOrThrow().message}")))
    }
    let nowSec = DateTime.now().toUnixTimeStamp().toSeconds()

    // authID：逐用户 AES 解密 → crc32 校验 → 时间窗 ±120s → replay filter
    //（timestamp 解析须在 crc 校验后：错误用户乱码 BE64 直接转 Int64 会溢出）
    let authID = vSliceOf(head, 0, 16)
    let nowU = UInt64(nowSec)
    var found = false
    var username = ""
    var cmdKey: Array<Byte> = Array<Byte>(0, repeat: 0)
    for (user in l.users) {
        let decoded = Array<Byte>(16, repeat: 0)
        user.block.decryptBlock(authID, decoded)
        let checksum = (UInt32(decoded[12]) << 24) | (UInt32(decoded[13]) << 16) |
            (UInt32(decoded[14]) << 8) | UInt32(decoded[15])
        if (crc32IEEE(vSliceOf(decoded, 0, 12)) != checksum) {
            continue
        }
        let tsU = (UInt64(decoded[0]) << 56) | (UInt64(decoded[1]) << 48) |
            (UInt64(decoded[2]) << 40) | (UInt64(decoded[3]) << 32) |
            (UInt64(decoded[4]) << 24) | (UInt64(decoded[5]) << 16) |
            (UInt64(decoded[6]) << 8) | UInt64(decoded[7])
        // 时间窗 ±120s（UInt64 安全比较：tsU > now+120 先判，逆向加法不溢出）
        if (tsU > nowU + 120 || tsU + 120 < nowU) {
            return (false, Some(Exception("vmess: bad timestamp")))
        }
        if (!l.replayFilter.check(decoded, nowSec)) {
            return (false, Some(Exception("vmess: replayed request")))
        }
        found = true
        username = user.username
        cmdKey = user.cmdKey
        break
    }
    if (!found) {
        return (false, Some(Exception("vmess: bad request")))
    }

    // AEAD 头两段：len 18B（AAD=authID）→ headerLength；payload（AAD=authID）
    let connectionNonce = vSliceOf(head, 34, 42)
    let lenKey = vSliceOf(vmess.kdf(cmdKey,
        [vmess.kdfSaltConstVMessHeaderPayloadLengthAEADKey.toArray(), authID, connectionNonce]), 0, 16)
    let lenNonce = vSliceOf(vmess.kdf(cmdKey,
        [vmess.kdfSaltConstVMessHeaderPayloadLengthAEADIV.toArray(), authID, connectionNonce]), 0, 12)
    let (lenPlain, lerr) = GCM(AES(lenKey)).Open(lenNonce, vSliceOf(head, 16, 34), authID)
    if (lerr.isSome()) {
        return (false, Some(Exception("vmess: open header length failed: ${lerr.getOrThrow().message}")))
    }
    if (lenPlain.size < 2) {
        return (false, Some(Exception("vmess: bad header length")))
    }
    let headerLength = Int64(lenPlain[0]) << 8 | Int64(lenPlain[1])

    // payload 段 [42, 42+headerLength+16)：初始 100 字节已覆盖前 min(58, total) 字节，
    // 剩余从 conn 续读（上游 aeadMinHeaderLen=100 恰含 payload 前 16 字节）
    let payTotal = headerLength + 16
    const payStart = 42
    let haveLen = 100 - payStart
    if (payTotal < 16) {
        return (false, Some(Exception("vmess: header length too short")))
    }
    let sealedHeader = Array<Byte>(payTotal, repeat: 0)
    let firstPart = if (payTotal < haveLen) { payTotal } else { haveLen }
    for (i in 0..firstPart) {
        sealedHeader[i] = head[payStart + i]
    }
    if (payTotal > firstPart) {
        let (_, serr) = io.ReadFull(conn, sealedHeader, firstPart, payTotal - firstPart)
        if (serr.isSome()) {
            return (false, serr)
        }
    }
    let payKey = vSliceOf(vmess.kdf(cmdKey,
        [vmess.kdfSaltConstVMessHeaderPayloadAEADKey.toArray(), authID, connectionNonce]), 0, 16)
    let payNonce = vSliceOf(vmess.kdf(cmdKey,
        [vmess.kdfSaltConstVMessHeaderPayloadAEADIV.toArray(), authID, connectionNonce]), 0, 12)
    let (headerBuffer, perr) = GCM(AES(payKey)).Open(payNonce, sealedHeader, authID)
    if (perr.isSome()) {
        return (false, Some(Exception("vmess: open header failed: ${perr.getOrThrow().message}")))
    }
    if (headerBuffer.size <= 38) {
        return (false, Some(Exception("vmess: bad header (short buffer)")))
    }

    // 请求体字段（[0]Ver [1..17)IV [17..33)Key [33]respV [34]opt [35]P|Sec [36]0 [37]cmd）
    if (headerBuffer[0] != vmess.Version) {
        return (false, Some(Exception("vmess: bad version: ${headerBuffer[0]}")))
    }
    let reqBodyIV = vSliceOf(headerBuffer, 1, 17)
    let reqBodyKey = vSliceOf(headerBuffer, 17, 33)
    let responseHeader = headerBuffer[33]
    let option = headerBuffer[34]
    let paddingLen = Int64(headerBuffer[35] >> 4)
    let security = headerBuffer[35] & 0x0F
    let command = headerBuffer[37]

    // option 支持面：ChunkStream(1) + ChunkMasking(4)（Padding/AuthLen/Reuse [-]）
    if ((option & 0xFA) != 0) {
        return (false, Some(Exception("vmess: unsupported option: ${option}")))
    }
    // security 支持面：AES128GCM(3)/CHACHA20POLY1305(4)/None(5)
    if (security != vmess.SecurityAES128GCM && security != vmess.SecurityCHACHA20POLY1305 &&
        security != vmess.SecurityNone) {
        return (false, Some(Exception("vmess: unsupported security type: ${security}")))
    }

    // 命令校验（Mux = XUDP 会话）
    if (command != vmess.CommandTCP && command != vmess.CommandUDP &&
        command != vmess.CommandMux) {
        return (false, Some(Exception("vmess: unknown command: ${command}")))
    }
    if (command == vmess.CommandUDP && option == 0) {
        return (false, Some(Exception("vmess: bad packet connection")))
    }
    let isMux = command == vmess.CommandMux

    // 目标地址（Mux 无地址段；[port BE16][atyp][addr]——vmess 序，atyp 1/2/3）
    var target = socks5.Addr(Array<Byte>(0, repeat: 0))
    var addrEndVal: Int64 = 38
    if (!isMux) {
        let (targetOpt, aerr) = readVmessAddr(headerBuffer, 38)
        if (aerr.isSome()) {
            return (false, aerr)
        }
        if (targetOpt.isNone()) {
            return (false, Some(Exception("vmess: read addr error")))
        }
        target = targetOpt.getOrThrow()
        let addrEnd = vmessAddrEnd(headerBuffer, 38)
        if (addrEnd.isNone()) {
            return (false, Some(Exception("vmess: bad header (addr)")))
        }
        addrEndVal = addrEnd.getOrThrow()
    }

    // padding + fnv1a32 尾随字节边界检查（fnv 不校验——上游 SkipN）
    if (addrEndVal + paddingLen + 4 > headerBuffer.size) {
        return (false, Some(Exception("vmess: bad header (padding/fnv overflow)")))
    }

    // 请求 body reader（CreateReader 服务端侧：读客户端请求）
    let reader: io.Reader = if (security == vmess.SecurityNone) {
        if ((option & vmess.OptionChunkStream) != 0) {
            vmess.ChunkReader(conn)
        } else {
            conn
        }
    } else {
        let reqMask: Option<Shake128> = if ((option & vmess.OptionChunkMasking) != 0) {
            Some(Shake128(reqBodyIV))
        } else {
            None
        }
        if (security == vmess.SecurityAES128GCM) {
            vmess.AeadReader(conn, GCM(AES(reqBodyKey)), reqBodyIV, masker: reqMask)
        } else {
            vmess.AeadReader(conn, ChaCha20Poly1305(vmess.chachaKeyFrom(reqBodyKey)), reqBodyIV,
                masker: reqMask)
        }
    }

    let serverConn = VmessServerConn(inner: conn, reader: reader, reqBodyKey: reqBodyKey,
        reqBodyIV: reqBodyIV, responseHeader: responseHeader, option: option, security: security)

    let adds = ArrayList<inbound.Addition>(additions)
    adds.add(inbound.WithInUser(username))
    let finalAdds = adds.toArray()

    if (isMux) {
        // CommandMux：XUDP 会话帧循环
        return handleXUDPConn(serverConn, tunnel, finalAdds)
    }
    if (smux.IsMagicAddr(target)) {
        // sing-mux MagicDestination：在代理流上承载 mux 会话（多流）
        smux.ServeConn(serverConn, tunnel, constant.Type.VMESS, finalAdds)
        return (true, None)
    }
    if (command == vmess.CommandTCP) {
        let (c, metadata) = inbound.NewSocket(target, serverConn, constant.Type.VMESS, finalAdds)
        tunnel.HandleTCPConn(c, metadata)
        return (true, None)
    }
    // CommandUDP：读循环（一个解密 chunk = 一个 UDP 包）
    handleUDPConn(serverConn, conn, tunnel, target, finalAdds)
    return (true, None)
}

// readVmessAddr：vmess 目标地址解析（[port BE16][atyp][addr]，atyp 1/2/3，
// 域名含 [len] 前缀——AddressSerializer PortThenAddress）→ socks5.Addr。
func readVmessAddr(body: Array<Byte>, off: Int64): (Option<socks5.Addr>, Option<Exception>) {
    if (off + 3 > body.size) {
        return (None, Some(Exception("vmess: addr truncated (port/atyp)")))
    }
    let port = (Int64(body[off]) << 8) | Int64(body[off + 1])
    let atyp = body[off + 2]

    let out = ArrayList<Byte>()
    var end = off + 3
    if (atyp == vmess.AtypIPv4) {
        if (end + 4 > body.size) {
            return (None, Some(Exception("vmess: addr truncated (ipv4)")))
        }
        out.add(socks5.AtypIPv4)
        for (i in 0..4) {
            out.add(body[end + i])
        }
        end += 4
    } else if (atyp == vmess.AtypDomainName) {
        if (end + 1 > body.size) {
            return (None, Some(Exception("vmess: addr truncated (domain len)")))
        }
        let dlen = Int64(body[end])
        if (dlen == 0 || end + 1 + dlen > body.size) {
            return (None, Some(Exception("vmess: bad domain length")))
        }
        out.add(socks5.AtypDomainName)
        out.add(body[end])
        for (i in 0..dlen) {
            out.add(body[end + 1 + i])
        }
        end += 1 + dlen
    } else if (atyp == vmess.AtypIPv6) {
        if (end + 16 > body.size) {
            return (None, Some(Exception("vmess: addr truncated (ipv6)")))
        }
        out.add(socks5.AtypIPv6)
        for (i in 0..16) {
            out.add(body[end + i])
        }
        end += 16
    } else {
        return (None, Some(Exception("vmess: unknown atyp: ${atyp}")))
    }
    out.add(UInt8((port >> 8) & 0xFF))
    out.add(UInt8(port & 0xFF))
    return (Some(socks5.Addr(out.toArray())), None)
}

// vmessAddrEnd：addr 段结束偏移（padding/fnv 边界检查用）。
func vmessAddrEnd(body: Array<Byte>, off: Int64): Option<Int64> {
    if (off + 3 > body.size) {
        return None
    }
    let atyp = body[off + 2]
    var end = off + 3
    if (atyp == vmess.AtypIPv4) {
        end += 4
    } else if (atyp == vmess.AtypDomainName) {
        if (end + 1 > body.size) {
            return None
        }
        end += 1 + Int64(body[end])
    } else if (atyp == vmess.AtypIPv6) {
        end += 16
    } else {
        return None
    }
    if (end > body.size) {
        return None
    }
    return Some(end)
}

// handleUDPConn 对照上游 NewPacketConnection：SNAT CustomAddr("Vmess", connID) +
// 读循环（每解密 chunk 一包）→ HandleUDPPacket；结束后关连接（上游 defer）。
func handleUDPConn(serverConn: VmessServerConn, conn: net.Conn, tunnel: constant.Tunnel,
    target: socks5.Addr, additions: Array<inbound.Addition>): Unit {
    let connID = utils.NewUUIDV4().toString() // 新 SNAT 键
    let remoteAddr = conn.RemoteAddr()
    let snatAddr = net.NewCustomAddr(constant.Type.VMESS.toString(), connID, remoteAddr)
    let inAddr = conn.LocalAddr()

    while (true) {
        let buf = Array<Byte>(17 * 1024, repeat: 0)
        let (n, rerr) = serverConn.Read(buf, 0, buf.size)
        if (rerr.isSome() || n == 0) {
            break
        }
        let payload = vSliceOf(buf, 0, n)
        let cPacket = Packet(conn: serverConn, rAddr: snatAddr, inAddr: inAddr, payload: payload)
        let (_, metadata) = inbound.NewPacket(target, cPacket, constant.Type.VMESS, additions)
        tunnel.HandleUDPPacket(cPacket, metadata)
    }
    conn.Close() // 上游 sing handler defer conn.Close()
}

// serveGrpcConn：TLS(可选) → HTTP/2 服务端 → 每 stream gun 帧 → vmess AEAD 请求。
// h2c（无证书）对应 Go gun 客户端 tls:false；TLS 走服务端 ALPN（批 89）。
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

// handleGrpcStream：路径匹配 gun service → gun 帧解码 → vmess NewConnection。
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
        log.Debugln("vmess grpc: ${err.getOrThrow().message}")
        try {
            g.Close()
        } catch (_: Exception) {
        }
    }
}

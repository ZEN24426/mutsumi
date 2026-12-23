package mutsumi_core.component.tls

// TLS 1.3 **服务端**状态机（批 150-E2，对照 crypto/tls 的
// handshake_server_tls13.go + utls 的 [REALITY SECTION] 补丁）。
//
// 为什么不能复用 tls.cj（OpenSSL）：REALITY 服务端要做三件 OpenSSL 常规 API 做不到的事——
//   1) 复用伪装目标的 ServerHello 字节（只换 key_share），让自己的飞行"看起来"是目标的飞行；
//   2) 按目标的记录长度给 EE/Certificate/CertificateVerify/Finished 补零（sealRecordSized），
//      甚至把 EE..Finished 合并成**一条**记录（utls conn.go:543 的 handshakeLen[1] 门 +
//      writeHandshakeRecord 的 handshakeBuf 合并）；
//   3) 发一条纯掩护的 New Session Ticket 记录（inner = [0x17,0x00]+零填充）。
// 这些都要求逐条记录手工封装，所以这里是一台纯状态机。
//
// 关键顺序（RFC 8446 §2 + Go 同法，逐条对齐 handshake_server_tls13.go:732-1179）：
//   CH -> transcript
//   SH(明文 16 03 03) -> transcript
//   CCS(明文 14 03 03 00 01 01)
//   装握手段密钥（写=server_handshake_traffic_secret，读=client_handshake_traffic_secret）
//   EE -> transcript；Certificate -> transcript；
//   CertificateVerify 的签名内容 = 计入 CV **之前**的 transcript 哈希，然后 -> transcript
//   Finished 的 verify_data = 计入 Fin 之前的 transcript 哈希，然后 -> transcript
//   intoMaster：应用段密钥的上下文只到**服务端 Finished**
//   （可选）掩护 NST 记录：用**应用段**写密钥、序号 0
//   flush（Go 的 c.buffering + c.flush：整段一次落地）
//   读客户端 CCS + Finished（仍是握手段读密钥），验完才切应用段读密钥
//
// 记录塑形三态（对照 reality.go 给 handshakeLen/handshakeBuf 赋值的时机）：
//   A 不塑形：handshakeLen[1] == 0，四条握手记录各一条，长度自然。
//   B 合并：  handshakeLen[2] > 512（reality.go:504 那条分支），EE||Cert||CV||Fin 合成一条，
//            总长恰为 handshakeLen[2]；此时 [3][4][5] 全为 0，不参与，也不发掩护 NST。
//   C 逐条：  [2][3][4][5] 都非零（目标的首条受保护记录 <=512），逐条塑形；
//            [6] 非零时再补一条掩护 NST。
// B/C 下任何一条装不下（目标记录比我们的裸记录短）都直接失败——Go 同样是
// "padding < 0 就 return err"（conn.go:564），不是我们自加的限制。
//
// 与 Go 的已知差异（同步记进 tracking/AUDIT.md）：
//   - 不做 HelloRetryRequest：客户端没提供可用的 X25519 key_share 就直接失败。
//     REALITY 服务端本来就要靠 X25519 算 authKey（reality.go:388-402），没有它连
//     核验都过不了，所以这条路径在 REALITY 下不可达。
//   - 不发真正的 NewSessionTicket（上游 mihomo 也是 SessionTicketsDisabled=true）。
//   - 不回 max_fragment_length：REALITY 的分片在记录层之外，回不回都不影响形状。

import std.collection.ArrayList

import mutsumi_base.common.crypto.{cryptoRand, ed25519Sign, x25519Keypair, x25519Public, x25519Shared}
import mutsumi_base.common.io
import mutsumi_base.common.net

/// 服务端握手配置。certDer 是**签名域已经填好**的证书（REALITY 用 realitySignedCert
/// 现场生成），certSeed 是它的 Ed25519 种子（签 CertificateVerify 用）。
public class ServerConfig {
    public var certDer: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var certSeed: Array<Byte> = Array<Byte>(0, repeat: 0)

    /// 服务端可接受的 ALPN（按优先级）；客户端没提或都不匹配则不回扩展。
    public var alpn: Array<String> = ["h2", "http/1.1"]

    /// 伪装目标 ServerHello 的原始握手消息（含 4 字节头）。非空即 REALITY 模式：
    /// 复用它的 random / session_id 回声 / 套件 / 扩展顺序，只替换 key_share。
    public var shTemplate: Array<Byte> = Array<Byte>(0, repeat: 0)

    /// 目标飞行各记录的**整条 wire 长度**（含 5 字节头），下标语义同 realityTypes：
    /// 0=ServerHello 1=CCS 2=EE 3=Certificate 4=CertVerify 5=Finished 6=NST。
    /// 全零 = 不塑形（A 态）。
    ///
    /// 下标 1 是 Go 的**塑形总开关**（conn.go:540 `hc.handshakeLen[1] != 0`）：
    /// 采集循环只要认下 CCS 记录就必然写入 6（5 字节头 + 1 字节载荷），所以
    /// "只填 2..6 而留 1 为 0" 在 Go 里不可能出现，本端也一律按不塑形处理。
    /// 调用方（reality_server.cj 的采集循环）必须把 [0] 与 [1] 一起填上。
    public var handshakeLen: Array<Int64> = Array<Int64>(7, repeat: 0)

    /// 随机量/密钥注入（回归测试逐字节复现用；空 = 运行期生成）。
    public var random: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var priv: Array<Byte> = Array<Byte>(0, repeat: 0)

    /// 只接受这些 SNI（空表 = 全接受）。对照 RealityConfig.ServerNames 白名单。
    public var serverNames: Array<String> = Array<String>(0, repeat: "")

    /// 目标首条受保护记录 >512 —— 由调用方按 reality.go:504 的条件置位（B 态）。
    public var coalesce = false

    public var lastError = ""

    public init() {}
}

/// 握手结果（对照 Go ConnectionState 里本仓要用的字段）。
public class ServerSession {
    public var cipherSuiteName = ""
    public var cipherSuiteId: Int64 = 0
    public var negotiatedAlpn = ""
    public var sni = ""
    public var clientVersion: Int64 = 0
    public var clientRandom: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var clientSessionId: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var supportedGroups: Array<Int64> = Array<Int64>(0, repeat: 0)
    public var offeredAlpn: Array<String> = Array<String>(0, repeat: "")

    public init() {}
}

/// TLS 1.3 服务端连接（单读单写由调用方约束，与 Tls13Conn 同）。
public class Tls13ServerConn <: net.Conn {
    public let inner: net.Conn
    public let cfg: ServerConfig
    public let session = ServerSession()

    private let scanner = RecordScanner()
    private let asm = MessageAssembler()
    private let tr = Transcript()
    private let tmp = Array<Byte>(16384, repeat: 0)
    // 应用数据待交付区：同 Tls13Conn，直接指向读方向记录层 scratch.plain 的别名。
    private var appBuf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var appStart: Int64 = 0
    private var appEnd: Int64 = 0
    private let flight = ArrayList<Byte>()

    /// 握手段与主密钥段各一个 RecordLayer（同一对象两个方向，序号各自计）。
    /// 写侧在发完 Finished 后切到 appLayer，读侧要等客户端 Finished 验完才切——
    /// 这正是 rLayer / wLayer 分开保存的原因。
    private var hsLayer: Option<RecordLayer> = None
    private var appLayer: Option<RecordLayer> = None
    private var rLayer: Option<RecordLayer> = None
    private var wLayer: Option<RecordLayer> = None

    private var phase = PHASE_PLAIN
    private var suite: Tls13Suite = Tls13Suite(TLS13_AES_128_GCM_SHA256,
        "TLS_AES_128_GCM_SHA256", 16, 12)
    private var sched: Option<KeySchedule> = None

    public var clientHsSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var serverHsSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var appReadSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var appWriteSecret: Array<Byte> = Array<Byte>(0, repeat: 0)

    /// 收到的 ClientHello（含 4 字节握手头的裸消息）；transcript 计入的就是这份字节。
    public var chRaw: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var hello: Option<ParsedHello> = None
    /// 解析并校验过的伪装目标 ServerHello（cfg.shTemplate 非空时才有）。
    /// 套件、扩展、session_id 回声全部以它为准（reality.go:226-260）。
    public var tpl: Option<ServerHelloMsg> = None
    public var priv: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var pub: Array<Byte> = Array<Byte>(0, repeat: 0)
    /// 本次发出的全部记录字节（含掩护记录），便于离线断言形状。
    public var sentFlight: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var helloDone = false
    public var appDone = false
    private var lastRaw: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var closed = false

    public init(c: net.Conn, conf: ServerConfig) {
        inner = c
        cfg = conf
    }

    public func lastError(): String {
        if (cfg.lastError == "") {
            return "tls13-server: handshake not run"
        }
        cfg.lastError
    }

    func fail(msg: String): Bool {
        if (cfg.lastError == "") {
            cfg.lastError = msg
        }
        false
    }

    func hex2(v: Int64): String {
        let hexChars = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
        "${hexChars[(v >> 12) & 0xf]}${hexChars[(v >> 8) & 0xf]}${hexChars[(v >> 4) & 0xf]}${hexChars[v & 0xf]}"
    }

    // ---- 传输：记录 -> 消息 ----

    func appPending(): Int64 {
        appEnd - appStart
    }

    func readRecord(): Option<Array<Byte>> {
        while (true) {
            match (scanner.nextView()) {
                case Some(rec) => return Some(rec)
                case None =>
                    if (closed) {
                        cfg.lastError = "connection closed"
                        return None
                    }
                    let (n, e) = inner.Read(tmp, 0, tmp.size)
                    match (e) {
                        case Some(ex) =>
                            cfg.lastError = "read: ${ex.message}"
                            return None
                        case None => ()
                    }
                    if (n <= 0) {
                        cfg.lastError = "unexpected EOF while reading records"
                        return None
                    }
                    // tmp[0..n] 是零成本别名视图，scanner.feed 内部是区间赋值拷贝
                    scanner.feed(tmp[0..n])
            }
        }
        None
    }

    func writeAll(data: Array<Byte>): Bool {
        writeAllFrom(data, 0, Int64(data.size))
    }

    /// writeAll 的区间版本（记录层把密文写进每方向复用缓冲，只需交出有效长度）。
    func writeAllFrom(data: Array<Byte>, off: Int64, len: Int64): Bool {
        var at = off
        let end = off + len
        while (at < end) {
            let from = at
            let (n, e) = inner.Write(data, from, end - at)
            match (e) {
                case Some(ex) =>
                    cfg.lastError = "write: ${ex.message}"
                    return false
                case None => ()
            }
            if (n <= 0) {
                cfg.lastError = "write made no progress"
                return false
            }
            at = at + n
        }
        true
    }

    /// 解密一条记录并送入消息累加器（用当前读密钥）。
    func feedRecord(rec: Array<Byte>): Bool {
        if (rec.size < RECORD_HEADER_LEN) {
            return fail("record shorter than its header")
        }
        let ctype = Int64(rec[0])
        if (ctype == CT_CHANGE_CIPHER_SPEC) {
            return true // 客户端伪 CCS（RFC 8446 §5），忽略
        }
        if (phase == PHASE_PLAIN) {
            if (ctype != CT_HANDSHAKE) {
                return fail("unexpected plaintext record type ${ctype}")
            }
            asm.feed(rec[RECORD_HEADER_LEN..rec.size])
            return true
        }
        if (ctype != PROTECTED_CONTENT_TYPE && ctype != CT_HANDSHAKE) {
            return fail("unexpected protected record type ${ctype}")
        }
        match (rLayer) {
            case None => fail("no read keys installed")
            case Some(l) =>
                // 就地解封：明文留在读方向 scratch.plain（别名，不分配）。
                match (l.openFrom(rec, 0, Int64(rec.size))) {
                    case None => fail("AEAD open failed (bad record MAC or sequence drift)")
                    case Some((innerType, pn)) =>
                        let payload = l.readPlain()[0..pn]
                        if (innerType == CT_HANDSHAKE) {
                            asm.feed(payload)
                            true
                        } else if (innerType == CT_ALERT) {
                            fail("peer alert ${alertText(payload)}")
                        } else if (innerType == CT_APP_DATA) {
                            if (!appDone) {
                                return fail("application data before handshake completion")
                            }
                            // openRecord 只把"内容类型之后的零"当 padding 丢弃，
                            // 载荷里的 0x00 原样保留（对照 Go unprotect 的 plaintext[:i-1]）。
                            if (pn > 0) {
                                appBuf = l.readPlain()
                                appStart = 0
                                appEnd = pn
                            }
                            true
                        } else {
                            fail("unexpected inner content type ${innerType}")
                        }
                }
        }
    }

    func alertText(p: Array<Byte>): String {
        if (p.size < 2) {
            return "(truncated)"
        }
        "level=${Int64(p[0])} desc=${Int64(p[1])}"
    }

    /// 下一条完整握手消息（type, body）；lastRaw 留存含 4 字节头的原文。
    /// 读到应用数据就把控制权交回 Read()（同 Tls13Conn 的理由）。
    public func nextMessage(): Option<(Int64, Array<Byte>)> {
        while (true) {
            if (appPending() > 0) {
                return None
            }
            match (asm.next()) {
                case Some(msg) =>
                    match (parseHandshakeMsg(msg)) {
                        case None =>
                            cfg.lastError = "malformed handshake message framing"
                            return None
                        case Some((t, body)) =>
                            lastRaw = msg
                            return Some((t, body))
                    }
                case None =>
                    match (readRecord()) {
                        case None => return None
                        case Some(rec) =>
                            if (!feedRecord(rec)) {
                                return None
                            }
                    }
            }
        }
        None
    }

    // ---- 第一段：读 ClientHello ----

    /// 一直读到一条 ClientHello 并计入 transcript。
    public func readClientHello(): Bool {
        match (nextMessage()) {
            case None =>
                if (cfg.lastError == "") {
                    cfg.lastError = "no ClientHello"
                }
                return false
            case Some((t, _)) =>
                if (t != HS_CLIENT_HELLO) {
                    return fail("unexpected first handshake message ${t}")
                }
        }
        chRaw = lastRaw
        if (chRaw.size < 4) {
            return fail("ClientHello shorter than its handshake header")
        }
        match (parseHello(chRaw)) {
            case None => fail("cannot parse ClientHello")
            case Some(h) =>
                hello = Some(h)
                session.clientVersion = h.legacyVersion
                session.clientRandom = h.random
                session.clientSessionId = h.sessionId
                session.sni = h.sni()
                match (h.ext(EXT_SUPPORTED_GROUPS)) {
                    case None => ()
                    case Some(e) =>
                        let g = ArrayList<Int64>()
                        var i: Int64 = 0
                        while (i + 1 < e.data.size) {
                            g.add((Int64(e.data[i]) << 8) | Int64(e.data[i + 1]))
                            i = i + 2
                        }
                        session.supportedGroups = g.toArray()
                }
                match (h.ext(EXT_ALPN)) {
                    case None => ()
                    case Some(e) => session.offeredAlpn = readProtoList(e.data)
                }
                if (!h.supportsVersion(0x0304)) {
                    return fail("ClientHello does not offer TLS 1.3")
                }
                if (cfg.serverNames.size > 0 && !cfg.serverNames.contains(session.sni)) {
                    return fail("unknown server name ${session.sni}")
                }
                if (h.sessionId.size != 32) {
                    // REALITY 走私要求定长 32 字节 session_id；长度不对就没有可用的
                    // sid 区，连核验都无从谈起。
                    return fail("ClientHello session_id length ${h.sessionId.size} != 32")
                }
                tr.add(chRaw)
                helloDone = true
                true
        }
    }

    /// session_id 在 chRaw 里的偏移（对照 Go 的 `clientHello.original[39:]`：
    /// 握手头 4 + legacy_version 2 + random 32 + sid 长度 1）。
    public func sidOffset(): Int64 {
        match (hello) {
            case None => -1
            case Some(h) => h.bodyStart + 39
        }
    }

    /// ALPN 协议名单（ProtocolList）。
    static func readProtoList(data: Array<Byte>): Array<String> {
        let out = ArrayList<String>()
        let c = Cursor(data, 0)
        let n = c.u16()
        if (c.bad || n > c.left()) {
            return out.toArray()
        }
        let end = c.pos + n
        while (c.pos < end) {
            let one = c.opaque8()
            if (c.bad) {
                break
            }
            out.add(String.fromUtf8(one))
        }
        out.toArray()
    }

    /// 客户端 key_share 里的 X25519 公钥（对照 reality.go:388-402 的取值顺序：
    /// 先 X25519(32)，再 X25519MLKEM768 条目的后 32 字节）。
    /// 客户端侧的扩展体是 `KeyShareEntry client_shares<0..2^16-1>`——**带** 2 字节
    /// 表长前缀（服务端侧的 ServerHello 才是不带前缀的单条目）。
    public func peerX25519(): Option<Array<Byte>> {
        match (hello) {
            case None => None
            case Some(h) =>
                match (h.ext(EXT_KEY_SHARE)) {
                    case None => None
                    case Some(e) =>
                        let c = Cursor(e.data, 0)
                        let table = c.opaque16()
                        if (c.bad) {
                            return None
                        }
                        let k = Cursor(table, 0)
                        var plain = Array<Byte>(0, repeat: 0)
                        var mlkem = Array<Byte>(0, repeat: 0)
                        while (!k.bad && k.left() >= 4) {
                            let g = k.u16()
                            let d = k.opaque16()
                            if (g == GROUP_X25519 && d.size == 32 && plain.size == 0) {
                                plain = d
                            }
                            // Go: len(data) == mlkem.EncapsulationKeySize768(1184) + 32，
                            // peerPub = data[1184:]（X25519 部分在尾部）。
                            if (g == GROUP_X25519MLKEM768 && d.size == 1216 && mlkem.size == 0) {
                                mlkem = Array<Byte>(32, { i => d[1184 + i] })
                            }
                        }
                        if (plain.size == 32) {
                            Some(plain)
                        } else if (mlkem.size == 32) {
                            Some(mlkem)
                        } else {
                            None
                        }
                }
        }
    }

    // ---- 第二段：服务端飞行 ----

    /// 选套件：按客户端顺序取第一个本端支持的（对照 Go 的 mutuallySelectCipherSuites）。
    func pickSuite(h: ParsedHello): Option<Tls13Suite> {
        for (s in h.suites.toArray()) {
            match (tls13SuiteById(s)) {
                case Some(v) => return Some(v)
                case None => ()
            }
        }
        None
    }

    /// key_share 扩展体：单个 (X25519, opaque16 data)。
    func serverKeyShareBody(k: Array<Byte>): Array<Byte> {
        concatBytes([u16Bytes(GROUP_X25519), withLen16(k)])
    }

    /// ALPN 扩展体：ProtocolList（每项 1 字节长度前缀），外层 u16。
    func alpnListBody(proto: String): Array<Byte> {
        let b = proto.toArray()
        withLen16(concat([[UInt8(b.size)], b]))
    }

    /// 造 ServerHello 消息体。REALITY 模式（shTemplate 非空）复用目标 SH 的
    /// random/session_id 回声/套件/压缩，只把 key_share 换成本端的 X25519 公钥
    /// （对照 reality.go:249-258 就地改写 hs.hello.serverShare.data）。
    func buildServerHello(): Option<Array<Byte>> {
        match (hello) {
            case None => None
            case Some(h) =>
                let sh = ServerHelloMsg()
                match (tpl) {
                    case Some(t) =>
                        sh.legacyVersion = t.legacyVersion
                        sh.random = t.random
                        sh.sessionId = t.sessionId
                        sh.cipherSuite = t.cipherSuite
                        sh.compression = t.compression
                        match (shExtGoOrder(t, serverKeyShareBody(pub))) {
                            case None => return None
                            case Some(es) => sh.exts = es
                        }
                    case None =>
                        sh.legacyVersion = RECORD_LEGACY_VERSION
                        sh.random = if (cfg.random.size == 32) { cfg.random } else { cryptoRand(32) }
                        sh.sessionId = h.sessionId // RFC 8446 §4.1.3 legacy_session_id_echo
                        sh.cipherSuite = suite.id
                        sh.compression = 0
                        let exts = ArrayList<ParsedExt>()
                        // supported_versions 的内容是**一条** u16 = TLS 1.3（0x0304）。
                        exts.add(ParsedExt(EXT_SUPPORTED_VERSIONS, [UInt8(3), UInt8(4)]))
                        if (session.negotiatedAlpn != "") {
                            exts.add(ParsedExt(EXT_ALPN, alpnListBody(session.negotiatedAlpn)))
                        }
                        exts.add(ParsedExt(EXT_KEY_SHARE, serverKeyShareBody(pub)))
                        sh.exts = exts.toArray()
                }
                if (sh.random.size != 32) {
                    return None
                }
                Some(encodeServerHelloBody(sh))
        }
    }

    /// EE / Certificate / CertificateVerify / Finished 四条消息（含 4 字节头）。
    /// transcript 的计入时机与 Go 一致：CV 的签名内容必须在计入 CV 之前取，
    /// Finished 的 verify_data 必须在计入 Fin 之前取。
    func buildHandshakeMessages(): Option<Array<Array<Byte>>> {
        match (sched) {
            case None => None
            case Some(k) =>
                let exts = ArrayList<ParsedExt>()
                if (session.sni != "") {
                    // RFC 8446 §4.4.2.3：服务端 ack 用空扩展体（Go 的 serverNameAck）
                    exts.add(ParsedExt(EXT_SERVER_NAME, Array<Byte>(0, repeat: 0)))
                }
                if (session.negotiatedAlpn != "") {
                    exts.add(ParsedExt(EXT_ALPN, alpnListBody(session.negotiatedAlpn)))
                }
                let ee = handshakeMsg(HS_ENCRYPTED_EXTENSIONS,
                    encodeEncryptedExtensions(exts.toArray()))
                let cert = handshakeMsg(HS_CERTIFICATE,
                    encodeCertificateMsg(Array<Byte>(0, repeat: 0), [cfg.certDer]))
                tr.add(ee)
                tr.add(cert)
                let cvBody = concat([serverCertVerifyLabel(), tr.hashOf(suite.hash())])
                match (ed25519Sign(cfg.certSeed, cvBody)) {
                    case None => None
                    case Some(sig) =>
                        let cv = handshakeMsg(HS_CERTIFICATE_VERIFY,
                            encodeCertVerify(SIG_ED25519, sig))
                        tr.add(cv)
                        let vd = k.calcFinished(k.finishedKey(serverHsSecret),
                            tr.hashOf(suite.hash()))
                        let fin = handshakeMsg(HS_FINISHED, encodeFinished(vd))
                        Some([ee, cert, cv, fin])
                }
        }
    }

    /// 发送服务端飞行（含塑形）。返回后写侧已在应用段，读侧仍在握手段。
    public func serveFlight(): Bool {
        match (hello) {
            case None => return fail("no ClientHello parsed")
            case Some(h) =>
                // REALITY 模式（有目标 SH）时**套件跟目标**：reality.go:226-228 是
                // `hs.suite = cipherSuiteTLS13ByID(hs.hello.cipherSuite)`，压根不和
                // 客户端的 cipher_suites 求交集（客户端就是那个和它握手的客户端，
                // 目标替它选好了）。校验条件同 reality.go:522-529 的采集期检查。
                var chosen: Option<Tls13Suite> = None
                if (cfg.shTemplate.size > 0) {
                    match (parseServerHello(cfg.shTemplate)) {
                        case None => return fail("cannot unmarshal the target ServerHello")
                        case Some(t) =>
                            if (t.legacyVersion != 0x0303 ||
                                t.ext(EXT_SUPPORTED_VERSIONS).isNone() ||
                                t.supportedVersion != 0x0304) {
                                return fail("target ServerHello is not a TLS 1.3 ServerHello")
                            }
                            tpl = Some(t)
                            chosen = tls13SuiteById(t.cipherSuite)
                            if (chosen.isNone()) {
                                return fail("target ServerHello selects no TLS 1.3 cipher suite")
                            }
                    }
                } else {
                    chosen = pickSuite(h)
                    if (chosen.isNone()) {
                        return fail("no TLS 1.3 cipher suite in common with the client")
                    }
                }
                match (chosen) {
                    case None => return false // 上面已置错，兜底
                    case Some(s) =>
                        suite = s
                        session.cipherSuiteId = s.id
                        session.cipherSuiteName = s.name
                        pickAlpn(h)
                        if (cfg.certDer.size == 0 || cfg.certSeed.size != 32) {
                            return fail("server certificate is not ready")
                        }
                        if (cfg.priv.size == 32) {
                            priv = cfg.priv
                            match (x25519Public(priv)) {
                                case None => return fail("bad injected x25519 private key")
                                case Some(pb) => pub = pb
                            }
                        } else {
                            match (x25519Keypair()) {
                                case None => return fail("x25519 keygen failed")
                                case Some((pv, pb)) =>
                                    priv = pv
                                    pub = pb
                            }
                        }
                        match (peerX25519()) {
                            case None => return fail("client sent no usable x25519 key share")
                            case Some(peer) =>
                                match (x25519Shared(priv, peer)) {
                                    case None => return fail("x25519 ECDH with the client share failed")
                                    case Some(ecdhe) =>
                                        match (buildServerHello()) {
                                            case None => return fail("cannot build ServerHello")
                                            case Some(shBody) =>
                                                let sh = handshakeMsg(HS_SERVER_HELLO, shBody)
                                                tr.add(sh)
                                                // SH + CCS 是明文记录：Go 的塑形代码在
                                                // writeRecordLocked 的"已装密钥"分支里
                                                // （conn.go:536），这两条根本走不到。
                                                emit(plainRecordVer(RECORD_LEGACY_VERSION,
                                                    CT_HANDSHAKE, sh))
                                                emit(plainRecordVer(RECORD_LEGACY_VERSION,
                                                    CT_CHANGE_CIPHER_SPEC,
                                                    Array<Byte>(1, repeat: UInt8(1))))
                                                let k = KeySchedule.fresh(s)
                                                k.intoHandshake(ecdhe)
                                                sched = Some(k)
                                                clientHsSecret = k.clientHandshakeTraffic(tr.bytes())
                                                serverHsSecret = k.serverHandshakeTraffic(tr.bytes())
                                                // 同一个 layer 对象两个方向：write=server、read=client
                                                let l = RecordLayer.fromSecrets(s,
                                                    serverHsSecret, clientHsSecret)
                                                hsLayer = Some(l)
                                                rLayer = Some(l)
                                                wLayer = Some(l)
                                                phase = PHASE_HANDSHAKE
                                                return sendFlight()
                                        }
                                }
                        }
                }
        }
    }

    /// 发 EE/Cert/CV/Finished（三态分发）。
    func sendFlight(): Bool {
        match (buildHandshakeMessages()) {
            case None => return fail("cannot build the server handshake flight")
            case Some(msgs) =>
                let lens = cfg.handshakeLen
                let shaped = lens.size >= 7 && lens[1] != 0
                if (!shaped) {
                    for (m in msgs) {
                        let rec = sealNow(CT_HANDSHAKE, m, 0)
                        if (rec.size == 0) {
                            return fail("cannot seal a flight message (no write keys)")
                        }
                        emit(rec)
                    }
                } else if (cfg.coalesce) {
                    // B 态：四条合并成一条，总长 = 目标首条受保护记录（Go 的 handshakeBuf）
                    let rec = sealNow(CT_HANDSHAKE, concat(msgs), lens[2])
                    if (rec.size == 0) {
                        // Go 同法：padding = handshakeLen - len(record) - tag < 0 直接报错
                        return fail("the coalesced flight does not fit handshakeLen[2]=${lens[2]}")
                    }
                    emit(rec)
                } else {
                    var i: Int64 = 0
                    while (i < 4) {
                        if (lens[2 + i] <= 0) {
                            return fail("no target record length for flight message ${i}")
                        }
                        let rec = sealNow(CT_HANDSHAKE, msgs[i], lens[2 + i])
                        if (rec.size == 0) {
                            return fail("flight message ${i} does not fit handshakeLen[${2 + i}]=${lens[2 + i]} (msg=${msgs[i].size})")
                        }
                        emit(rec)
                        i = i + 1
                    }
                }
                return finishFlight(msgs, shaped)
        }
    }

    /// 服务端 Finished 之后：主密钥段 -> 掩护 NST -> 一次性 flush。
    func finishFlight(msgs: Array<Array<Byte>>, shaped: Bool): Bool {
        match (sched) {
            case None => fail("no key schedule")
            case Some(k) =>
                // RFC 8446 §7.1：两个应用段流量密钥的上下文都是"ClientHello … **服务端
                // Finished**"，所以必须先把 msgs[3] 计入 transcript 再取哈希
                // （客户端侧同理：它在算完自己的 Finished 之前用同一个上下文）。
                // 顺序错一位 = 两侧应用段密钥完全不同 = 数据段必然解不开。
                tr.add(msgs[3])
                k.intoMaster()
                appWriteSecret = k.serverApplicationTraffic(tr.bytes())
                appReadSecret = k.clientApplicationTraffic(tr.bytes())
                let app = RecordLayer.fromSecrets(suite, appWriteSecret, appReadSecret)
                appLayer = Some(app)
                wLayer = Some(app)
                if (shaped && !cfg.coalesce && cfg.handshakeLen.size >= 7 &&
                    cfg.handshakeLen[6] > 0) {
                    // 掩护 NST：对照 conn.go:557-561 —— record[5]=23、record[6]=0，
                    // 剩下的位置全是零，客户端剥掉尾部零后看到的是"空应用数据"。
                    let decoy = sealNowRaw([UInt8(CT_APP_DATA), UInt8(0)], cfg.handshakeLen[6])
                    if (decoy.size == 0) {
                        return fail("the decoy ticket does not fit handshakeLen[6]=${cfg.handshakeLen[6]}")
                    }
                    emit(decoy)
                }
                emitFlush()
                true
        }
    }

    /// 读客户端第二段飞行（CCS 明文 + Finished 握手段密文），验完才切应用段读密钥
    /// （对照 handshake_server_tls13.go:1154-1179）。
    public func readClientFinished(): Bool {
        match (sched) {
            case None => return fail("no key schedule")
            case Some(k) =>
                // 此刻 transcript 已到服务端 Finished，正是客户端 Finished 的上下文
                let ctxThroughSf = tr.hashOf(suite.hash())
                var guard: Int64 = 0
                var done = false
                while (!done) {
                    guard = guard + 1
                    if (guard > 8) {
                        return fail("too many messages before the client Finished")
                    }
                    match (nextMessage()) {
                        case None =>
                            if (cfg.lastError == "") {
                                cfg.lastError = "client second flight truncated"
                            }
                            return false
                        case Some((t, body)) =>
                            if (t == HS_CERTIFICATE) {
                                // 本端从不请求客户端证书
                                return fail("unexpected client Certificate")
                            }
                            if (t != HS_FINISHED) {
                                return fail("expected client Finished, got message ${t}")
                            }
                            match (parseFinished(body)) {
                                case None => return fail("cannot parse client Finished")
                                case Some(vd) =>
                                    let want = k.calcFinished(k.finishedKey(clientHsSecret),
                                        ctxThroughSf)
                                    if (want.size != vd.size) {
                                        return fail("client Finished length ${vd.size} != ${want.size}")
                                    }
                                    var diff: Int64 = 0
                                    for (i in 0..want.size) {
                                        diff = diff | (Int64(want[i]) ^ Int64(vd[i]))
                                    }
                                    if (diff != 0) {
                                        return fail("invalid client finished hash")
                                    }
                                    rLayer = appLayer
                                    appDone = true
                                    // 客户端 Finished 必须计入 transcript（Go 的
                                    // readFinished 同法）：exporter / resumption_master
                                    // 的上下文是 Ch..client Finished。
                                    tr.add(lastRaw)
                                    done = true
                            }
                    }
                }
                true
        }
    }

    /// 完整握手（普通服务端路径；REALITY 自己分步调）。
    public func handshake(): Bool {
        if (!readClientHello()) {
            return false
        }
        if (!serveFlight()) {
            return false
        }
        readClientFinished()
    }

    public func currentSuite(): Option<Tls13Suite> {
        Some(suite)
    }

    public func transcriptHash(): Array<Byte> {
        tr.hashOf(suite.hash())
    }

    func pickAlpn(h: ParsedHello): Unit {
        for (p in cfg.alpn) {
            if (session.offeredAlpn.contains(p)) {
                session.negotiatedAlpn = p
                break
            }
        }
    }

    // ---- 记录封装（飞行先进缓冲，最后一次性落地，对齐 Go 的 buffering/flush）----

    func emit(data: Array<Byte>): Unit {
        if (data.size == 0) {
            return
        }
        for (b in data) {
            flight.add(b)
        }
    }

    func emitFlush(): Bool {
        let arr = flight.toArray()
        flight.clear()
        if (arr.size == 0) {
            return true
        }
        sentFlight = concatBytes([sentFlight, arr])
        writeAll(arr)
    }

    /// 已落地 + 仍在缓冲的飞行。失败路径（还没 flush）也要能看到记录形状。
    public func flightBytes(): Array<Byte> {
        concatBytes([sentFlight, flight.toArray()])
    }

    /// 用当前写密钥封一条握手记录；total=0 表示不按目标长度塑形。
    func sealNow(contentType: Int64, msg: Array<Byte>, total: Int64): Array<Byte> {
        sealNowRaw(innerPlaintext(contentType, msg), total)
    }

    /// inner 已是 innerPlaintext（掩护 NST 要直接给定 [0x17,0x00]）。
    func sealNowRaw(inner: Array<Byte>, total: Int64): Array<Byte> {
        match (wLayer) {
            case None => Array<Byte>(0, repeat: 0)
            case Some(l) =>
                let w = l.write
                // inner 的末字节就是真实内容类型（掩护记录传 [0x17,0x00] 时它是 0）
                let ctype = if (inner.size > 0) { Int64(inner[inner.size - 1]) } else { CT_HANDSHAKE }
                let out = if (total > 0) {
                    sealRecordSized(w.engine(), w.iv, w.seq, inner, total)
                } else {
                    sealRecord(w.engine(), w.iv, w.seq, ctype,
                        Array<Byte>(inner.size - 1, { i => inner[i] }))
                }
                w.seq = w.seq + 1
                out
        }
    }

    // ---- net.Conn：应用数据 ----

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        if (offset < 0 || offset + length > buffer.size) {
            return (0, Some(IllegalArgumentException("tls13-server: read buffer out of range")))
        }
        if (!appDone) {
            return (0, Some(Exception("tls13-server: read before handshake completion")))
        }
        while (appPending() == 0) {
            match (nextMessage()) {
                case Some((t, body)) =>
                    if (t == HS_KEY_UPDATE) {
                        match (parseKeyUpdate(body)) {
                            case None => return (0, Some(Exception("tls13-server: malformed KeyUpdate")))
                            case Some(req) =>
                                rotateReadKeys()
                                if (req == KEY_UPDATE_REQUESTED) {
                                    if (!sendKeyUpdate(KEY_UPDATE_NOT_REQUESTED)) {
                                        return (0, Some(Exception("tls13-server: ${cfg.lastError}")))
                                    }
                                    rotateWriteKeys()
                                }
                        }
                    } else if (t != HS_FINISHED && t != HS_NEW_SESSION_TICKET) {
                        return (0, Some(Exception("tls13-server: unexpected post-handshake message ${t}")))
                    }
                case None =>
                    if (appPending() > 0) {
                        continue
                    }
                    let err = cfg.lastError
                    cfg.lastError = ""
                    if (err.indexOf("unexpected EOF").isSome() || closed) {
                        return (0, Some(io.EOFException()))
                    }
                    return (0, Some(Exception("tls13-server: ${err}")))
            }
        }
        let avail = appPending()
        let n = if (avail < length) { avail } else { length }
        buffer[offset..(offset + n)] = appBuf[appStart..(appStart + n)]
        appStart = appStart + n
        if (appStart == appEnd) {
            appStart = 0
            appEnd = 0
        }
        (Int64(n), None)
    }

    func rotateReadKeys(): Unit {
        match (rLayer) {
            case Some(l) => appReadSecret = l.read.updateFromSecret(appReadSecret)
            case None => ()
        }
    }

    func rotateWriteKeys(): Unit {
        match (wLayer) {
            case Some(l) => appWriteSecret = l.write.updateFromSecret(appWriteSecret)
            case None => ()
        }
    }

    func sendKeyUpdate(requestUpdate: Int64): Bool {
        let msg = handshakeMsg(HS_KEY_UPDATE, encodeKeyUpdate(requestUpdate))
        match (wLayer) {
            case None => fail("no write keys")
            case Some(_) =>
                emit(sealNow(CT_HANDSHAKE, msg, 0))
                emitFlush()
        }
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        if (offset < 0 || offset + length > buffer.size) {
            return (0, Some(IllegalArgumentException("tls13-server: write buffer out of range")))
        }
        if (!appDone) {
            return (0, Some(Exception("tls13-server: write before handshake completion")))
        }
        match (wLayer) {
            case None => (0, Some(Exception("tls13-server: no application keys")))
            case Some(l) =>
                let w = l.write
                // RFC 8446 §5.1：单条记录明文上限 16384，大写入必须切片。
                // 就地分片封装进写方向复用缓冲，省掉一次等长明文拷贝。
                let (wire, wn) = w.sealWire(CT_APP_DATA, buffer, offset, length, MAX_PLAINTEXT)
                if (writeAllFrom(wire, 0, wn)) {
                    (Int64(length), None)
                } else {
                    (0, Some(Exception("tls13-server: ${cfg.lastError}")))
                }
        }
    }

    public func Close(): Unit {
        if (closed) {
            return
        }
        closed = true
        match (wLayer) {
            case Some(l) =>
                let _ = writeAll(l.sealOne(CT_ALERT, alertBytes(ALERT_WARNING, ALERT_CLOSE_NOTIFY)))
            case None => ()
        }
        inner.Close()
    }

    public func LocalAddr(): net.Addr {
        inner.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        inner.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        inner.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        inner.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        inner.SetWriteDeadline(t)
    }
}

/// REALITY 复用目标 ServerHello 时的扩展**规范化**（对照 utls
/// handshake_messages.go:780-880 marshal + 905-1035 unmarshal 的一次往返）。
///
/// Go 的 realityServerHandshakeStateTLS13 不搬运标 SH 的原始字节，而是
/// `hs.hello.unmarshal(...)` 折成结构体、改掉 serverShare.data、再 `marshal()`
/// 写出。这一次往返有三件可观测的后果，本函数逐条复现：
///   1) 扩展**顺序**变成 marshal 的固定顺序（下面 out 的添加顺序）；
///   2) **未知扩展被丢弃**（unmarshal 的 default 分支只 continue）；
///   3) 若干扩展体被**规范化**：alpn 只留第一条协议、supported_versions 只留一个
///      u16、psk 只留 u16、status_request/session_ticket/extended_master_secret/
///      server_name 一律空体。
/// 返回 None 表示模板过不了 Go 的 unmarshal 校验（重复扩展、长度不精确、
/// key_share 是 HRR 的两字节形式……），调用方按 Go 的 `break f` 走回退转发。
public func shExtGoOrder(t: ServerHelloMsg, keyShareBody: Array<Byte>): Option<Array<ParsedExt>> {
    let out = ArrayList<ParsedExt>()
    let seen = ArrayList<Int64>()
    for (e in t.exts) {
        if (seen.contains(e.extType)) {
            return None // Go: seenExts[extension] -> return false
        }
        seen.add(e.extType)
    }
    // 空体三件套：Go 的 unmarshal 不消费 extData，靠末尾的 !extData.Empty() 兜底，
    // 所以带任何数据都算不合规。
    match (t.ext(EXT_STATUS_REQUEST)) {
        case None => ()
        case Some(e) =>
            if (e.data.size != 0) {
                return None
            }
            out.add(ParsedExt(EXT_STATUS_REQUEST, Array<Byte>(0, repeat: 0)))
    }
    match (t.ext(EXT_SESSION_TICKET)) {
        case None => ()
        case Some(e) =>
            if (e.data.size != 0) {
                return None
            }
            out.add(ParsedExt(EXT_SESSION_TICKET, Array<Byte>(0, repeat: 0)))
    }
    match (t.ext(EXT_EXTENDED_MASTER_SECRET)) {
        case None => ()
        case Some(e) =>
            if (e.data.size != 0) {
                return None
            }
            out.add(ParsedExt(EXT_EXTENDED_MASTER_SECRET, Array<Byte>(0, repeat: 0)))
    }
    match (t.ext(EXT_RENEGOTIATION_INFO)) {
        case None => ()
        case Some(e) =>
            let c = Cursor(e.data, 0)
            let r = c.opaque8()
            if (c.bad || c.left() != 0) {
                return None
            }
            out.add(ParsedExt(EXT_RENEGOTIATION_INFO, withLen8(r)))
    }
    match (t.ext(EXT_ALPN)) {
        case None => ()
        case Some(e) =>
            // ProtocolList 必须正好一条非空协议，且没有尾随字节
            let c = Cursor(e.data, 0)
            let list = c.opaque16()
            let d = Cursor(list, 0)
            let p = d.opaque8()
            if (c.bad || d.bad || p.size == 0 || d.left() != 0 || c.left() != 0) {
                return None
            }
            out.add(ParsedExt(EXT_ALPN, withLen16(withLen8(p))))
    }
    match (t.ext(EXT_SCT)) {
        case None => ()
        case Some(e) =>
            let c = Cursor(e.data, 0)
            let list = c.opaque16()
            let d = Cursor(list, 0)
            let items = ArrayList<Array<Byte>>()
            var flat = ArrayList<Byte>()
            while (d.left() > 0) {
                let sct = d.opaque16()
                if (d.bad || sct.size == 0) {
                    return None
                }
                items.add(sct)
                for (x in withLen16(sct)) {
                    flat.add(x)
                }
            }
            if (c.bad || c.left() != 0 || items.size == 0) {
                return None
            }
            // SignedCertificateTimestampList ::= SCT_List，每项 opaque16；
            // 扩展体 = u16(总长) || SCT_List
            out.add(ParsedExt(EXT_SCT, withLen16(flat.toArray())))
    }
    match (t.ext(EXT_SUPPORTED_VERSIONS)) {
        case None => ()
        case Some(e) =>
            let c = Cursor(e.data, 0)
            let v = c.u16()
            if (c.bad || c.left() != 0) {
                return None
            }
            out.add(ParsedExt(EXT_SUPPORTED_VERSIONS, u16Bytes(v)))
    }
    // key_share：形态必须是"服务端已选"的那一种（两字节的是 HRR，Go 的
    // serverShare.group 会是 0，reality.go 的采集校验直接 break f）。
    match (t.ext(EXT_KEY_SHARE)) {
        case None => return None
        case Some(e) =>
            let c = Cursor(e.data, 0)
            let g = c.u16()
            let d = c.opaque16()
            if (c.bad || c.left() != 0) {
                return None
            }
            if (g == GROUP_X25519 && d.size != 32) {
                return None
            }
            // X25519MLKEM768 = mlkem.CiphertextSize768(1088) + 32
            if (g == 0x11ec && d.size != 1120) {
                return None
            }
            if (g != GROUP_X25519 && g != 0x11ec) {
                return None
            }
            out.add(ParsedExt(EXT_KEY_SHARE, keyShareBody))
    }
    match (t.ext(EXT_PRE_SHARED_KEY)) {
        case None => ()
        case Some(e) =>
            let c = Cursor(e.data, 0)
            let v = c.u16()
            if (c.bad || c.left() != 0) {
                return None
            }
            out.add(ParsedExt(EXT_PRE_SHARED_KEY, u16Bytes(v)))
    }
    match (t.ext(EXT_COOKIE)) {
        case None => ()
        case Some(e) =>
            let c = Cursor(e.data, 0)
            let ck = c.opaque16()
            if (c.bad || c.left() != 0 || ck.size == 0) {
                return None
            }
            out.add(ParsedExt(EXT_COOKIE, withLen16(withLen16(ck))))
    }
    match (t.ext(EXT_SUPPORTED_POINTS)) {
        case None => ()
        case Some(e) =>
            let c = Cursor(e.data, 0)
            let p = c.opaque8()
            if (c.bad || c.left() != 0 || p.size == 0) {
                return None
            }
            out.add(ParsedExt(EXT_SUPPORTED_POINTS, withLen16(withLen8(p))))
    }
    match (t.ext(EXT_ENCRYPTED_CLIENT_HELLO)) {
        case None => ()
        case Some(e) => out.add(ParsedExt(EXT_ENCRYPTED_CLIENT_HELLO, e.data))
    }
    match (t.ext(EXT_SERVER_NAME)) {
        case None => ()
        case Some(e) =>
            if (e.data.size != 0) {
                return None
            }
            out.add(ParsedExt(EXT_SERVER_NAME, Array<Byte>(0, repeat: 0)))
    }
    Some(out.toArray())
}

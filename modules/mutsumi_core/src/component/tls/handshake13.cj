package mutsumi_core.component.tls

// TLS 1.3 客户端握手状态机（批 150-D，对照 Go crypto/tls 的 TLS 1.3 分支：
// client_handshake_state.go / client_tls13_messages.go / key_schedule.go）。
//
// 为什么必须自己写：REALITY 要求"先把 ClientHello 造好、就地改写 session_id、再发出去"，
// 并且要在握手过程中拿到中间密钥；OpenSSL 的常规 SSL_connect 两头都做不到
// （tls.cj 顶部说明过：client_hello_cb 只在服务端侧）。本文件只做"标准 TLS 1.3 客户端"，
// REALITY 专有的 session_id 走私与 HMAC 核验在 reality.cj。
//
// 三条纪律：
//   1) 任何越界/协议违例都置 lastError 并返回失败，不 panic：对端字节不可信。
//   2) 记录边界与消息边界无关（REALITY 服务端按目标站点的记录长度镜像发包），
//      所以读侧一律 RecordScanner + MessageAssembler 两级切分。
//   3) 密钥只在**记录边界**切换（pendingLayer 延迟到下一条记录生效）。ServerHello
//      那条记录里不许有别的握手字节（RFC 8446 §4.1.3 + Go 同法）；而含 ServerFinished
//      的记录可以合法地再带几条握手消息（票据在下一条记录才是应用密钥），所以
//      立即切层会把它们当成应用数据解错——这就是延迟切换存在的原因。
//
// 与 Go 的已知差异（同步记进 tracking/AUDIT.md）：
//   - key_share 只支持 X25519(0x001d)。指纹表里其它组的 key_share 条目会被剥掉
//     （supported_groups 保持原样）；服务器若因此发 HelloRetryRequest 索要别的组，
//     本实现明确失败——Go 会用该组重播。实践中 REALITY/公网服务端都优先选 X25519。
//   - 不做证书链校验（仓颉 std 无 x509 验证器）。REALITY 的 Ed25519 HMAC 核验不受影响；
//     认证失败后的伪装流量路径把 allowUnverifiableCertVerify 打开（那条连接只用来发
//      mimicry 请求、随即丢弃，不承载用户数据）。不要拿本文件替代 tls.cj 做普通 TLS。
//   - CertificateVerify 只认 Ed25519（mihomo REALITY 服务端恒用 Ed25519）；
//     RSA/ECDSA/PSS 方案默认拒绝，allowUnverifiableCertVerify 可放开用于互操作调试。
//   - HelloRetryRequest 之后的第二份 ClientHello 会重新执行 mangle。Go 只在握手前改写
//     一次，重播带的是"未加密的走私 sid"；我们重算一份自洽的密文，服务端照样能核验通过。
//     REALITY 服务端的 key_share 恒含 X25519，实践中不会触发 HRR。

import std.collection.ArrayList
import std.crypto.digest.Digest

import mutsumi_base.common.crypto.{MLKEM768_CT_SIZE, MLKEM768_EK_SIZE, MLKEM768_SEED_SIZE,
    MLKEM768_SHARED_KEY_SIZE, Mlkem768, SHA256, cryptoRand, ed25519Verify, x25519Keypair,
    x25519Public, x25519Shared}
import mutsumi_base.common.io
import mutsumi_base.common.net

/// 握手阶段。PHASE_PLAIN：ServerHello 之前；PHASE_HANDSHAKE：握手段密钥；
/// PHASE_APP：主密钥（含 NewSessionTicket/KeyUpdate）。
public const PHASE_PLAIN: Int64 = 0
public const PHASE_HANDSHAKE: Int64 = 1
public const PHASE_APP: Int64 = 2

/// X25519 的 NamedGroup 码点（TLS 注册表；uTLS 指纹表里出现的是 0x001d）。
public const GROUP_X25519: Int64 = 0x001d

/// CertificateVerify 的签名内容前缀（RFC 8446 §4.4.3：64 个 0x20 + 标签 + 0x00）。
public func certVerifyHeader(label: String): Array<Byte> {
    concat([Array<Byte>(64, repeat: UInt8(0x20)), label.toArray(), [UInt8(0)]])
}

public func serverCertVerifyLabel(): Array<Byte> {
    certVerifyHeader("TLS 1.3, server CertificateVerify")
}

public func clientCertVerifyLabel(): Array<Byte> {
    certVerifyHeader("TLS 1.3, client CertificateVerify")
}

/// 握手配置（同时是诊断出口：Option 只表达成败，失败原因放这里）。
/// mangle/verifyPeer 用普通函数字段而非 Option——状态机里不必到处判 None，
/// 且默认值"什么都不做/不认可"正好落在安全侧。
public class HandshakeConfig {
    public var serverName = ""
    public var fingerprint = "chrome"

    // REALITY：false 时剥离 X25519MLKEM768（上游注释：老 REALITY 服务端不兼容它）
    public var supportMlkem = false

    // tls.Config.NextProtos 的等价物：空 = 用指纹模板自带的 ALPN。
    public var alpn: Array<String> = Array<String>(0, repeat: "")

    // true = 本连接发的是 **Go 原生 crypto/tls 形状**的 CH（上游 GetFingerprint
    // 命不中时走 tlsC.Client 那条分支，见 component/tls/hello_native.cj）。它同时
    // 决定两件事，逐条对应上游 transport/shadowtls/client.go:186-199：
    //   * 不做 BuildRemovedX25519MLKEM768HandshakeState（剥离只存在于 uTLS 分支）；
    //   * ALPN 严格等于 alpn，空列表就不写 0x0010（uTLS 是模板覆盖 config，相反）。
    public var nativeHelloShape = false

    // 应用数据写侧分片上限（REALITY 的 max_fragment_len 语义；0 = 整条一个记录）
    public var maxFragment: Int64 = 0

    // 随机量注入：空 = 运行期生成。回归测试要逐字节复现握手，故留口子。
    public var random: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var sessionId: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var priv: Array<Byte> = Array<Byte>(0, repeat: 0)
    // X25519MLKEM768 的 ML-KEM 种子（64B = rho||sigma）：空 = 运行期生成。
    // 注入它才能让"同一组注入值 -> 同一份 ClientHello"对 0x11ec 也成立。
    public var mlkemSeed: Array<Byte> = Array<Byte>(0, repeat: 0)
    // GREASE 槽位表（对照 uTLS ApplyPreset 的 greaseSeed）：不足 5 项则运行期随机。
    // 固定它才能让"同一组注入值 -> 同一份 ClientHello"成立（transcript 进而固定）。
    public var grease: Array<Int64> = Array<Int64>(0, repeat: 0)

    // 就地改写 ClientHello（含 4 字节握手头 + session_id 区从偏移 39 起共 32 字节）。
    // 返回这次改写算出的 authKey（REALITY 核验要用；不注入密钥的调用方返回空数组即可）。
    public var mangle: (Array<Byte>, Array<Byte>, Array<Byte>) -> Array<Byte> = { _, _, _ => [] }

    // 对端证书链（DER）+ authKey -> 是否认可。false 则握手判失败（REALITY 认证不通过）。
    public var verifyPeer: (Array<Array<Byte>>, Array<Byte>) -> Bool = { _, _ => false }

    public var allowUnverifiableCertVerify = false

    public var lastError = ""

    public init() {}
}

/// TLS 1.3 客户端连接（对照 Go 的 tls.Conn 客户端半边；单读单写由调用方约束）。
public class Tls13Conn <: net.Conn {
    public let inner: net.Conn
    public let cfg: HandshakeConfig

    private let scanner = RecordScanner()
    private let asm = MessageAssembler()
    private let tr = Transcript()
    private let tmp = Array<Byte>(16384, repeat: 0)
    // 应用数据待交付区：不拷贝，直接指向读方向记录层 scratch.plain 的别名，
    // 由 [appStart, appEnd) 标出尚未交付的区间。只有在上一条记录的应用数据全部
    // 交付之后 Read 才会去读下一条记录，所以解码覆写 scratch.plain 不会踩到未消费数据。
    private var appBuf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var appStart: Int64 = 0
    private var appEnd: Int64 = 0

    private var phase = PHASE_PLAIN
    private var layer: Option<RecordLayer> = None
    private var pendingLayer: Option<RecordLayer> = None
    /// 伪 CCS 只发一次：装握手段密钥时复位（HRR 重试的第二条 hello 也要补一条）。
    private var ccsSent = false
    private var pendingPhase: Int64 = 0
    private var suiteOpt: Option<Tls13Suite> = None
    private var sched: Option<KeySchedule> = None
    private var closed = false

    // ServerHello 之前用指纹预设的 legacy_version（uTLS 同法：记录层版本=legacy 版本）
    var helloRecordVersion: Int64 = 0x0303

    // 握手段/应用段流量秘密（切层时算一次，Finished 与 KeyUpdate 复用同一份，
    // 避免"派生两遍结果不一致"这种最难查的错）
    var clientHsSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    var serverHsSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    var appReadSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    var appWriteSecret: Array<Byte> = Array<Byte>(0, repeat: 0)

    // 最近一条完整握手消息（含 4 字节头）：HRR 要在 transcript 折叠后重新计入
    var lastMessageRaw: Array<Byte> = Array<Byte>(0, repeat: 0)
    var lastFinished: Array<Byte> = Array<Byte>(0, repeat: 0)
    var serverFinishedCtx: Array<Byte> = Array<Byte>(0, repeat: 0)

    // ---- 握手结果（对照 Go ConnectionState 里本仓要用的字段）----
    public var helloRaw: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var priv: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var pub: Array<Byte> = Array<Byte>(0, repeat: 0)
    // X25519MLKEM768 的 ML-KEM 私钥（decapsulation key）。客户端只带 ek，但服务端侧
    // （以及回归对拍）需要整把密钥，故保留对象本身。
    public var mlkemPriv: Option<Mlkem768> = None
    public var authKey: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var peerCerts: Array<Array<Byte>> = Array<Array<Byte>>(0, repeat: [])
    public var serverShareGroup: Int64 = -1
    public var cipherSuiteName = ""
    public var negotiatedAlpn = ""
    public var verifiedPeer = false
    public var sessionTickets: Int64 = 0

    public init(c: net.Conn, conf: HandshakeConfig) {
        inner = c
        cfg = conf
    }

    public func lastError(): String {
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

    /// 读一条完整记录（跨 TCP 读拼接）。EOF/错误返回 None，原因见 lastError。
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

    /// writeAll 的区间版本：记录层现在把密文写进每方向复用的 wire 缓冲，
    /// 只需要交出有效长度即可，不必再为每次 Write 拷一份等长的 wire 数组。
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

    /// 密钥切换在记录边界生效（见文件头纪律 3）
    func applyPendingSwitch(): Unit {
        if (pendingPhase != 0) {
            phase = pendingPhase
            layer = pendingLayer
            pendingPhase = 0
            pendingLayer = None
        }
    }

    /// 把一条记录送进消息累加器（按当前阶段解密并校验外层/内层类型）。
    func feedRecord(rec: Array<Byte>): Bool {
        applyPendingSwitch()
        if (rec.size < RECORD_HEADER_LEN) {
            return fail("record shorter than its header")
        }
        let ctype = Int64(rec[0])
        if (ctype == CT_CHANGE_CIPHER_SPEC) {
            return true // 中间盒兼容用的伪 CCS（RFC 8446 §5），忽略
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
        match (layer) {
            case None => fail("no traffic keys installed")
            case Some(l) =>
                // 就地解封：明文留在读方向 scratch.plain（别名，不分配），
                // 只有 content-type 之前的有效载荷是 payload。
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
                            if (phase != PHASE_APP) {
                                return fail("application data before handshake completion")
                            }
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

    /// 下一条完整握手消息（type, body）：透明处理明文/加密切换与跨记录分片。
    public func nextMessage(): Option<(Int64, Array<Byte>)> {
        while (true) {
            // 读到应用数据就该把控制权交回 Read()：否则 Read 的循环会卡在
            // "等下一条握手消息"上，把已经到手的数据连同 20 秒超时一起吞掉
            // （REALITY 实测：服务端回显先到，客户端却只会往下读记录）。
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
                            lastMessageRaw = msg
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

    /// 读一条期望类型的握手消息：计入 transcript，并留存原始字节（HRR 需要）。
    func expectMsg(want: Int64): Option<Array<Byte>> {
        match (nextMessage()) {
            case None =>
                if (cfg.lastError == "") {
                    cfg.lastError = "handshake truncated while waiting for message type ${want}"
                }
                None
            case Some((t, body)) =>
                if (t != want) {
                    cfg.lastError = "expected handshake message type ${want}, got ${t}"
                    return None
                }
                tr.add(lastMessageRaw)
                Some(body)
        }
    }

    func plainRecordVersion(): Int64 {
        if (phase == PHASE_PLAIN) { helloRecordVersion } else { RECORD_LEGACY_VERSION }
    }

    /// 发送一条握手消息（自动加 4 字节头、按阶段加密、计入 transcript）。
    /// addTranscript=false 只用于 ClientHello——它按"改写后的原文"由 buildHello 计入。
    public func sendHandshake(msgType: Int64, body: Array<Byte>, addTranscript: Bool): Bool {
        let msg = handshakeMsg(msgType, body)
        if (addTranscript) {
            tr.add(msg)
        }
        if (phase == PHASE_PLAIN) {
            return writeAll(plainRecordVer(plainRecordVersion(), CT_HANDSHAKE, msg))
        }
        match (layer) {
            case None => fail("no write keys installed")
            case Some(l) =>
                // RFC 8446 §5 + utls 的发包脚本：第一条受保护记录之前补一条
                // change_cipher_spec（14 03 03 00 01 01）给中间盒看。REALITY 服务端
                // 读客户端飞行时同样按这个形状走（实测：少了它，服务端回完飞行
                // 就对我们的应用数据报 alert）。
                if (!ccsSent) {
                    ccsSent = true
                    let one = Array<Byte>(1, repeat: UInt8(1))
                    if (!writeAll(plainRecordVer(RECORD_LEGACY_VERSION,
                        CT_CHANGE_CIPHER_SPEC, one))) {
                        return false
                    }
                }
                writeAll(l.sealOne(CT_HANDSHAKE, msg))
        }
    }

    // ---- ClientHello ----

    /// 剥掉无法真算的 key_share 条目（只留 GREASE 槽位、X25519 与 X25519MLKEM768）。
    /// 0x11ec 现在算得出（批 154-I 的纯仓颉 ML-KEM-768），剥掉反而会让 CH 形状与上游不符。
    /// supported_groups 不动：key_share 少于 supported_groups 是 RFC 8446 §4.2.8 允许的。
    public static func stripUnknownShares(p: HelloPreset): HelloPreset {
        let exts = ArrayList<ChExtSpec>()
        for (e in p.exts) {
            if (e.kind == KIND_KEYSHARE) {
                let gs = ArrayList<Int64>()
                let ls = ArrayList<Int64>()
                for (i in 0..e.a.size) {
                    let g = e.a[i]
                    if (isGreaseSlot(g) || g == GROUP_X25519 || g == GROUP_X25519MLKEM768) {
                        gs.add(g)
                        ls.add(e.b[i])
                    }
                }
                exts.add(ChExtSpec(e.extType, e.kind, e.data, gs.toArray(), ls.toArray()))
            } else {
                exts.add(e)
            }
        }
        HelloPreset(p.name, p.legacyVersion, p.suites, p.comps, exts.toArray(),
                    p.shuffles, rv: p.recordVersion)
    }

    /// 指纹 -> 实际要发的预设。对照上游：GetFingerprint 命不中（空 / "none" / 未知）
    /// 时不发 uTLS Hello，而是走 Go 原生 crypto/tls —— 即 nativeHelloPreset 的形状；
    /// 那条分支既没有 X25519MLKEM768 剥离，也不存在"模板 ALPN 覆盖 config"。
    func presetForHandshake(): HelloPreset {
        var p = resolveFingerprintPreset(cfg.fingerprint)
        if (!cfg.supportMlkem && !cfg.nativeHelloShape) {
            p = removeMlkemGroup(p)
        }
        if (cfg.alpn.size > 0) {
            p = withAlpn(p, cfg.alpn)
        } else if (cfg.nativeHelloShape) {
            p = withoutAlpn(p)
        }
        Tls13Conn.stripUnknownShares(p)
    }

    /// 按预设实际要发的 key_share 组注入真材料（对照 utls State13.KeyShareKeys 的
    /// Ecdhe / MlkemEcdhe）：0x11ec 的数据是 MLKEM768 ek(1184) || x25519 pub(32)，
    /// 尾部 32 字节与独立的 0x001d 条目是**同一把** X25519 公钥（Go 侧 peerPub=data[1184:]）。
    func injectShares(input: HelloInput, p: HelloPreset): Bool {
        var needMlkem = false
        for (e in p.exts) {
            if (e.kind == KIND_KEYSHARE) {
                for (i in 0..e.a.size) {
                    if (e.a[i] == GROUP_X25519MLKEM768 && e.b[i] == MLKEM768_EK_SIZE + 32) {
                        needMlkem = true
                    }
                }
            }
        }
        input.keyGroups = [GROUP_X25519]
        input.keyShares = [Some(pub)]
        if (needMlkem) {
            let seed = if (cfg.mlkemSeed.size == MLKEM768_SEED_SIZE) {
                cfg.mlkemSeed
            } else {
                cryptoRand(MLKEM768_SEED_SIZE)
            }
            match (Mlkem768.generateKey(seed)) {
                case None => return fail("mlkem768 keygen failed")
                case Some(k) =>
                    mlkemPriv = Some(k)
                    let ek = k.encapsulationKey()
                    input.keyGroups = [GROUP_X25519MLKEM768, GROUP_X25519]
                    input.keyShares = [Some(concat([ek, pub])), Some(pub)]
            }
        }
        true
    }

    /// 构造 ClientHello（对照 uTLS BuildHandshakeState + mihomo reality.go 的 mangle）：
    /// 结果含 4 字节握手头，存进 helloRaw 并入 transcript，由 start() 发送。
    public func buildHello(): Bool {
        let p = presetForHandshake()
        helloRecordVersion = p.recordVersion
        let input = HelloInput()
        input.serverName = cfg.serverName
        input.random = if (cfg.random.size == 32) { cfg.random } else { cryptoRand(32) }
        input.sessionId = if (cfg.sessionId.size == 32) { cfg.sessionId } else { cryptoRand(32) }
        input.grease = if (cfg.grease.size >= 5) { cfg.grease } else { randomGreasePool() }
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
        if (!injectShares(input, p)) {
            return false
        }
        helloRaw = buildHelloBody(p, input)
        authKey = cfg.mangle(helloRaw, priv, pub)
        // session_id 长度域必须是 32（REALITY 只改内容、不改结构）
        if (helloRaw.size < 71 || Int64(helloRaw[38]) != 32) {
            return fail("mangled ClientHello has an unexpected session_id field")
        }
        tr.add(helloRaw)
        true
    }

    /// 发送 ClientHello（明文记录）。
    public func start(): Bool {
        if (helloRaw.size == 0 && !buildHello()) {
            return false
        }
        writeAll(plainRecordVer(plainRecordVersion(), CT_HANDSHAKE, helloRaw))
    }

    /// HelloRetryRequest 之后重播：折叠 transcript、换一组临时密钥再发一份 ClientHello。
    /// RFC 8446 §4.2.8：第二份的 key_share 只带 requested_group，session_id 用回声值。
    func retryHello(s: Tls13Suite): Bool {
        if (serverShareGroup != GROUP_X25519 && serverShareGroup != GROUP_X25519MLKEM768) {
            return fail("HelloRetryRequest asks for group 0x${hex2(serverShareGroup)}; this port only computes X25519 and X25519MLKEM768")
        }
        tr.markHelloRetryRequest(s.hash())
        tr.add(lastMessageRaw) // mark 已清空缓冲区，HRR 本身要重新计入
        let p0 = presetForHandshake()
        let input = HelloInput()
        input.serverName = cfg.serverName
        input.random = cryptoRand(32)
        input.sessionId = retrySessionId
        input.grease = randomGreasePool()
        match (x25519Keypair()) {
            case None => return fail("x25519 keygen failed while retrying")
            case Some((pv, pb)) =>
                priv = pv
                pub = pb
        }
        // 服务端点名 0x11ec 时要重新生成一把 ML-KEM 密钥（Go 侧 keyShares() 重来一遍）
        mlkemPriv = None
        let p = restrictKeyShare(p0, serverShareGroup)
        if (!injectShares(input, p)) {
            return false
        }
        helloRaw = buildHelloBody(p, input)
        authKey = cfg.mangle(helloRaw, priv, pub)
        if (helloRaw.size < 71 || Int64(helloRaw[38]) != 32) {
            return fail("mangled retry ClientHello has an unexpected session_id field")
        }
        tr.add(helloRaw)
        phase = PHASE_PLAIN
        layer = None
        pendingPhase = 0
        pendingLayer = None
        writeAll(plainRecordVer(helloRecordVersion, CT_HANDSHAKE, helloRaw))
    }

    var retrySessionId: Array<Byte> = Array<Byte>(0, repeat: 0)

    // ---- 完整握手 ----

    /// 处理一轮 ServerHello。返回 0=失败（原因见 lastError），1=密钥就绪，2=收到 HRR。
    func handleServerHello(): Int64 {
        var status: Int64 = 0
        match (expectMsg(HS_SERVER_HELLO)) {
            case None => status = 0
            case Some(body) =>
                match (parseServerHello(lastMessageRaw)) {
                    case None => fail("cannot parse ServerHello")
                    case Some(sh) =>
                        match (tls13SuiteById(sh.cipherSuite)) {
                            case None => fail("server chose unsupported cipher suite 0x${hex2(sh.cipherSuite)}")
                            case Some(s) =>
                                suiteOpt = Some(s)
                                cipherSuiteName = s.name
                                serverShareGroup = sh.keyShareGroup
                                retrySessionId = sh.sessionId
                                if (sh.isRetryRequest) {
                                    status = if (retryHello(s)) { 2 } else { 0 }
                                } else if (establish(sh, s)) {
                                    status = 1
                                }
                        }
                }
        }
        status
    }

    /// ServerHello -> 握手段密钥（对照 Go establishKeys + deriveTrafficKeys）。
    /// 混合组（X25519MLKEM768，RFC 9849）：服务端 key_share = ML-KEM 密文(1088) ||
    /// x25519(32)，共享密钥 = mlkemDecaps(ct) || x25519Shared(priv, peer)（顺序与
    /// Go hybridKeyExchange.clientSharedSecret 的 X25519MLKEM768 分支一致）。
    func establish(sh: ServerHelloMsg, s: Tls13Suite): Bool {
        let hybrid = sh.keyShareGroup == GROUP_X25519MLKEM768
        if (!hybrid && sh.keyShareGroup != GROUP_X25519) {
            return fail("server selected key share group 0x${hex2(sh.keyShareGroup)}; this port only computes X25519 and X25519MLKEM768")
        }
        let wantLen = if (hybrid) { MLKEM768_CT_SIZE + 32 } else { 32 }
        if (sh.keyShareData.size != wantLen) {
            return fail("server key share for group 0x${hex2(sh.keyShareGroup)} has length ${sh.keyShareData.size}, want ${wantLen}")
        }
        let xPeer = if (hybrid) {
            Array<Byte>(32, { i => sh.keyShareData[MLKEM768_CT_SIZE + i] })
        } else {
            sh.keyShareData
        }
        // 混合组先解 ML-KEM：失败即终止，不必再算 X25519（Go 也是两路各自返回 error）
        var mss: Array<Byte> = Array<Byte>(0, repeat: 0)
        if (hybrid) {
            match (mlkemPriv) {
                case None => return fail("server selected X25519MLKEM768 but no ML-KEM key was generated")
                case Some(mk) =>
                    match (mk.decapsulate(sh.keyShareData[0..MLKEM768_CT_SIZE])) {
                        case None => return fail("mlkem768 decapsulation of the server share failed")
                        case Some(v) =>
                            if (v.size != MLKEM768_SHARED_KEY_SIZE) {
                                return fail("mlkem768 shared secret has length ${v.size}")
                            }
                            mss = v
                    }
            }
        }
        match (x25519Shared(priv, xPeer)) {
            case None => fail("x25519 ECDH with the server share failed")
            case Some(ecdhe) =>
                let secret = if (hybrid) { concat([mss, ecdhe]) } else { ecdhe }
                let k = KeySchedule.fresh(s)
                k.intoHandshake(secret)
                sched = Some(k)
                clientHsSecret = k.clientHandshakeTraffic(tr.bytes())
                serverHsSecret = k.serverHandshakeTraffic(tr.bytes())
                switchToHandshakeKeys(RecordLayer.fromSecrets(s, clientHsSecret, serverHsSecret))
        }
    }

    /// ServerHello 之后切握手段：同记录里不许再有别的握手消息。
    public func switchToHandshakeKeys(l: RecordLayer): Bool {
        if (asm.pending() != 0) {
            return fail("handshake data coalesced with ServerHello in one record")
        }
        ccsSent = false
        pendingLayer = Some(l)
        pendingPhase = PHASE_HANDSHAKE
        true
    }

    public func switchToAppKeys(l: RecordLayer): Bool {
        pendingLayer = Some(l)
        pendingPhase = PHASE_APP
        true
    }

    public func handshake(): Bool {
        if (!start()) {
            return false
        }
        var st = handleServerHello()
        var rounds: Int64 = 0
        while (st == 2) {
            rounds = rounds + 1
            if (rounds > 4) {
                return fail("too many HelloRetryRequest round-trips")
            }
            st = handleServerHello()
        }
        if (st != 1) {
            return false
        }
        serverFlight()
    }

    /// 握手段之后的服务端消息序列：EE、Certificate、CertificateVerify、Finished。
    /// transcript 的计入时机按每条消息的语义定（CertVerify 的签名内容必须在计入之前算）。
    func serverFlight(): Bool {
        var done = false
        var guard: Int64 = 0
        while (!done) {
            guard = guard + 1
            if (guard > 64) {
                return fail("server flight longer than 64 messages")
            }
            match (nextMessage()) {
                case None => return false
                case Some((t, body)) =>
                    if (t == HS_ENCRYPTED_EXTENSIONS) {
                        tr.add(lastMessageRaw)
                        if (!onEncryptedExtensions(body)) {
                            return false
                        }
                    } else if (t == HS_CERTIFICATE) {
                        tr.add(lastMessageRaw)
                        if (!onCertificate(body)) {
                            return false
                        }
                    } else if (t == HS_CERTIFICATE_VERIFY) {
                        if (!onCertVerify(body)) {
                            return false
                        }
                        tr.add(lastMessageRaw)
                    } else if (t == HS_FINISHED) {
                        // 服务端 Finished 的 Handshake Context = CH..CertificateVerify
                        serverFinishedCtx = tr.hashOf(hashOfSuite())
                        if (!onFinished(body)) {
                            return false
                        }
                        tr.add(lastMessageRaw)
                        done = true
                    } else {
                        return fail("unexpected handshake message ${t} during the server flight")
                    }
            }
        }
        finishClient()
    }

    /// 校验服务端 Finished、发出客户端 Finished、推进主密钥段。
    func finishClient(): Bool {
        match (sched) {
            case None => return fail("no key schedule")
            case Some(k) =>
                match (currentSuite()) {
                    case None => return fail("no cipher suite")
                    case Some(s) =>
                        let want = k.calcFinished(k.finishedKey(serverHsSecret), serverFinishedCtx)
                        let got = lastFinished
                        if (want.size != got.size) {
                            return fail("server Finished verify_data length ${got.size} != ${want.size}")
                        }
                        for (i in 0..want.size) {
                            if (want[i] != got[i]) {
                                return fail("server Finished verify_data mismatch")
                            }
                        }
                        // 客户端 Finished 的上下文含服务端 Finished（已计入 transcript）
                        let cv = k.calcFinished(k.finishedKey(clientHsSecret), tr.hashOf(s.hash()))
                        // 应用段密钥的上下文只到**服务端 Finished**（RFC 8446 §7.1，
                        // utls handshake_client_tls13.go:905-910 的注释就是
                        // "Derive secrets that take context through the server Finished"）。
                        // 必须在把客户端自己的 Finished 计入 transcript 之前取快照，
                        // 否则两侧应用段密钥不一致：握手能过、一发数据就报 alert。
                        let apCtx = tr.bytes()
                        if (!sendHandshake(HS_FINISHED, cv, true)) {
                            return false
                        }
                        k.intoMaster()
                        appWriteSecret = k.clientApplicationTraffic(apCtx)
                        appReadSecret = k.serverApplicationTraffic(apCtx)
                        switchToAppKeys(RecordLayer.fromSecrets(s, appWriteSecret, appReadSecret))
                        // 写完 Finished 就必须切到主密钥段：密钥切换的正常时机是"下一条
                        // 收到的记录"（applyPendingSwitch），但 REALITY 这类服务端发完自己的
                        // 飞行就不再发任何东西，客户端紧接着要写应用数据 —— 若不立即生效，
                        // phase 会永远停在握手段，Write/Read 一律报 "before handshake completion"。
                        // 服务端在 Finished 之后只会发 NewSessionTicket/KeyUpdate，都已是主密钥，
                        // 所以读侧同时切换也是安全的。
                        applyPendingSwitch()
                        true
                }
        }
    }

    // ---- 服务端消息处理（单独成方法，便于测试逐段断言）----

    /// EncryptedExtensions：只取 ALPN（h2 还是 http/1.1 要给上层）。
    public func onEncryptedExtensions(body: Array<Byte>): Bool {
        match (parseEncryptedExtensions(body)) {
            case None => fail("cannot parse EncryptedExtensions")
            case Some(exts) =>
                match (findExt(exts, EXT_ALPN)) {
                    case None => true
                    case Some(e) =>
                        // Go 侧同法（utls handshake_messages.go:1122-1132）：
                        // extension_data = u16 ProtocolList || (u8 ProtocolName)，
                        // 且 TLS 1.3 只允许**一条**协议、列表不得有尾随字节。
                        let c = Cursor(e.data, 0)
                        let list = c.opaque16()
                        let d = Cursor(list, 0)
                        let p = d.opaque8()
                        if (!c.bad && !d.bad && p.size > 0 && d.left() == 0 && c.left() == 0) {
                            negotiatedAlpn = String.fromUtf8(p)
                        }
                        true
                }
        }
    }

    /// Certificate：交给 cfg.verifyPeer 记账（REALITY 的 Ed25519 HMAC 核验在那里）。
    /// 不通过也**不中断握手**——上游 reality.go 的 verifier 就是这么排的：
    /// VerifyConnection 只在 HMAC 命中时置 verified，否则继续走 x509 校验；校验成功后
    /// 才在握手之外触发伪装流量（fallback 要在已建立的 TLS 上发 h2c 请求，
    /// 握手一断就没法伪装了）。所以这里只记录 verifiedPeer，交给调用方决断。
    public func onCertificate(body: Array<Byte>): Bool {
        match (parseCertificateMsg(body)) {
            case None => return fail("cannot parse Certificate")
            case Some(m) =>
                peerCerts = m.certs.toArray()
                if (peerCerts.size == 0) {
                    return fail("server sent an empty certificate chain")
                }
                verifiedPeer = cfg.verifyPeer(peerCerts, authKey)
                true
        }
    }

    /// CertificateVerify：Ed25519 走真验证，其余按配置决定。
    /// 必须在把本消息计入 transcript 之前调用（签名内容是 CH..Certificate 的哈希）。
    public func onCertVerify(body: Array<Byte>): Bool {
        match (parseCertVerify(body)) {
            case None => return fail("cannot parse CertificateVerify")
            case Some(cv) =>
                match (parseCertDer(firstCert())) {
                    case None => return fail("cannot parse the peer leaf certificate")
                    case Some(info) =>
                        if (cv.scheme == SIG_ED25519) {
                            if (!info.isEd25519()) {
                                return fail("CertificateVerify says ed25519 but the leaf SPKI is not an Ed25519 key")
                            }
                            let content = concat([serverCertVerifyLabel(), tr.hashOf(hashOfSuite())])
                            if (!ed25519Verify(info.pubKey, content, cv.signature)) {
                                return fail("CertificateVerify signature is invalid")
                            }
                            return true
                        }
                        if (cfg.allowUnverifiableCertVerify) {
                            return true
                        }
                        fail("CertificateVerify scheme 0x${hex2(cv.scheme)} is not verifiable here (Ed25519 only)")
                }
        }
    }

    /// Finished：留存 verify_data，比对在 finishClient 里做（那时才有序列号上下文）。
    public func onFinished(body: Array<Byte>): Bool {
        match (parseFinished(body)) {
            case None => fail("cannot parse Finished")
            case Some(v) =>
                lastFinished = v
                true
        }
    }

    public func firstCert(): Array<Byte> {
        if (peerCerts.size == 0) {
            return Array<Byte>(0, repeat: 0)
        }
        peerCerts[0]
    }

    public func currentSuite(): Option<Tls13Suite> {
        suiteOpt
    }

    public func hashOfSuite(): Digest {
        match (suiteOpt) {
            case None => SHA256()
            case Some(s) => s.hash()
        }
    }

    public func transcript(): Transcript {
        tr
    }

    // ---- net.Conn：应用数据 ----

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        if (offset < 0 || offset + length > buffer.size) {
            return (0, Some(IllegalArgumentException("tls13: read buffer out of range")))
        }
        if (phase != PHASE_APP) {
            return (0, Some(Exception("tls13: read before handshake completion")))
        }
        while (appPending() == 0) {
            match (nextMessage()) {
                case Some((t, body)) =>
                    if (t == HS_NEW_SESSION_TICKET) {
                        sessionTickets = sessionTickets + 1
                    } else if (t == HS_KEY_UPDATE) {
                        match (parseKeyUpdate(body)) {
                            case None => return (0, Some(Exception("tls13: malformed KeyUpdate")))
                            case Some(req) =>
                                rotateReadKeys()
                                if (req == KEY_UPDATE_REQUESTED) {
                                    if (!sendKeyUpdate(KEY_UPDATE_NOT_REQUESTED)) {
                                        return (0, Some(Exception("tls13: ${cfg.lastError}")))
                                    }
                                    rotateWriteKeys()
                                }
                        }
                    } else if (t != HS_FINISHED) {
                        return (0, Some(Exception("tls13: unexpected post-handshake message ${t}")))
                    }
                case None =>
                    if (appPending() > 0) {
                        // nextMessage 是因为收到应用数据才停的，不是错误
                        continue
                    }
                    let err = cfg.lastError
                    cfg.lastError = ""
                    if (err.indexOf("unexpected EOF").isSome() || closed) {
                        return (0, Some(io.EOFException()))
                    }
                    return (0, Some(Exception("tls13: ${err}")))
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

    /// KeyUpdate 读侧：application_traffic_secret_{N+1} =
    /// Derive-Secret(application_traffic_secret_N, "traffic upd", "")（RecordKeys 里同式）。
    func rotateReadKeys(): Unit {
        match (layer) {
            case Some(l) => appReadSecret = l.read.updateFromSecret(appReadSecret)
            case None => ()
        }
    }

    func rotateWriteKeys(): Unit {
        match (layer) {
            case Some(l) => appWriteSecret = l.write.updateFromSecret(appWriteSecret)
            case None => ()
        }
    }

    func sendKeyUpdate(requestUpdate: Int64): Bool {
        sendHandshake(HS_KEY_UPDATE, encodeKeyUpdate(requestUpdate), false)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        if (offset < 0 || offset + length > buffer.size) {
            return (0, Some(IllegalArgumentException("tls13: write buffer out of range")))
        }
        if (phase != PHASE_APP) {
            return (0, Some(Exception("tls13: write before handshake completion")))
        }
        match (layer) {
            case None => (0, Some(Exception("tls13: no application keys")))
            case Some(l) =>
                // RFC 8446 §5.1 的单条记录明文上限是 16384：即使没配 max-fragment-size
                // 也必须按 16384 切，否则大写入会发出一条约 32KB 的非法记录，
                // 服务端直接回 alert 并 reset（实测如此）。
                let cap = if (cfg.maxFragment > 0) { cfg.maxFragment } else { MAX_PLAINTEXT }
                // 就地分片封装进写方向复用缓冲：旧写法先 Array<Byte>(length) 拷一份明文，
                // 再让记录层每帧各拷一轮；现在只剩记录层组装 inner 的那一次。
                let (wire, wn) = l.write.sealWire(CT_APP_DATA, buffer, offset, length, cap)
                if (writeAllFrom(wire, 0, wn)) {
                    (Int64(length), None)
                } else {
                    (0, Some(Exception("tls13: ${cfg.lastError}")))
                }
        }
    }

    public func Close(): Unit {
        if (closed) {
            return
        }
        closed = true
        match (layer) {
            case Some(l) =>
                // 尽力而为：对端可能已断开，失败不影响本端关闭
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

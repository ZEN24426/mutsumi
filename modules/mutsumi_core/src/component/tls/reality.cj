package mutsumi_core.component.tls

// REALITY 客户端（批 150-D，对照 mihomo-new/component/tls/reality.go）。
//
// 分工：handshake13.cj 只写"标准 TLS 1.3 客户端"，本文件写 REALITY 专有的三件事——
//   1) session_id 走私：把 32 字节 sid（时间戳 + short_id + 强制头）用
//      AES-256-GCM(authKey) 加密后塞进 ClientHello 的 session_id 域；
//   2) 核验：服务端自签证书的 Ed25519 公钥满足 HMAC-SHA512(authKey, pub) == 证书签名，
//      即认定对面是真 REALITY 服务；
//   3) 认证失败时的伪装回退（realityClientFallback）：在已经握好的 TLS 上发一条
//      h2c GET，让抓包者看到的是"浏览器访问了目标站点"，然后拖 5~15 秒再断开。
//
// 上游那个 `for retry := 0; ; retry++` 循环在这里没有对应条件，故不实现：
// 它只在 uTLS 的 `HandshakeState.State13.KeyShareKeys == nil`（Go 侧自述 "WTF???" 的
// 内存态竞态）时 continue。本端 keypair 是 buildHello 里同步生成的，拿不到密钥就直接
// 报错返回，不存在"重试也许就好了"的中间态。这一点连同下面的证书链差异记进 AUDIT。
//
// 与 Go 的已知差异：
//   - Go 在非 REALITY 目标上会做完整 x509 链校验；仓颉 std 没有验证器，本路径
//     只在"伪装回退"里放宽 CertificateVerify（那条连接不承载用户数据）。
//   - Go 的 fallback 用 net/http 的 unencrypted-http2 模式；这里直接用
//     component/http2 的客户端会话，头部顺序/HPACK 编码不逐字节一致（本来就是丢弃流量）。

import std.collection.ArrayList
import std.sync.AtomicInt64
import std.time.DateTime

import mutsumi_base.common.base64.RawURLEncoding
import mutsumi_base.common.crypto.{AES, GCM, constantTimeCompare, cryptoRand, hmacSHA512,
    hkdfSHA256, x25519Shared}
import mutsumi_base.common.net
import mutsumi_core.component.http2

/// short_id 定长 8 字节（对齐 RealityMaxShortIDLen）。
public const REALITY_MAX_SHORT_ID_LEN: Int64 = 8

// ClientHello 的字节偏移（含 4 字节握手头）：random=[6,38)、
// session_id 长度域=[38,39)、内容=[39,71)。上游也是这三处魔数。
const REALITY_RANDOM_OFF: Int64 = 6
const REALITY_SID_LEN_OFF: Int64 = 38
const REALITY_SID_OFF: Int64 = 39
const REALITY_SID_END: Int64 = 71
const REALITY_X25519_SIZE: Int64 = 32

/// 配置载体（对应 RealityOptions.Parse() 之后的 RealityConfig）。
public class RealityConfig {
    /// 32 字节裸 X25519 公钥。
    public var publicKey: Array<Byte> = Array<Byte>(0, repeat: 0)
    /// 定长 8 字节，右对齐补零。
    public var shortId: Array<Byte> = Array<Byte>(REALITY_MAX_SHORT_ID_LEN, repeat: 0)
    public var supportMlkem = false
    /// client-fingerprint 名称；"random" 在解析时已展开。
    public var fingerprint = "chrome"
    public var maxFragment: Int64 = 0
    /// 0 = 取当前时间。回归测试要钉住 sid 里的时间戳，故留口子（上游用 ntp.Now()）。
    public var nowSec: Int64 = 0

    public init() {}
}

/// 握手过程旁路状态：mangle 算出的 authKey、核验结果、mangle 自己的失败原因。
/// 用类而不是元组，是因为 HandshakeConfig 的两个钩子只能各自返回一个值。
public class RealityState {
    public var authKey: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var sid: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var mangleError = ""
    public var verified = false

    public init() {}
}

// ---- 配置解析 ----

/// public-key：base64url（无填充）解出来必须正好 32 字节。
public func parseRealityPublicKey(s: String): Option<Array<Byte>> {
    if (s == "") {
        return None
    }
    let raw = try {
        RawURLEncoding.decode(s)
    } catch (_: Exception) {
        Array<Byte>(0, repeat: 0)
    }
    if (raw.size != REALITY_X25519_SIZE) {
        return None
    }
    Some(raw)
}

/// short-id：十六进制串，解码后不超过 8 字节（不足 8 字节右侧补零）。
/// 与 Go 一致：奇数长度或非法字符都判错（hex.Decode 会截断到已解出的部分并报错）。
/// hexNibble 复用同包 tls.cj 里那份（同包 @C/func 重名即 overload conflict）。
public func parseRealityShortId(s: String): Option<Array<Byte>> {
    let b = s.toArray()
    if (b.size % 2 != 0 || b.size / 2 > REALITY_MAX_SHORT_ID_LEN) {
        return None
    }
    let out = Array<Byte>(REALITY_MAX_SHORT_ID_LEN, repeat: 0)
    var i = 0
    while (i < b.size) {
        let hi = hexNibble(b[i])
        let lo = hexNibble(b[i + 1])
        if (hi < 0 || lo < 0) {
            return None
        }
        out[i / 2] = UInt8(hi * 16 + lo)
        i = i + 2
    }
    Some(out)
}

/// "random" 的权重表（对照 utls.go randomFingerprint，tip a9e5c456 起
/// chrome 6 / safari 3 / firefox 1——ios 已从随机池里摘掉）。
/// Go 用 once.OnceValue 进程内只摇一次，本端同法——否则每条连接指纹都换，
/// 反而比固定值更容易被指纹关联。
let randomWeights: Array<(String, Int64)> = [
    ("chrome", 6), ("safari", 3), ("firefox", 1)
]
let randomPicked = AtomicInt64(-1)

/// 随机池（名称+权重）原样导出，供回归钉住 a9e5c456 的权重表——
/// 摇彩结果本身不可复现，只有表是可断言的。
public func randomFingerprintPool(): Array<(String, Int64)> {
    randomWeights
}

public func resolveFingerprint(name: String): String {
    if (name != "random") {
        return name
    }
    var idx = randomPicked.load()
    if (idx < 0) {
        var total = 0
        for (w in randomWeights) {
            total = total + w[1]
        }
        let r = Int64(cryptoRand(2)[0]) * Int64(cryptoRand(2)[1]) % Int64(total)
        var acc = 0
        var pick = 0
        var i = 0
        while (i < randomWeights.size) {
            acc = acc + randomWeights[i][1]
            if (r < acc) {
                pick = i
                i = randomWeights.size // break
            }
            i = i + 1
        }
        randomPicked.store(Int64(pick))
        idx = pick
    }
    randomWeights[idx][0]
}

/// utls.ClientHelloID.Client（fallback 请求的 User-Agent）。
public func fingerprintClientName(name: String): String {
    if (name == "random") {
        return fingerprintClientName(resolveFingerprint(name))
    }
    match (name) {
        case "chrome" => "Chrome"
        case "chrome120" => "Chrome"
        case "chrome_psk" => "Chrome"
        case "chrome_psk_shuffle" => "Chrome"
        case "chrome112_psk_shuffle" => "Chrome"
        case "chrome_padding_psk_shuffle" => "Chrome"
        case "chrome_pq" => "Chrome"
        case "chrome_pq_psk" => "Chrome"
        case "firefox" => "Firefox"
        case "firefox120" => "Firefox"
        case "safari" => "Safari"
        case "safari16" => "Safari"
        case "ios" => "iOS"
        case "edge" => "Edge"
        case "android" => "Android"
        case "360" => "360Browser"
        case "qq" => "QQBrowser"
        case "randomized" => "Randomized"
        case _ => "Chrome"
    }
}

// ---- session_id 走私 ----

func putBe64(buf: Array<Byte>, off: Int64, v: UInt64): Unit {
    var i = 0
    while (i < 8) {
        buf[off + i] = UInt8((v >> UInt64(56 - i * 8)) & 0xff)
        i = i + 1
    }
}

/// 组装明文 sid：时间戳(8) + short_id(8) + 保留(16)，再强制头三字节。
/// 头三字节是协议暗号（服务端据此区分 REALITY 流量与普通 TLS），Go 也硬编码 1/8/2。
/// base 必须是**独立副本**：仓颉的 `Array[a..b]` 是共享底层缓冲的视图（不像 Go 的
/// []byte 切片那样只影响语义，这里视图会随原数组一起变），所以在调用方清零
/// session_id 之前就得 copyBytes 出来，否则尾部 16 字节会跟着变成全零。
public func realityPlainSid(shortId: Array<Byte>, unixSec: Int64,
    base!: Array<Byte> = Array<Byte>(0, repeat: 0)): Array<Byte> {
    let sid = Array<Byte>(32, { i => if (i < base.size) { base[i] } else { UInt8(0) } })
    putBe64(sid, 0, UInt64(unixSec))
    var i = 0
    while (i < REALITY_MAX_SHORT_ID_LEN && i < shortId.size) {
        sid[8 + i] = shortId[i]
        i = i + 1
    }
    sid[0] = 1
    sid[1] = 8
    sid[2] = 2
    sid
}

/// 就地改写 ClientHello（对照 reality.go 65-114 行，逐步对齐）。
/// 返回 authKey（核验要用）；失败只写 st.mangleError、不改 raw。
public func realityMangleHello(raw: Array<Byte>, priv: Array<Byte>, rc: RealityConfig,
    st: RealityState, unixSec: Int64): Array<Byte> {
    if (raw.size < REALITY_SID_END || Int64(raw[REALITY_SID_LEN_OFF]) != 32) {
        st.mangleError = "ClientHello has no 32-byte session_id at the expected offset"
        return Array<Byte>(0, repeat: 0)
    }
    if (rc.publicKey.size != REALITY_X25519_SIZE || priv.size != REALITY_X25519_SIZE) {
        st.mangleError = "REALITY x25519 key not ready"
        return Array<Byte>(0, repeat: 0)
    }
    // 先留存原 session_id（Go 的 sid 就是这 32 字节就地改，后 16 字节不动）。
    // 必须逐字节复制：raw[a..b] 是视图，清零 raw 会把 base 一起清掉。
    let base = Array<Byte>(REALITY_SID_END - REALITY_SID_OFF, repeat: 0)
    var k = 0
    while (k < base.size) {
        base[k] = raw[REALITY_SID_OFF + k]
        k = k + 1
    }
    // 1) 清空 session_id 域。golang/go#5373：Go 的 ClientHello  marshaling 会把
    //    Raw 与 SessionId 分别写一遍，残留字节会让服务端算出不同的 aad。
    var i = REALITY_SID_OFF
    while (i < REALITY_SID_END) {
        raw[i] = 0
        i = i + 1
    }
    let random = raw[REALITY_RANDOM_OFF..REALITY_SID_OFF]
    let sid = realityPlainSid(rc.shortId, unixSec, base: base)
    match (x25519Shared(priv, rc.publicKey)) {
        case None =>
            st.mangleError = "REALITY x25519 ECDH failed"
            Array<Byte>(0, repeat: 0)
        case Some(shared) =>
            // authKey = HKDF-SHA256(salt=random[:20], ikm=ECDH, info="REALITY", 32)
            let authKey = hkdfSHA256(random[0..20], shared, "REALITY".toArray(), 32)
            // aad 用的是**已清零 session_id 的 Raw**——所以必须在写回密文之前 Seal。
            let sealed = GCM(AES(authKey)).Seal(random[20..32], sid[0..16], raw)
            if (sealed.size != 32) {
                st.mangleError = "REALITY session_id ciphertext is not 32 bytes"
                return Array<Byte>(0, repeat: 0)
            }
            var j = 0
            while (j < 32) {
                raw[REALITY_SID_OFF + j] = sealed[j]
                j = j + 1
            }
            st.authKey = authKey
            st.sid = sid
            authKey
    }
}

/// 核验（对照 realityVerifier.VerifyConnection 的 Ed25519 分支）。
/// 服务端把 HMAC-SHA512(authKey, 公钥) 直接当成证书的 signatureValue，
/// 所以这里拿 x509mini 抽出来的两块原始字节比对即可。
public func realityVerifyPeer(certs: Array<Array<Byte>>, authKey: Array<Byte>,
    st: RealityState): Bool {
    if (certs.size == 0 || authKey.size != 32) {
        return false
    }
    match (parseCertDer(certs[0])) {
        case None => false
        case Some(info) =>
            if (!info.isEd25519()) {
                return false
            }
            let mac = hmacSHA512(authKey, info.pubKey)
            let ok = constantTimeCompare(mac, info.signature) == 1
            if (ok) {
                st.verified = true
            }
            ok
    }
}

// ---- 入口 ----

/// 在已建立的 TCP 连接上做 REALITY 握手。成功返回可直接读写应用数据的 Tls13Conn。
/// 认证失败时按上游语义异步发伪装流量并返回 "REALITY authentication failed"。
public func getRealityConn(conn: net.Conn, serverName: String,
    rc: RealityConfig): (Option<Tls13Conn>, Option<Exception>) {
    if (rc.publicKey.size != REALITY_X25519_SIZE) {
        return (None, Some(Exception("invalid REALITY public key")))
    }
    // 上游 transport/vmess/tls.go:130 —— REALITY 建立在 uTLS 之上，没有指纹就没有 ClientHello 可改
    if (rc.fingerprint == "" || rc.fingerprint == "none") {
        return (None, Some(Exception("REALITY is based on uTLS, please set a client-fingerprint")))
    }
    let st = RealityState()
    let cfg = HandshakeConfig()
    cfg.serverName = serverName
    cfg.fingerprint = resolveFingerprint(rc.fingerprint)
    cfg.supportMlkem = rc.supportMlkem
    cfg.maxFragment = rc.maxFragment
    // 认证不通过时这条连接只用来发 mimicry 请求，非 Ed25519 的 CertificateVerify 放行
    cfg.allowUnverifiableCertVerify = true
    // 上游 GetFingerprint 对"名字不在指纹表里"和"none/空"一视同仁地返回 false，
    // 于是 GetRealityConn 拿到的是同一个 "please set a client-fingerprint"。
    // 另外上游的 authKey 取自 uTLS 握手状态里的 X25519 私钥（reality.go:80-98）：
    // 模板没有可用 key_share 时，Go 在发出任何字节之前就以 "nil ecdheKey" 失败。
    // android(HelloAndroid_11_OkHttp) 与 360(Hello360_7_5) 正是这种纯 TLS 1.2 模板，
    // 所以这里同构地提前拒绝（Go 客户端对同一服务端也是这个错，已实测对拍）。
    match (helloPresetByName(cfg.fingerprint)) {
        case None =>
            return (None, Some(Exception("REALITY is based on uTLS, please set a client-fingerprint")))
        case Some(p) =>
            let q = if (rc.supportMlkem) { p } else { removeMlkemGroup(p) }
            if (!presetHasRealKeyShare(q, rc.supportMlkem)) {
                return (None, Some(Exception("nil ecdheKey")))
            }
    }
    let unix = if (rc.nowSec != 0) { rc.nowSec } else { DateTime.now().toUnixTimeStamp().toSeconds() }
    cfg.mangle = { raw, priv, _ => realityMangleHello(raw, priv, rc, st, unix) }
    cfg.verifyPeer = { certs, key => realityVerifyPeer(certs, key, st) }

    let u = Tls13Conn(conn, cfg)
    if (!u.handshake()) {
        let err = u.lastError()
        u.Close()
        return (None, Some(Exception("REALITY: ${err}")))
    }
    if (!st.verified) {
        // 握手成功但对端不是 REALITY 服务（多半是 public-key 填错/过期，或对面就是目标站点）。
        // 上游此时返回错误并把这条已建立的连接交给 fallback 用完再关。
        spawn { realityClientFallback(u, serverName, cfg.fingerprint) }
        return (None, Some(Exception("REALITY authentication failed")))
    }
    (Some(u), None)
}

func randBelow(n: Int64): Int64 {
    if (n <= 1) {
        return 0
    }
    let r = cryptoRand(4)
    let v = (Int64(r[0]) << 24) | (Int64(r[1]) << 16) | (Int64(r[2]) << 8) | Int64(r[3])
    v % n
}

/// 伪装回退（对照 realityClientFallback）：h2c 模式，避免 Go 的 http.Client 退回 HTTP/1.1。
/// 只做三件事：GET / + UA + padding cookie，等响应头，睡 5~15 秒，断开。
public func realityClientFallback(conn: net.Conn, serverName: String, fingerprint: String): Unit {
    try {
        let (sessOpt, se) = http2.OpenSession(conn)
        if (se.isSome() || sessOpt.isNone()) {
            return
        }
        let sess = sessOpt.getOrThrow()
        let extra = ArrayList<(String, String)>()
        // Go: strings.Repeat("0", randv2.IntN(32)+30)
        let padLen = 30 + randBelow(32)
        // 仓颉没有字符字面量，'0' 就是 48
        let pad = Array<Byte>(padLen, repeat: UInt8(48))
        extra.add(("cookie", "padding=${String.fromUtf8(pad)}"))
        let (stOpt, oe) = sess.OpenStreamExtra(serverName, "/", "GET", "",
            fingerprintClientName(fingerprint), extra)
        if (oe.isSome() || stOpt.isNone()) {
            return
        }
        let stream = stOpt.getOrThrow()
        stream.WaitStatus(15000)
        // Go 读完响应头就睡，不读 body（注释掉的 io.Copy 是原作者刻意为之）
        sleep(Duration.second * (5 + randBelow(10)))
    } catch (_: Exception) {
        // mimicry 流量的任何失败都无关紧要
    } finally {
        conn.Close()
    }
}

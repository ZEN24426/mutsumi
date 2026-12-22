package mutsumi_core.component.tls

// TLS 1.3 **服务端**之上的 REALITY 装配层（批 150-E3，对照 utls reality.go 的
// RealityServer / realityServerHandshakeStateTLS13 / realityMirrorConn；
// mihomo 侧唯一调用方是 listener/reality/reality.go）。
//
// Go 的实现是**两个 goroutine 抢一把 mutex**：A 从客户端读 ClientHello（读的副作用
// 是把字节转写给目标，见 realityMirrorConn.Read），B 从目标读响应并按 realityTypes
// 顺序采集 7 个记录长度。之所以要并发，只是因为 B 会阻塞在 target.Read 上等一份
// "由 CH 触发"的响应——而 A 必须先写完 CH 才会有那份响应。
// 本端口按顺序执行同一套状态机，行为完全等价：
//   1) 读客户端 ClientHello（Peek，不消费）
//   2) 原样转写给目标                     ← Go 的 mirror 副作用
//   3) 解 session_id 里的 sid、过四道门禁  ← Go 的 goroutine A
//   4) 采集目标飞行的记录长度              ← Go 的 goroutine B
//   5) 用 server13.Tls13ServerConn 发自己的飞行（复用目标 SH + 按长度补零）
//   6) 读客户端 Finished，成功后关掉目标、返回连接
// 任一步失败都退化成"把目标当普通站点直转"（回退），并返回
// "REALITY: processed invalid connection"，与上游的错误文案一致。
//
// 与 Go 的已知差异（同步记进 tracking/AUDIT.md）：
//   - 证书模板是**进程内一份**（Go 的 realityServerCert 是 onceValues 全局一份，
//     这里同语义）；每个连接的签名域 = HMAC-SHA512(authKey, ed25519Pub) 现算。
//   - 目标 SH 的 key_share 一律改写成 X25519（Go 在目标是 X25519MLKEM768 时会真的
//     做一次 ML-KEM 封装）。本仓没有 ML-KEM 封装，且服务端自己选的组本来就以 SH 为
//     准，任何合规客户端都会跟着走 X25519；可观测差异只在"目标恰好协商了 ML-KEM"时
//     出现一次组降级。
//   - 采集循环和写目标都有 deadline（Go 完全依赖 TCP 超时）。不设上限的话一条
//     半开连接会永久占住一个 handler。
//   - 握手成功后不去"排空目标剩余飞行"（Go reality.go:539-551 那个 goroutine）：
//     我们紧接着就 Close 目标，排空与否没有可观测差别。
//   - 回退限速自批 150-E6 起接线：访客路径的两个方向各套一层 component/ratelimit 的
//     限速读器（对照 utls/reality.go:137-166 的 rateLimitedConn 与 449/567/572 三处调用）。

import std.collection.ArrayList
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.buf
import mutsumi_base.common.crypto.{AES, GCM, ed25519Public, hkdfSHA256, x25519Shared}
import mutsumi_base.common.net
import mutsumi_core.component.ratelimit as rl
import mutsumi_contract.constant
import mutsumi_core.ntp

/// reality.go:79 `const realitySize uint16 = 16384`。
const REALITY_WIRE_MAX: Int64 = 16384

// reality.go:82 realityTypes 的下标语义（同时也是 ServerConfig.handshakeLen 的下标）。
const RS_SH: Int64 = 0
const RS_CCS: Int64 = 1
const RS_EE: Int64 = 2
const RS_CERT: Int64 = 3
const RS_CV: Int64 = 4
const RS_FIN: Int64 = 5
const RS_NST: Int64 = 6
const RS_LEN: Int64 = 7

/// 记录层常量（采集循环里逐条比对用）。
const RS_RT_HANDSHAKE: Int64 = 22
const RS_RT_CCS: Int64 = 20
const RS_RT_APP_DATA: Int64 = 23
const RS_MSG_SERVER_HELLO: Int64 = 2
const RS_HEADER_LEN: Int64 = 5

func rsNowMs(): Int64 {
    DateTime.now().toUnixTimeStamp().toMilliseconds()
}

/// Option<Exception> -> 文案（本仓的 Option 没有 unwrap）。
func rsErrMsg(e: Option<Exception>): String {
    match (e) {
        case Some(x) => x.message
        case None => "unknown error"
    }
}

func rsNowSec(): Int64 {
    // mihomo 传的是 ntp.Now（RealityConfig.Time），这里同语义取校正时钟
    ntp.Now().toUnixTimeStamp().toSeconds()
}

/// reality.go:84 `realityValue(vals ...byte) int`：大端折叠。
/// 版本门禁靠它比较 3 字节的 ClientVer，记录长度也用它读 s2cSaved[3:5]。
public func realityValueOf(bs: Array<Byte>, at: Int64, n: Int64): Int64 {
    var v: Int64 = 0
    var i: Int64 = 0
    while (i < n) {
        v = (v << 8) | Int64(bs[at + i])
        i = i + 1
    }
    v
}

/// 服务端参数（对应 utls.RealityConfig + mihomo 的 listener/reality.Config）。
public class RealityServerConfig {
    /// 拨号目标。参数是 dest 地址，返回 None 即失败（Go 的 DialContext）。
    public var dial: (String) -> Option<net.Conn> = { _ => None }
    public var dest = ""
    /// x25519 私钥，必须 32 字节（base64url 解码在配置层做）
    public var privateKey = Array<Byte>(0, repeat: 0)
    /// 只有名单内的 SNI 才认（空表 = 全不认，和 Go 的空 map 同语义）
    public var serverNames = Array<String>(0, repeat: "")
    /// 每条 8 字节（配置层用 parseRealityShortId 补零）
    public var shortIds = Array<Array<Byte>>(0, repeat: Array<Byte>(0, repeat: 0))
    /// 3 字节版本号；空 = 不设限（mihomo 不设这两个）
    public var minClientVer = Array<Byte>(0, repeat: 0)
    public var maxClientVer = Array<Byte>(0, repeat: 0)
    /// 微秒（mihomo: time.Duration(MaxTimeDifference) * time.Microsecond）；0 = 不设限
    public var maxTimeDiffUs: Int64 = 0
    /// 空 = 不协商 ALPN。**必须默认空**：mihomo 的 utls.RealityConfig 从不设
    /// NextProtos（listener/reality/reality.go:38-58 逐字段赋值里没有它），
    /// 而 EE 要塞进目标的"首条受保护记录"里做长度塑形（conn.go:543-565）。
    /// 真实目标（Go/stdtls/nginx 不带 ALPN 时）这条只有 32 字节，
    /// 加一条 ALPN 扩展（+6B）就溢出 → 飞行构造失败 → 整条连接被当成访客直传。
    /// 批150-E5 用生产 Go 客户端实测时踩到的，见 AUDIT 批 150-E5。
    public var alpn = Array<String>(0, repeat: "")
    /// 从目标读一条记录的上限（Go 无，见文件头差异说明）
    public var destTimeoutMs: Int64 = 5000
    /// 从客户端读 ClientHello / 第二条飞行的上限
    public var clientTimeoutMs: Int64 = 10000
    /// 诊断输出（Go 的 config.Log）
    public var log: (String) -> Unit = { _ => () }
    /// 访客直传限速（utls.RealityConfig.LimitFallbackUpload/Download，批 150-E6）。
    /// BytesPerSec=0 = 不启用（上游默认，也是上游推荐的形态——回落限速本身是一种特征）。
    public var limitFallbackUpload = constant.LimitFallback()
    public var limitFallbackDownload = constant.LimitFallback()

    public init() {}
}

/// 一次接入的结果。conn 非 None 才是可用的代理连接；否则这条连接已被本函数关闭。
public class RealityAccept {
    public var conn: Option<net.Conn> = None
    /// sid 核验通过（Go 的 hs.c.conn == conn）
    public var ours = false
    /// 走了回退直转（Go 的 handshakeLen[0] == 0 分支）
    public var relayed = false
    /// 采到的记录长度（诊断/测试用）
    public var lens = Array<Int64>(RS_LEN, repeat: 0)
    public var serverName = ""
    public var err = ""

    public init() {}
}

// ---- 进程内证书模板（对照 reality.go:200 的 onceValues）----

class RsCertTemplate {
    var seed = Array<Byte>(0, repeat: 0)
    var der = Array<Byte>(0, repeat: 0)
}

let rsCertMux = Mutex()
let rsCertCached = RsCertTemplate()

/// 返回 (ed25519 种子, 模板 DER)。签名域留给每个连接按各自的 authKey 覆盖。
public func realityServerCertCached(): (Array<Byte>, Array<Byte>) {
    rsCertMux.lock()
    try {
        if (rsCertCached.der.size == 0) {
            let (seed, der) = realityServerCertTemplate()
            rsCertCached.seed = seed
            rsCertCached.der = der
        }
        return (rsCertCached.seed, rsCertCached.der)
    } finally {
        rsCertMux.unlock()
    }
}

// ---- 第 1 步：预读 ClientHello 的记录字节 ----

/// 扫描已预读的字节，判断 ClientHello 的记录序列是否齐了。
/// 返回 (是否完整, 完整时的字节数, 下次至少要预读多少字节)；后两位为 0 表示没救。
func rsHelloEnd(b: Array<Byte>): (Bool, Int64, Int64) {
    var p: Int64 = 0
    var payload: Int64 = 0
    var msgLen: Int64 = -1
    while (true) {
        if (p + RS_HEADER_LEN > b.size) {
            return (false, 0, p + RS_HEADER_LEN)
        }
        if (Int64(b[p]) != RS_RT_HANDSHAKE) {
            return (false, 0, 0)
        }
        let rlen = realityValueOf(b, p + 3, 2)
        if (rlen <= 0) {
            return (false, 0, 0)
        }
        if (p + RS_HEADER_LEN + rlen > b.size) {
            return (false, 0, p + RS_HEADER_LEN + rlen)
        }
        if (msgLen < 0) {
            // 首条记录必须从握手消息头开始，且类型是 ClientHello
            if (rlen < 4 || Int64(b[p + 5]) != HS_CLIENT_HELLO) {
                return (false, 0, 0)
            }
            msgLen = realityValueOf(b, p + 6, 3)
        }
        payload = payload + rlen
        p = p + RS_HEADER_LEN + rlen
        if (payload >= 4 + msgLen) {
            return (true, p, 0)
        }
    }
    (false, 0, 0) // 上面每个分支都会 return，这里只为类型检查收尾
}

/// 把"构成 ClientHello 的全部记录字节"预读出来（不消费，后面 Tls13ServerConn 还要
/// 从同一位置重新读）。ClientHello 跨多条记录也能处理：记录边界和消息边界无关。
func rsPeekHello(bc: net.BufferedConn): (Array<Byte>, String) {
    var want: Int64 = RS_HEADER_LEN
    var spins: Int64 = 0
    while (spins < 64) {
        let (b, e) = bc.Peek(want)
        if (e.isSome()) {
            return (b, "cannot read ClientHello: ${rsErrMsg(e)}")
        }
        let (done, end, need) = rsHelloEnd(b)
        if (done) {
            return (Array<Byte>(end, { i => b[i] }), "")
        }
        if (need <= 0) {
            return (b, "the first record is not a ClientHello")
        }
        want = if (need > REALITY_WIRE_MAX + 5) { REALITY_WIRE_MAX + 5 } else { need }
        spins = spins + 1
    }
    (Array<Byte>(0, repeat: 0), "ClientHello never completes")
}

// ---- 第 3 步：解 session_id（reality.go:403-437）----

/// sid 明文里的三样东西：客户端版本、时间戳、short id。
class RsSid {
    var ok = false
    var authKey = Array<Byte>(0, repeat: 0)
    var ver = Array<Byte>(0, repeat: 0)
    var timeSec: Int64 = 0
    var shortId = Array<Byte>(0, repeat: 0)
}

func rsShortIdMatched(list: Array<Array<Byte>>, got: Array<Byte>): Bool {
    for (s in list) {
        var same = s.size == got.size
        var i: Int64 = 0
        while (same && i < s.size) {
            if (s[i] != got[i]) {
                same = false
            }
            i = i + 1
        }
        if (same) {
            return true
        }
    }
    false
}

/// 用服务端的 x25519 私钥和客户端的 X25519 share 算 authKey，再解出 sid。
/// 客户端公钥的取法与 Go 一致（reality.go:388-402）：优先独立的 X25519(32)，
/// 否则取 X25519MLKEM768(1216) 尾部的 32 字节；两者都没有就不可能核验。
///
/// aad 用的是**把 session_id 清零后的 ClientHello 裸消息**（含 4 字节握手头）：
/// Go 那边 sessionId 与 raw[39:] 是同一块内存，清零是就地生效的；这里改成在副本上
/// 清零，srv.chRaw / transcript 因此不受影响（Go 解完又 copy 回去，殊途同归）。
func rsDecodeSid(srv: Tls13ServerConn, rc: RealityServerConfig): RsSid {
    let out = RsSid()
    match (srv.peerX25519()) {
        case None => ()
        case Some(peerPub) =>
            match (x25519Shared(rc.privateKey, peerPub)) {
                case None => rc.log("REALITY x25519 ECDH failed")
                case Some(shared) =>
                    let random = srv.session.clientRandom
                    if (random.size != 32 || srv.session.clientSessionId.size != 32) {
                        return out
                    }
                    out.authKey = hkdfSHA256(random[0..20], shared, "REALITY".toArray(), 32)
                    let aad = Array<Byte>(srv.chRaw.size, { i => srv.chRaw[i] })
                    let at = srv.sidOffset()
                    if (at < 0 || at + 32 > aad.size) {
                        return out
                    }
                    var i: Int64 = 0
                    while (i < 32) {
                        aad[at + i] = UInt8(0)
                        i = i + 1
                    }
                    let (plain, oerr) = GCM(AES(out.authKey))
                        .Open(random[20..32], srv.session.clientSessionId, aad)
                    if (oerr.isSome() || plain.size != 16) {
                        // 普通 TLS 流量/公钥不对都会落到这里——这是最常见的一条分支
                        return out
                    }
                    out.ok = true
                    out.ver = Array<Byte>(3, { k => plain[k] })
                    out.timeSec = realityValueOf(plain, 4, 4)
                    out.shortId = Array<Byte>(8, { k => plain[8 + k] })
            }
    }
    out
}

/// reality.go:431-434 的四道门禁（CH 结构/版本/SNI 已在 readClientHello 里过）。
func rsGates(sid: RsSid, rc: RealityServerConfig): Bool {
    if (!sid.ok) {
        return false
    }
    if (rc.minClientVer.size > 0 &&
        realityValueOf(sid.ver, 0, sid.ver.size) < realityValueOf(rc.minClientVer, 0, rc.minClientVer.size)) {
        return false
    }
    if (rc.maxClientVer.size > 0 &&
        realityValueOf(sid.ver, 0, sid.ver.size) > realityValueOf(rc.maxClientVer, 0, rc.maxClientVer.size)) {
        return false
    }
    if (rc.maxTimeDiffUs > 0) {
        let diff = rsNowSec() - sid.timeSec
        let abs = if (diff < 0) { 0 - diff } else { diff }
        if (abs * 1000000 > rc.maxTimeDiffUs) {
            return false
        }
    }
    rsShortIdMatched(rc.shortIds, sid.shortId)
}

// ---- 第 4 步：采集目标飞行的记录长度（reality.go:454-530）----

class RsCollect {
    var lens = Array<Int64>(RS_LEN, repeat: 0)
    /// 目标 SH 的**消息字节**（含 4 字节握手头、不含 5 字节记录头）
    var sh = Array<Byte>(0, repeat: 0)
    /// 目标首条受保护记录 >512 —— 走"合并成一条记录"的 B 态
    var coalesce = false
    /// 采集失败（对应 Go 的 `break f` / `copying`）：此时未消费字节要原样回吐客户端
    var aborted = false
    var why = ""
    /// saved 里已被"只为量长度"消费掉的字节数（= Go 的 s2cSaved 切片前进量）
    var consumed: Int64 = 0

    public init() {}
}

/// 目标 SH 必须过 Go 的采集期校验（reality.go:519-525），否则整条连接直接放弃：
/// legacy_version=TLS1.2、supported_versions=TLS1.3、套件是 TLS1.3 的、
/// key_share 是 X25519(32) 或 X25519MLKEM768(1120)。
func rsTargetHelloOk(msg: Array<Byte>): Bool {
    match (parseServerHello(msg)) {
        case None => false
        case Some(t) =>
            if (t.legacyVersion != 0x0303) {
                return false
            }
            // 这里要的是"真的有 supported_versions 扩展且等于 TLS1.3"，
            // 不能用 parseServerHello 给缺扩展的兜底值（Go 的 unmarshal 不会兜）。
            if (t.ext(EXT_SUPPORTED_VERSIONS).isNone() || t.supportedVersion != 0x0304) {
                return false
            }
            if (tls13SuiteById(t.cipherSuite).isNone()) {
                return false
            }
            (t.keyShareGroup == GROUP_X25519 && t.keyShareData.size == 32) ||
                (t.keyShareGroup == GROUP_X25519MLKEM768 && t.keyShareData.size == 1120)
    }
}

/// 从目标读字节，按 realityTypes 的顺序把 7 个记录长度填满。
/// `saved` 是累积缓冲（对应 s2cSaved），消费进度写回 state.consumed。
func rsCollect(target: net.Conn, rc: RealityServerConfig, saved: ArrayList<Byte>,
    state: RsCollect): Unit {
    let buf = Array<Byte>(REALITY_WIRE_MAX, repeat: 0)
    var off = state.consumed
    var handshakeLen: Int64 = 0
    var done = false
    while (!done && !state.aborted) {
        target.SetReadDeadline(rsNowMs() + rc.destTimeoutMs)
        let (n, rerr) = target.Read(buf, 0, REALITY_WIRE_MAX)
        if (n <= 0) {
            // Go: n==0 且有错误 -> conn.Close()/return；无错误则继续读
            state.aborted = true
            state.why = if (rerr.isSome()) {
                rsErrMsg(rerr)
            } else {
                "target closed"
            }
            return
        }
        for (k in 0..n) {
            saved.add(buf[k])
        }
        target.SetReadDeadline(0)
        // ---- 内层 for i, t := range realityTypes ----
        var again = false // Go 的 continue f：记录还没收满，去读更多
        var i: Int64 = 0
        while (i < RS_LEN) {
            if (state.lens[i] != 0) {
                i = i + 1
                continue
            }
            let avail = saved.size - off
            if (i == RS_NST && avail == 0) {
                break // 目标没发 NST：没有掩护记录，直接进握手
            }
            if (saved.size > REALITY_WIRE_MAX) {
                break // Go: len(s2cSaved) > realitySize -> 停手，按已采到的长度发飞行
            }
            if (handshakeLen == 0 && avail > RS_HEADER_LEN) {
                let a = saved.toArray()
                let bad = realityValueOf(a, off + 1, 2) != 0x0303 ||
                    (i == RS_SH && (Int64(a[off]) != RS_RT_HANDSHAKE || Int64(a[off + 5]) != RS_MSG_SERVER_HELLO)) ||
                    (i == RS_CCS && (Int64(a[off]) != RS_RT_CCS || Int64(a[off + 5]) != 1)) ||
                    (i > RS_CCS && Int64(a[off]) != RS_RT_APP_DATA)
                if (bad) {
                    state.aborted = true
                    state.why = "unexpected target record ${Int64(a[off])} at ${i}"
                    state.consumed = off
                    return
                }
                handshakeLen = RS_HEADER_LEN + realityValueOf(a, off + 3, 2)
            }
            if (handshakeLen > REALITY_WIRE_MAX) {
                state.aborted = true
                state.why = "target record longer than ${REALITY_WIRE_MAX}"
                state.consumed = off
                return
            }
            if (i == RS_CCS && handshakeLen > 0 && handshakeLen != 6) {
                state.aborted = true
                state.why = "target CCS record is ${handshakeLen} != 6"
                state.consumed = off
                return
            }
            if (i == RS_EE && handshakeLen > 512) {
                // B 态：首条受保护记录太大，EE..Finished 合并成这一条
                state.lens[RS_EE] = handshakeLen
                state.coalesce = true
                break
            }
            if (i == RS_NST && handshakeLen > 0) {
                state.lens[RS_NST] = handshakeLen
                break
            }
            if (handshakeLen == 0 || avail < handshakeLen) {
                again = true
                break
            }
            if (i == RS_SH) {
                // 闭包不能捕获可变变量，先钉一个只读起点
                let msgAt = off + RS_HEADER_LEN
                let msg = Array<Byte>(handshakeLen - RS_HEADER_LEN, { k => saved[msgAt + k] })
                if (!rsTargetHelloOk(msg)) {
                    state.aborted = true
                    state.why = "target ServerHello is not usable"
                    state.consumed = off
                    return
                }
                state.sh = msg
            }
            state.lens[i] = handshakeLen
            off = off + handshakeLen
            handshakeLen = 0
            i = i + 1
        }
        state.consumed = off
        if (state.aborted) {
            return
        }
        if (!again) {
            done = true
        }
    }
}

// ---- 第 5/6 步 + 回退 ----

/// 核验不通过时，Go 的 goroutine B 一旦发现 `hs.c.conn != conn` 就跳出外层循环，
/// 此时 s2cSaved 里就是"这段时间内目标发来的全部字节"。这里等价地做一次短读。
func rsPeekTarget(target: net.Conn, rc: RealityServerConfig, saved: ArrayList<Byte>): Unit {
    let buf = Array<Byte>(REALITY_WIRE_MAX, repeat: 0)
    target.SetReadDeadline(rsNowMs() + rc.destTimeoutMs)
    let (n, _) = target.Read(buf, 0, REALITY_WIRE_MAX)
    target.SetReadDeadline(0)
    for (k in 0..n) {
        saved.add(buf[k])
    }
}

/// 回退：把已采到但没被消费的目标字节原样吐回客户端，然后双向直转
/// （reality.go:445-451 与 563-573 合流：客户端剩余 -> 目标，目标 -> 客户端）。
func rsRelay(client: net.Conn, bc: net.BufferedConn, target: net.Conn, saved: ArrayList<Byte>,
    off: Int64, skip: Int64, res: RealityAccept, rc: RealityServerConfig): RealityAccept {
    res.relayed = true
    let rest = saved.toArray()
    if (off < rest.size) {
        let tail = Array<Byte>(rest.size - off, { k => rest[off + k] })
        client.Write(tail, 0, tail.size)
    }
    // Peek 不消费：ClientHello 已经按 mirror 语义转写给目标了，必须把它从读缓冲里
    // 丢掉，否则 io.Copy 会把这几百字节再转发一遍（Go 的 mirror 是真读走）。
    if (skip > 0) {
        bc.Discard(skip)
    }
    // 批 150-E6：两个方向各套一层限速读器（BytesPerSec=0 时原样返回，等于不启用）。
    // 上面已经写走的字节不计速——Go 的 mirror/s2cSaved 也是在限速器之外先写掉的。
    let up = rl.newRateLimitedReader(bc, rc.limitFallbackUpload)
    let down = rl.newRateLimitedReader(target, rc.limitFallbackDownload)
    spawn {
        net.Copy(target, up)
    }
    net.Copy(client, down)
    target.Close()
    client.Close()
    res.err = "REALITY: processed invalid connection"
    res
}

/// mihomo 的 realityConnWrapper（listener/reality/reality.go:105-123）：
/// ReaderReplaceable/WriterReplaceable 让入站层可以接管读写器（嗅探、缓冲），
/// CloseWrite 直接 Close —— 上游注释说明"真半关闭会漏内存"，所以刻意不做半关闭。
public class RealityConn <: net.ExtendedConn & net.WriteCloser {
    private let c: net.Conn

    public init(c: net.Conn) {
        this.c = c
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        c.Read(buffer, offset, length)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        c.Write(buffer, offset, length)
    }

    public func Close(): Unit {
        c.Close()
    }

    public func CloseWrite(): Unit {
        c.Close()
    }

    public func LocalAddr(): net.Addr {
        c.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        c.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        c.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        c.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        c.SetWriteDeadline(t)
    }

    public func Upstream(): Any {
        return c
    }

    public func ReaderReplaceable(): Bool {
        return true
    }

    public func WriterReplaceable(): Bool {
        return true
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        let (_, err) = buffer.ReadOnceFrom(c)
        err
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        let (_, err) = buffer.WriteTo(c)
        err
    }
}

/// REALITY 服务端入口。成功返回可直接读写应用数据的 TLS 1.3 连接（已脱壳）。
public func realityServer(client: net.Conn, rc: RealityServerConfig): RealityAccept {
    let res = RealityAccept()
    if (rc.privateKey.size != REALITY_X25519_SIZE) {
        res.err = "REALITY: invalid private key"
        client.Close()
        return res
    }
    let target = match (rc.dial(rc.dest)) {
        case None =>
            res.err = "REALITY: failed to dial dest: ${rc.dest}"
            client.Close()
            return res
        case Some(t) => t
    }
    let bc = net.NewBufferedConn(client)
    bc.SetReadDeadline(rsNowMs() + rc.clientTimeoutMs)

    // 1) ClientHello
    let (chRecs, peekErr) = rsPeekHello(bc)
    if (peekErr != "") {
        rc.log("REALITY: ${peekErr}")
        // Go 在这条分支上不会断开：realityMirrorConn 早已把读到的字节转写给了目标，
        // 随后 A 的 io.Copy(target, underlying) 把剩下的接着转，B 再把目标的响应吐回
        // 客户端。也即"看不懂ClientHello"= 当普通访客直接代理走，绝不能 reset。
        if (chRecs.size > 0) {
            target.Write(chRecs, 0, chRecs.size)
        }
        let saved = ArrayList<Byte>()
        rsPeekTarget(target, rc, saved)
        return rsRelay(client, bc, target, saved, 0, chRecs.size, res, rc)
    }

    // 2) 转写给目标（Go 在 realityMirrorConn.Read 里做同一件事）
    let (wn, werr) = target.Write(chRecs, 0, chRecs.size)
    if (werr.isSome() || wn != chRecs.size) {
        target.Close()
        client.Close()
        res.err = "REALITY: failed to write to dest"
        return res
    }

    // 3) 让服务端状态机读同一份 CH（Peek 没消费，所以从这里继续读）
    let cfg = ServerConfig()
    let (seed, tpl) = realityServerCertCached()
    cfg.certSeed = seed
    cfg.certDer = tpl
    cfg.alpn = rc.alpn
    cfg.serverNames = rc.serverNames
    let srv = Tls13ServerConn(bc, cfg)
    if (!srv.readClientHello()) {
        rc.log("REALITY: reject ClientHello: ${srv.lastError()}")
        res.lens = Array<Int64>(RS_LEN, repeat: 0)
        return rsRelay(client, bc, target, ArrayList<Byte>(), 0, 0, res, rc)
    }
    res.serverName = srv.session.sni

    // 4) 解 sid + 门禁
    let sid = rsDecodeSid(srv, rc)
    res.ours = rsGates(sid, rc)
    if (!res.ours) {
        // 普通 TLS 流量（或公钥不对）：目标已经在发数据了，采一段再整段回吐直转
        rc.log("REALITY: not ours, forwarded SNI: ${srv.session.sni}")
        let saved = ArrayList<Byte>()
        rsPeekTarget(target, rc, saved)
        return rsRelay(client, bc, target, saved, 0, 0, res, rc)
    }

    // 5) 采集目标的飞行形状
    let saved = ArrayList<Byte>()
    let st = RsCollect()
    rsCollect(target, rc, saved, st)
    res.lens = st.lens
    rc.log("REALITY: handshakeLen=${st.lens} coalesce=${st.coalesce} why=${st.why}")
    if (st.lens[RS_SH] == 0) {
        // Go: hs.c.out.handshakeLen[0] == 0 -> 目标没给出可用的 Server Hello，回退
        if (!st.aborted) {
            st.aborted = true
            st.why = "no target ServerHello"
        }
        return rsRelay(client, bc, target, saved, st.consumed, 0, res, rc)
    }
    if (st.aborted) {
        // SH 已经采到了（[0] != 0），Go 这里不再回退，直接断开
        rc.log("REALITY: collect aborted: ${st.why}")
        target.Close()
        client.Close()
        res.err = "REALITY: processed invalid connection"
        return res
    }
    let signed = match (ed25519Public(seed)) {
        case None => Array<Byte>(0, repeat: 0)
        case Some(pub) => realitySignedCert(tpl, pub, sid.authKey)
    }
    if (signed.size == 0) {
        target.Close()
        client.Close()
        res.err = "REALITY: cannot build the signed certificate"
        return res
    }
    cfg.certDer = signed
    cfg.shTemplate = st.sh
    cfg.handshakeLen = st.lens
    cfg.coalesce = st.coalesce

    // 6) 发自己的飞行（复用目标 SH + 按 handshakeLen 补零），再读客户端 Finished
    if (!srv.serveFlight()) {
        rc.log("REALITY: flight failed: ${srv.lastError()}")
        target.Close()
        client.Close()
        res.err = "REALITY: processed invalid connection"
        return res
    }
    target.Close()
    bc.SetReadDeadline(rsNowMs() + rc.clientTimeoutMs)
    if (!srv.readClientFinished()) {
        rc.log("REALITY: readClientFinished failed: ${srv.lastError()}")
        client.Close()
        res.err = "REALITY: processed invalid connection"
        return res
    }
    bc.SetReadDeadline(0)
    let wrapped: net.Conn = RealityConn(srv)
    res.conn = Some(wrapped)
    res
}

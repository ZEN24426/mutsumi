package mutsumi_outbound.adapter

// 对照 mihomo adapter/adapter.go。
// 差异：
//   - URLTest 手写 HTTP/1.1 HEAD（[-] net/http 与 TLS 栈；https URL 直接
//     视为测试失败，t=0），unifiedDelay 二次请求、t==0→1 语义保留；
//   - MarshalJSON 的 history/extra 中 Time 字段输出 unix 毫秒数字
//     （Go 为 RFC3339 字符串；Time 为 Int64 且无 time 格式化工具，hub 批次再调）；
//   - alive/history 记录逻辑（Go defer）展开为顺序代码；
//   - UnifiedDelay 为包级 AtomicBool（Go var UnifiedDelay）。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.sync.AtomicBool
import std.time.DateTime

import mutsumi_outbound.adapter.outbound
import mutsumi_base.common.atomic
import mutsumi_base.common.context
import mutsumi_schema.common.json
import mutsumi_base.common.net
import mutsumi_base.common.queue
import mutsumi_base.common.url
import mutsumi_base.common.utils
import mutsumi_base.common.xsync
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_log.log.{Errorln, Warnln}

public let UnifiedDelay: AtomicBool = atomic.NewBool(false)

let defaultHistoriesNum: Int64 = 10

// 对齐上游 adapter/adapter.go:236：URLTest 用的 http.Transport 带
// TLSHandshakeTimeout=10s。本端下面那条 SetDeadline 排在握手之后（:207，只管
// HEAD 往返），ctx 的截止也在那里才生效，所以握手本身原先没有任何截止——
// "只 accept 不回 TLS 记录"的服务端能把一次健康检查永久挂住（实测 120s 未返回）。
let urlTestTLSHandshakeTimeoutMs: Int64 = 10000

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// internalProxyState：分 URL 测试状态（对照 Go internalProxyState）。
class internalProxyState {
    let alive: AtomicBool
    let history: queue.Queue<constant.DelayHistory>

    init() {
        alive = atomic.NewBool(true)
        history = queue.New<constant.DelayHistory>(defaultHistoriesNum)
    }
}

public class Proxy <: constant.Proxy {
    private let adapterV: constant.ProxyAdapter
    private let alive: AtomicBool
    private let history: queue.Queue<constant.DelayHistory>
    private let extra: xsync.Map<String, internalProxyState>

    public init(adapter: constant.ProxyAdapter) {
        this.adapterV = adapter
        this.alive = atomic.NewBool(true)
        this.history = queue.New<constant.DelayHistory>(defaultHistoriesNum)
        this.extra = xsync.New<String, internalProxyState>()
    }

    // Adapter implements C.Proxy
    public func Adapter(): constant.ProxyAdapter {
        return adapterV
    }

    // AliveForTestUrl implements C.Proxy
    public func AliveForTestUrl(url: String): Bool {
        let state = extra.Load(url)
        if (state.isSome()) {
            return state.getOrThrow().alive.load()
        }
        return alive.load()
    }

    // DelayHistory implements C.Proxy
    public func DelayHistory(): Array<constant.DelayHistory> {
        return history.Copy()
    }

    // DelayHistoryForTestUrl implements C.Proxy（Go 方法，hub API 使用；
    // Cangjie 接口未声明，保留公共方法）
    public func DelayHistoryForTestUrl(url: String): Array<constant.DelayHistory> {
        let state = extra.Load(url)
        if (state.isNone()) {
            return Array<constant.DelayHistory>(0, {_ => constant.DelayHistory(0, UInt16(0))})
        }
        return state.getOrThrow().history.Copy()
    }

    // ExtraDelayHistories return all delay histories for each test URL
    // implements C.Proxy
    public func ExtraDelayHistories(): HashMap<String, constant.ProxyState> {
        let histories = HashMap<String, constant.ProxyState>()
        extra.Range({ k, v =>
            let historyArr = v.history.Copy()
            histories.add(k, constant.ProxyState(v.alive.load(), historyArr))
            return true
        })
        return histories
    }

    // LastDelayForTestUrl return last history record of the specified URL.
    // if proxy is not alive, return the max value of uint16.
    // implements C.Proxy
    public func LastDelayForTestUrl(url: String): UInt16 {
        let maxDelay: UInt16 = UInt16(0xffff)
        let stateOpt = extra.Load(url)
        if (stateOpt.isNone()) {
            return maxDelay
        }
        let state = stateOpt.getOrThrow()
        let isAlive = state.alive.load()
        let lastOpt = state.history.Last()
        if (!isAlive || lastOpt.isNone()) {
            return maxDelay
        }
        let last = lastOpt.getOrThrow()
        if (last.Delay == UInt16(0)) {
            return maxDelay
        }
        return last.Delay
    }

    // WriteJSONInto：按 Marshal 的 map 规则把本代理对象追加进 sb（含花括号、键升序）。
    // 旧实现先把内层适配器序列化成文本、再 json.Parse 回来补外层键、最后整体 Marshal：
    // 一次 GET /proxies（600 代理）要为这趟文本往返付 600 次全文档解析 + 每代理 6~7 次整份拷贝。
    public func WriteJSONInto(sb: StringBuilder): Unit {
        let m = json.JsonMapping()
        if (let Some(oa) <- (adapterV as outbound.ProxyAdapter)) {
            oa.WriteMapping(m)
        } else {
            // 非出站适配器（provider 组装、测试替身等）：保留文本解析兜底，语义不变
            let parsed = json.Parse(String.fromUtf8(adapterV.MarshalJSON()))
            if (let Some(mm) <- (parsed as HashMap<String, Any>)) {
                m.PutAll(mm)
            }
        }

        m.Put("history", delayHistoryToJson(history.Copy()))
        let extraMap = HashMap<String, Any>()
        // 不经 ExtraDelayHistories()（额外一层 map + ProxyState 装箱）
        extra.Range({ k, v =>
            let sm = HashMap<String, Any>()
            sm.add("alive", v.alive.load())
            sm.add("history", delayHistoryToJson(v.history.Copy()))
            extraMap.add(k, sm)
            return true
        })
        m.Put("extra", extraMap)
        m.Put("alive", alive.load())
        m.Put("name", Name())
        m.Put("udp", SupportUDP())
        m.Put("uot", SupportUOT())

        let proxyInfo = ProxyInfo()
        m.Put("xudp", proxyInfo.XUDP)
        m.Put("tfo", proxyInfo.TFO)
        m.Put("mptcp", proxyInfo.MPTCP)
        m.Put("smux", proxyInfo.SMUX)
        m.Put("interface", proxyInfo.Interface)
        m.Put("routing-mark", proxyInfo.RoutingMark)
        m.Put("provider-name", proxyInfo.ProviderName)
        m.Put("dialer-proxy", proxyInfo.DialerProxy)

        m.WriteTo(sb)
    }

    // MarshalJSON implements C.ProxyAdapter
    public func MarshalJSON(): Array<Byte> {
        let sb = StringBuilder()
        WriteJSONInto(sb)
        return sb.toString().toArray()
    }

    // URLTest get the delay for the specified URL
    // implements C.Proxy
    public func URLTest(ctx: context.Context, rawURL: String, expectedStatus: utils.IntRanges<UInt16>): UInt16 {
        var t: UInt16 = UInt16(0)
        var satisfied = false
        var testErr: Option<Exception> = None

        let unified = UnifiedDelay.load()
        var instance: Option<constant.Conn> = None
        var active: Option<net.Conn> = None
        try {
            let addr = urlToMetadata(rawURL)
            let beginMs = nowMs()
            instance = Some(DialContext(ctx, addr))
            var conn: net.Conn = instance.getOrThrow()
            active = Some(conn)
            if (rawURL.startsWith("https://")) {
                let u = url.Parse(rawURL)
                let cfg = tls.TLSConfig()
                cfg.ServerName = u.Hostname()
                // 延迟测试只实现 HTTP/1.1 HEAD，避免服务端协商 h2。
                cfg.NextProtos.add("http/1.1")
                cfg.HandshakeTimeoutMs = urlTestTLSHandshakeTimeoutMs
                let (tlsOpt, tlsErr) = tls.Client(conn, cfg)
                if (tlsErr.isSome()) {
                    throw tlsErr.getOrThrow()
                }
                if (tlsOpt.isNone()) {
                    throw Exception("tls handshake failed")
                }
                conn = tlsOpt.getOrThrow()
                active = Some(conn)
            }
            // Go: http.Client Timeout 30s 且 req.WithContext(ctx)；ctx 更早则取 ctx。
            var deadlineAt = nowMs() + 30000
            if (let Some(dl) <- ctx.Deadline()) {
                let ctxDeadline = dl.toMilliseconds()
                if (ctxDeadline > 0 && ctxDeadline < deadlineAt) {
                    deadlineAt = ctxDeadline
                }
            }
            conn.SetDeadline(deadlineAt)

            var start = beginMs
            var status = httpHeadExchange(conn, rawURL)
            if (unified) {
                let second = nowMs()
                try {
                    status = httpHeadExchange(conn, rawURL)
                    start = second
                } catch (e: Exception) {
                    if (rawURL.startsWith("http://")) {
                        Errorln("${Name()} failed to get the second response from ${rawURL}: ${e.message}")
                        Warnln("It is recommended to use HTTPS for provider.health-check.url and group.url to ensure better reliability. Due to some proxy providers hijacking test addresses and not being compatible with repeated HEAD requests, using HTTP may result in failed tests.")
                    }
                }
            }

            satisfied = expectedStatus.Check(UInt16(status))
            t = UInt16(nowMs() - start)
            if (t == UInt16(0)) {
                // a zero delay means a failed test to callers, so report a test
                // that completed in under a millisecond as 1 ms
                t = UInt16(1)
            }
        } catch (e: Exception) {
            testErr = Some(e)
        }
        if (active.isSome()) {
            active.getOrThrow().Close()
        }

        // 记录（Go defer 逻辑展开）
        let isAlive = testErr.isNone()
        var record = constant.DelayHistory(nowMs(), if (isAlive) { t } else { UInt16(0) })

        alive.store(isAlive)
        history.Put(record)
        if (history.Len() > defaultHistoriesNum) {
            let _ = history.Pop()
        }

        let (stateOpt, _) = extra.LoadOrStoreFn(rawURL, { => internalProxyState() })
        let state = stateOpt.getOrThrow()

        var stateAlive = isAlive
        if (!satisfied) {
            record = constant.DelayHistory(record.Time, UInt16(0))
            stateAlive = false
        }
        state.alive.store(stateAlive)
        state.history.Put(record)
        if (state.history.Len() > defaultHistoriesNum) {
            let _ = state.history.Pop()
        }
        return t
    }

    // ==== 委托内部 adapter（对照 Go Proxy 内嵌 C.ProxyAdapter）====

    // Name implements C.ProxyAdapter
    public func Name(): String {
        return adapterV.Name()
    }

    // Type implements C.ProxyAdapter
    public func Type(): constant.AdapterType {
        return adapterV.Type()
    }

    // Addr implements C.ProxyAdapter
    public func Addr(): String {
        return adapterV.Addr()
    }

    // SupportUDP implements C.ProxyAdapter
    public func SupportUDP(): Bool {
        return adapterV.SupportUDP()
    }

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        return adapterV.ProxyInfo()
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        return adapterV.DialContext(ctx, metadata)
    }

    // ListenPacketContext implements C.ProxyAdapter
    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        return adapterV.ListenPacketContext(ctx, metadata)
    }

    // SupportUOT implements C.ProxyAdapter
    public func SupportUOT(): Bool {
        return adapterV.SupportUOT()
    }

    // IsL3Protocol implements C.ProxyAdapter
    public func IsL3Protocol(metadata: constant.Metadata): Bool {
        return adapterV.IsL3Protocol(metadata)
    }

    // Unwrap implements C.ProxyAdapter
    public func Unwrap(metadata: constant.Metadata, touch: Bool): Option<constant.Proxy> {
        return adapterV.Unwrap(metadata, touch)
    }

    public func Close(): Unit {
        adapterV.Close()
    }
}

public func NewProxy(adapter: constant.ProxyAdapter): Proxy {
    return Proxy(adapter)
}

// delayHistoryToJson：DelayHistory 数组 → JSON 值树（Time 输出 unix 毫秒，
// Go 输出 RFC3339 字符串，见文件头差异说明）。
func delayHistoryToJson(histories: Array<constant.DelayHistory>): ArrayList<Any> {
    let arr = ArrayList<Any>()
    for (h in histories) {
        let m = HashMap<String, Any>()
        m.add("time", h.Time)
        m.add("delay", UInt64(h.Delay))
        arr.add(m)
    }
    return arr
}

// urlToMetadata：测试 URL → Metadata（对照 Go urlToMetadata；
// 复用 common/url 的 net/url 移植，[-] 手写 scheme/host/port 解析）。
func urlToMetadata(rawURL: String): constant.Metadata {
    let u = url.Parse(rawURL)
    var port = u.Port()
    if (port == "") {
        match (u.scheme) {
            case "https" =>
                port = "443"
            case "http" =>
                port = "80"
            case _ =>
                throw Exception("${rawURL} scheme not Support")
        }
    }
    let addr = constant.Metadata()
    addr.SetRemoteAddress(net.JoinHostPort(u.Hostname(), port))
    return addr
}

// httpHeadExchange：在已建立连接上手写 HTTP/1.1 HEAD 请求并读取响应头，
// 返回状态码。失败 throw（对照 Go client.Do 的 err 语义）。
// [-] TLS：https URL 无法握手，由上层 URLTest 捕获记为失败。
func httpHeadExchange(c: net.Conn, rawURL: String): Int64 {
    let u = url.Parse(rawURL)
    // request-target：path?query（无 path 时 "/"；对照 Go req.URL.RequestURI）
    var target = u.EscapedPath()
    if (target == "") {
        target = "/"
    }
    if (u.rawQuery != "") {
        target = target + "?" + u.rawQuery
    }
    // Host：authority（含显式端口，对照 Go req.Host 缺省 u.Host）
    let authority = u.host

    let req = "HEAD ${target} HTTP/1.1\r\n" +
        "Host: ${authority}\r\n" +
        "User-Agent: clash.meta\r\n" +
        "Accept: */*\r\n" +
        "Connection: keep-alive\r\n" +
        "\r\n"
    let bytes = req.toArray()
    var off: Int64 = 0
    while (off < bytes.size) {
        let (n, err) = c.Write(bytes, off, bytes.size - off)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        if (n <= 0) {
            throw Exception("write returned ${n}")
        }
        off += n
    }

    // 读到响应头结束 "\r\n\r\n"（HEAD 无 body）
    let headerBytes = ArrayList<Byte>()
    let tmp = Array<Byte>(512, repeat: 0)
    while (!endsWithCRLFCRLF(headerBytes)) {
        if (headerBytes.size > 16 * 1024) {
            throw Exception("response header too large")
        }
        let (n, err) = c.Read(tmp, 0, tmp.size)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        if (n <= 0) {
            throw Exception("connection closed before response header received")
        }
        var i: Int64 = 0
        while (i < n) {
            headerBytes.add(tmp[i])
            i += 1
        }
    }

    // 解析状态行 "HTTP/1.x NNN ..."
    let headerText = String.fromUtf8(headerBytes.toArray())
    let lineEndOpt = headerText.indexOf("\r\n")
    let statusLine = if (lineEndOpt.isSome()) {
        headerText[0..lineEndOpt.getOrThrow()]
    } else {
        headerText
    }
    let sp1Opt = statusLine.indexOf(" ")
    if (sp1Opt.isNone() || !statusLine.startsWith("HTTP/")) {
        throw Exception("malformed HTTP response: ${statusLine}")
    }
    let sp1 = sp1Opt.getOrThrow()
    var codePart = statusLine[(sp1 + 1)..statusLine.size]
    let sp2Opt = codePart.indexOf(" ")
    if (sp2Opt.isSome()) {
        codePart = codePart[0..sp2Opt.getOrThrow()]
    }
    let codeOpt = Int64.tryParse(codePart)
    if (codeOpt.isNone()) {
        throw Exception("malformed HTTP status code: '${codePart}'")
    }
    return codeOpt.getOrThrow()
}

// endsWithCRLFCRLF：字节列表是否以 "\r\n\r\n" 结尾。
let CR: Byte = UInt8(13)
let LF: Byte = UInt8(10)
func endsWithCRLFCRLF(b: ArrayList<Byte>): Bool {
    let n = b.size
    if (n < 4) {
        return false
    }
    return b[n - 4] == CR && b[n - 3] == LF && b[n - 2] == CR && b[n - 1] == LF
}

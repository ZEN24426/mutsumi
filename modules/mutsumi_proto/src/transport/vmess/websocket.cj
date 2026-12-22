package mutsumi_proto.transport.vmess

// 对照 mihomo transport/vmess/websocket.go 的 StreamWebsocketConn 一族——
// vmess/vless/trojan（以及 gost、v2ray-plugin）出站共用的 WS 客户端传输。
// 差异：
//   - TLS/ECH/uTLS 指纹由调用方在握手前套好（上游把 TLS 放在 streamWebsocketConn 内部、
//     与 WS 请求同一函数里做）。次序仍是"先 TLS 再 GET"，互通无差；唯一区别是带早期数据时
//     上游把 ClientHello 推迟到首次 Write，本端提前发出。
//   - 上游 WebsocketConfig.Headers 是 http.Header（多值），但两个出站都是用
//     Headers.Add(key, value) 逐条灌进去的（adapter/outbound/vmess.go:191-195），
//     键已被 textproto 规范化；本端配置面本就是单值 map，故只有"同一规范化键
//     来自两个不同原始键"这一不可达分支上少一行重复头。
//   - 上游 uri.Host = JoinHostPort(c.Host, c.Port) 只用于 TLS SNI/URL，请求行与 Host 头
//     都由 request.Host（= c.Host，可被 headers["Host"] 覆盖）决定，故本端不带 Port 语义。
//   - 握手字节（请求行/Host/User-Agent 默认排序、?ed= 改写、早期数据接 path 尾后再转义）
//     用 Go 1.27 真库逐条对拍，向量见 verify 的 t_ws154d（oracle /home/zen/cjtmp/ws154d/main.go）。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.sync.{ConditionID, MultiConditionMonitor}

import mutsumi_base.common.base64
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.net
import mutsumi_base.common.io
import mutsumi_base.common.net.GetWebSocketSecAccept
import mutsumi_base.common.url
import mutsumi_log.log.{Level, LogLevel}
import mutsumi_proto.transport.v2rayplugin.{NewWebsocketConn, WebsocketConn}

// WebsocketConfig：上游同名结构体的非 TLS 部分。
public class WebsocketConfig {
    public var Host: String = ""
    public var Path: String = ""
    public var Headers: HashMap<String, String> = HashMap<String, String>()
    public var MaxEarlyData: Int64 = 0
    public var EarlyDataHeaderName: String = ""
    public var V2rayHttpUpgrade: Bool = false
    public var V2rayHttpUpgradeFastOpen: Bool = false
}

// StreamWebsocketConn：上游入口——先做 ?ed=<n> 改写，再决定是否走延迟握手。
public func StreamWebsocketConn(conn: net.Conn, cfg: WebsocketConfig): (net.Conn, Option<Exception>) {
    applyEdQuery(cfg)
    if (cfg.MaxEarlyData > 0) {
        // 上游注释：earlyDataConn 不会把已设的 Deadline 转给 Dial 之后的连接，
        // 所以外面再套一层 DeadlineConn。
        return (net.NewDeadlineConn(WebsocketEarlyDataConn(conn, cfg)), None)
    }
    let (c, e) = dialWebsocket(conn, cfg, "")
    if (e.isSome()) {
        return (conn, e)
    }
    return (net.NewDeadlineConn(c.getOrThrow()), None)
}

// applyEdQuery：上游 StreamWebsocketConn 入口——path 里带 ?ed=<n>（v2ray 的
// "早期数据走 Sec-WebSocket-Protocol"约定）时，用它设定 max-early-data、
// 强制早数头名，并把 ed 从查询串里删掉后重建 path。
func applyEdQuery(cfg: WebsocketConfig): Unit {
    let uOpt: Option<url.URL> = try {
        Some(url.Parse(cfg.Path))
    } catch (_: Exception) {
        None
    }
    if (let Some(u) <- uOpt) {
        let ed = u.Query().Get("ed")
        if (ed != "") {
            if (let Some(n) <- Int64.tryParse(ed)) {
                let q = u.Query()
                q.Del("ed")
                u.rawQuery = q.Encode()
                cfg.MaxEarlyData = n
                cfg.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
                cfg.Path = u.String()
            }
        }
    }
}

// canonicalMIMEKey：textproto.CanonicalMIMEHeaderKey——每个 '-' 分段首字母大写、
// 其余小写；含非 ASCII 或非法字符则原样返回。上游所有头都是 http.Header.Set/Add
// 写进去的（adapter/outbound/vmess.go:193 Add），所以线上名字就是这份规范化结果：
// "Sec-WebSocket-Key" 上线后是 "Sec-Websocket-Key"。
func canonicalMIMEKey(k: String): String {
    let cs = k.toArray()
    if (cs.size == 0) {
        return k
    }
    for (c in cs) {
        let b = Int64(c)
        if (b <= 0x20 || b == 0x3a || b >= 0x7f) {
            return k
        }
    }
    let out = ArrayList<Byte>()
    var upper = true
    for (c in cs) {
        let b = Int64(c)
        if (b == 0x2d) {
            out.add(c)
            upper = true
        } else {
            var v = b
            if (upper) {
                if (v >= 0x61 && v <= 0x7a) {
                    v -= 0x20
                }
            } else if (v >= 0x41 && v <= 0x5a) {
                v += 0x20
            }
            out.add(UInt8(v))
            upper = false
        }
    }
    return String.fromUtf8(out.toArray())
}

func wsKeyLess(a: String, b: String): Bool {
    let x = a.toArray()
    let y = b.toArray()
    var i: Int64 = 0
    while (i < x.size && i < y.size) {
        let cx = Int64(x[i])
        let cy = Int64(y[i])
        if (cx != cy) {
            return cx < cy
        }
        i += 1
    }
    return x.size < y.size
}

// requestTarget：Go http.Request 写出的请求行目标（= url.URL.RequestURI()）。
func requestTarget(u: url.URL): String {
    let p = u.EscapedPath()
    if (u.rawQuery != "") {
        return "${p}?${u.rawQuery}"
    }
    return p
}

// isTokenChar / validFieldName：RFC 7230 的 tchar 集，等价于
// httpguts.ValidHeaderFieldName——Go 的 Header.writeSubset 会直接丢弃非法名头。
const SPECIAL_TOKEN = "!#$%&'*+-.^_`|~"

func isTokenChar(b: Int64): Bool {
    if (b >= 0x30 && b <= 0x39) {
        return true
    }
    if (b >= 0x41 && b <= 0x5a) {
        return true
    }
    if (b >= 0x61 && b <= 0x7a) {
        return true
    }
    for (s in SPECIAL_TOKEN.toArray()) {
        if (Int64(s) == b) {
            return true
        }
    }
    return false
}

func validFieldName(name: String): Bool {
    if (name.size == 0) {
        return false
    }
    for (c in name.toArray()) {
        if (!isTokenChar(Int64(c))) {
            return false
        }
    }
    return true
}

// sanitizeValue：textproto.TrimString + headerNewlineToSpace（Go 写头前两步），
// 顺带堵住配置值里的 CR/LF 头注入。
func sanitizeValue(v: String): String {
    let out = ArrayList<Byte>()
    for (c in v.toArray()) {
        let b = Int64(c)
        if (b == 13 || b == 10) {
            out.add(UInt8(32))
        } else {
            out.add(c)
        }
    }
    return String.fromUtf8(out.toArray()).trimAscii()
}

// WsHeader：http.Header 的最小替身（规范化键 + 多值 + Set/Add/Get/Has/Del）。
class WsHeader {
    private let m: HashMap<String, ArrayList<String>> = HashMap<String, ArrayList<String>>()

    func Set(k: String, v: String): Unit {
        let l = ArrayList<String>()
        l.add(v)
        m.add(canonicalMIMEKey(k), l)
    }

    func Add(k: String, v: String): Unit {
        let ck = canonicalMIMEKey(k)
        match (m.get(ck)) {
            case Some(l) => l.add(v)
            case None =>
                let n = ArrayList<String>()
                n.add(v)
                m.add(ck, n)
        }
    }

    func Get(k: String): String {
        match (m.get(canonicalMIMEKey(k))) {
            case Some(l) => if (l.size > 0) { l[0] } else { "" }
            case None => ""
        }
    }

    // Has：Go 的 Header.has——规范化后查表，空切片也算存在。
    func Has(k: String): Bool {
        return m.get(canonicalMIMEKey(k)).isSome()
    }

    func Del(k: String): Unit {
        m.remove(canonicalMIMEKey(k))
    }

    func names(): Array<String> {
        let out = ArrayList<String>()
        for (k in m.keys()) {
            out.add(k)
        }
        return out.toArray()
    }

    func valuesOf(k: String): ArrayList<String> {
        return m.get(k).getOrThrow()
    }
}

// buildHandshake：按 Go http.Request.Write 的字节次序拼握手请求——
// 请求行、Host、User-Agent（默认 Go-http-client/1.1）、然后其余头**按名字节序排序**。
// 逐行对照 request.go:686-731 + header.go:190-225 与本包 websocket.go 的调用点，
// 向量由 /home/zen/cjtmp/ws154d/main.go（Go 1.27 真库）对拍得到。
func buildHandshake(cfg: WebsocketConfig, secKey: String,
    earlyData: String): (Array<Byte>, Option<Exception>) {
    let uOpt: Option<url.URL> = try {
        Some(url.Parse(cfg.Path))
    } catch (_: Exception) {
        None
    }
    if (uOpt.isNone()) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("parse url ${cfg.Path} error")))
    }
    let u = uOpt.getOrThrow()
    if (!u.path.startsWith("/")) {
        u.path = "/" + u.path
    }
    // 上游的 uri 是新建的（只有 Scheme/Host/Path/RawQuery），既不继承 RawPath 也不带 fragment；
    // 本端复用 Parse 结果，故清掉 rawPath（否则改过 path 后 EscapedPath 会回吐旧串）与 fragment。
    u.rawPath = ""
    u.fragment = ""

    let h = WsHeader()
    for (k in cfg.Headers.keys()) {
        h.Add(k, sanitizeValue(cfg.Headers.get(k).getOrThrow()))
    }
    h.Set("Connection", "Upgrade")
    h.Set("Upgrade", "websocket")
    var reqHost = cfg.Host
    let hostHdr = h.Get("Host")
    if (hostHdr != "") {
        reqHost = hostHdr
    }
    h.Del("Host")
    if (!cfg.V2rayHttpUpgrade) {
        h.Set("Sec-WebSocket-Version", "13")
        h.Set("Sec-WebSocket-Key", secKey)
    }
    if (earlyData != "") {
        if (cfg.EarlyDataHeaderName == "") {
            u.path = u.path + earlyData
        } else {
            h.Set(cfg.EarlyDataHeaderName, earlyData)
        }
    }
    // Go 的 Request.write 总会带 defaultUserAgent，除非头里有 User-Agent（含空值=不发）
    var ua = "Go-http-client/1.1"
    if (h.Has("User-Agent")) {
        ua = h.Get("User-Agent")
    }
    h.Del("User-Agent")

    let target = requestTarget(u)
    for (c in target.toArray()) {
        let b = Int64(c)
        if (b < 0x20 || b == 0x7f) {
            return (Array<Byte>(0, repeat: 0), Some(Exception(
                "net/http: can't write control character in Request.URL")))
        }
    }

    let keys = h.names()
    var i: Int64 = 0
    while (i < keys.size) {
        var j: Int64 = i + 1
        while (j < keys.size) {
            if (wsKeyLess(keys[j], keys[i])) {
                let t = keys[i]
                keys[i] = keys[j]
                keys[j] = t
            }
            j += 1
        }
        i += 1
    }

    var text = "GET ${target} HTTP/1.1\r\n"
    text += "Host: ${reqHost}\r\n"
    if (ua != "") {
        text += "User-Agent: ${ua}\r\n"
    }
    for (k in keys) {
        if (!validFieldName(k)) {
            continue
        }
        for (v in h.valuesOf(k)) {
            text += "${k}: ${sanitizeValue(v)}\r\n"
        }
    }
    text += "\r\n"
    return (text.toArray(), None)
}

func wsWriteAllVM(conn: net.Conn, b: Array<Byte>, offset: Int64,
    length: Int64): Option<Exception> {
    var off = offset
    let end = offset + length
    while (off < end) {
        let (n, e) = conn.Write(b, off, end - off)
        if (e.isSome()) {
            return e
        }
        if (n <= 0) {
            return Some(Exception("websocket: short write"))
        }
        off += n
    }
    return None
}

// scanHead：把已缓冲字节按行切开——行尾 \r\n / \n / 独立 \r 都算，和
// textproto.Reader.ReadLine 同形（Go 的 http.ReadResponse 就走它）。
// 返回（状态行, 头行, 空行之后的字节, 是否已读到空行）。
func scanHead(acc: Array<Byte>): (String, Array<String>, Array<Byte>, Bool) {
    let lines = ArrayList<String>()
    var start: Int64 = 0
    var i: Int64 = 0
    var bodyStart: Int64 = -1
    while (i < acc.size) {
        let b = Int64(acc[i])
        var lineEnd: Int64 = -1
        var next: Int64 = -1
        if (b == 10) {
            lineEnd = i
            next = i + 1
        } else if (b == 13 && i + 1 < acc.size) {
            lineEnd = i
            next = if (Int64(acc[i + 1]) == 10) { i + 2 } else { i + 1 }
        } else {
            i += 1
            continue
        }
        let line = String.fromUtf8(acc[start..lineEnd]).trimAscii()
        lines.add(line)
        if (line == "") {
            bodyStart = next
            break
        }
        start = next
        i = next
    }
    if (bodyStart < 0) {
        return ("", [], Array<Byte>(0, repeat: 0), false)
    }
    let status = if (lines.size > 1) { lines[0] } else { "" }
    let hs = ArrayList<String>()
    for (k in 1..lines.size - 1) {
        hs.add(lines[k])
    }
    var extra = Array<Byte>(0, repeat: 0)
    if (bodyStart < acc.size) {
        extra = Array<Byte>(acc.size - bodyStart, repeat: 0)
        extra[0..extra.size] = acc[bodyStart..acc.size]
    }
    return (status, hs.toArray(), extra, true)
}

// readHandshakeResponse：读到空行为止，返回（状态行, 头行数组, 预读的帧字节）。
func readHandshakeResponse(conn: net.Conn): (String, Array<String>, Array<Byte>,
    Option<Exception>) {
    var acc = Array<Byte>(0, repeat: 0)
    while (acc.size <= 65536) {
        let (status, hs, extra, done) = scanHead(acc)
        if (done) {
            return (status, hs, extra, None)
        }
        let tmp = Array<Byte>(2048, repeat: 0)
        let (n, e) = conn.Read(tmp, 0, tmp.size)
        // Go：textproto 拿到 EOF 一律映射成 io.ErrUnexpectedEOF（"unexpected EOF"）
        if (let Some(ex) <- e) {
            let m = ex.message
            if (m == "EOF" || m == "unexpected EOF") {
                return ("", [], [], Some(io.ErrUnexpectedEOFException()))
            }
            return ("", [], [], e)
        }
        if (n <= 0) {
            return ("", [], [], Some(io.ErrUnexpectedEOFException()))
        }
        let merged = Array<Byte>(acc.size + n, repeat: 0)
        merged[0..acc.size] = acc[0..acc.size]
        merged[acc.size..merged.size] = tmp[0..n]
        acc = merged
    }
    return ("", [], [], Some(Exception("websocket: response too large")))
}

func trimLeftSpaces(s: String): String {
    let cs = s.toArray()
    var i: Int64 = 0
    while (i < cs.size && Int64(cs[i]) == 32) {
        i += 1
    }
    return s[i..cs.size]
}

func allDigits(s: String): Bool {
    if (s.size == 0) {
        return false
    }
    for (c in s.toArray()) {
        let b = Int64(c)
        if (b < 0x30 || b > 0x39) {
            return false
        }
    }
    return true
}

// validHTTPVersion：net/http.ParseHTTPVersion——"HTTP/major.minor"，两段都得是
// 非负整数且 major==1。
func validHTTPVersion(vers: String): Bool {
    if (!vers.startsWith("HTTP/")) {
        return false
    }
    let rest = vers[5..vers.size]
    let dot = rest.indexOf(".")
    if (let Some(di) <- dot) {
        let major = rest[0..di]
        let minor = rest[(di + 1)..rest.size]
        return allDigits(major) && allDigits(minor) && major == "1"
    }
    return false
}

// checkUpgradeResponse：上游 http.ReadResponse + 三项校验。
// 状态行按 Go 的 Cut(" ") 规则解析（"HTTP/1.1  200 OK" 的 status 也是 "200 OK"），
// 错误串逐字对齐 net/http/response.go:172-189 与 "unexpected status: %s"。
// Connection/Upgrade 取**第一个**值（Header.Get == Values(key)[0]），整值 EqualFold——
// 多值头（"Connection: keep-alive, Upgrade"）在上游同样被拒。
func checkUpgradeResponse(statusLine: String, lines: Array<String>): Option<Exception> {
    let sp = statusLine.indexOf(" ")
    if (let None <- sp) {
        return Some(Exception("malformed HTTP response \"${statusLine}\""))
    }
    let ci = sp.getOrThrow()
    let proto = statusLine[0..ci]
    let status = trimLeftSpaces(statusLine[(ci + 1)..statusLine.size])
    let codeSp = status.indexOf(" ")
    let code = if (let Some(k) <- codeSp) {
        status[0..k]
    } else {
        status
    }
    if (code.size != 3 || !allDigits(code)) {
        return Some(Exception("malformed HTTP status code \"${code}\""))
    }
    if (!validHTTPVersion(proto)) {
        return Some(Exception("malformed HTTP version \"${proto}\""))
    }
    var connValue = ""
    var upValue = ""
    var sawConn = false
    var sawUp = false
    for (i in 0..lines.size) {
        let line = lines[i]
        let idx = line.indexOf(":")
        if (let Some(hi) <- idx) {
            let name = line[0..hi].trimAscii().toAsciiLower()
            let value = line[(hi + 1)..line.size].trimAscii()
            if (name == "connection" && !sawConn) {
                connValue = value
                sawConn = true
            } else if (name == "upgrade" && !sawUp) {
                upValue = value
                sawUp = true
            }
        }
    }
    if (code != "101" || connValue.toAsciiLower() != "upgrade" ||
        upValue.toAsciiLower() != "websocket") {
        return Some(Exception("unexpected status: ${status}"))
    }
    return None
}

// dialWebsocket：握手 + 101 校验 + 帧层（或裸 upgrade 模式的原始流）。
// earlyData 是已 base64url 编码好的串（空表示无早期数据）。
func dialWebsocket(conn: net.Conn, cfg: WebsocketConfig,
    earlyData: String): (Option<net.Conn>, Option<Exception>) {
    var secKey = ""
    if (!cfg.V2rayHttpUpgrade) {
        secKey = base64.StdEncoding.encode(cryptoRand(16))
    }
    let (data, be) = buildHandshake(cfg, secKey, earlyData)
    if (be.isSome()) {
        return (None, be)
    }
    let we = wsWriteAllVM(conn, data, 0, data.size)
    if (we.isSome()) {
        return (None, we)
    }
    if (cfg.V2rayHttpUpgrade && cfg.V2rayHttpUpgradeFastOpen) {
        // 上游 N.NewEarlyConn(bufferedConn, verify)：写完立刻返回，
        // 响应校验推迟到首次 Read。
        return (Some(WsFastOpenConn(conn)), None)
    }
    let (statusLine, lines, extra, re) = readHandshakeResponse(conn)
    if (re.isSome()) {
        return (None, re)
    }
    let ce = checkUpgradeResponse(statusLine, lines)
    if (ce.isSome()) {
        return (None, ce)
    }
    if (cfg.V2rayHttpUpgrade) {
        // 裸模式：101 之后就是原始字节流，不套 WS 帧。
        if (extra.size > 0) {
            return (Some(net.NewCachedConn(conn, extra)), None)
        }
        return (Some(conn), None)
    }
    if (Level() == LogLevel.DEBUG) {
        // 上游只在 DEBUG 级才校验 Accept（性能取舍），且先卡长度 28。
        // Header.Get 取第一个值，后面的重复头不参与。
        var accept = ""
        var sawAccept = false
        for (i in 0..lines.size) {
            let line = lines[i]
            let idx = line.indexOf(":")
            if (let Some(ci) <- idx) {
                if (!sawAccept && line[0..ci].trimAscii().toAsciiLower() == "sec-websocket-accept") {
                    accept = line[(ci + 1)..line.size].trimAscii()
                    sawAccept = true
                }
            }
        }
        if (accept.size != 28) {
            return (None, Some(Exception(
                "unexpected Sec-Websocket-Accept length: ${accept.size}")))
        }
        if (GetWebSocketSecAccept(secKey) != accept) {
            return (None, Some(Exception("unexpected Sec-Websocket-Accept")))
        }
    }
    let wc = NewWebsocketConn(conn)
    if (extra.size > 0) {
        wc.SeedRaw(extra)
    }
    return (Some(wc), None)
}

// WsFastOpenConn：v2ray-http-upgrade + fast-open——首次 Write 不等响应，
// 校验推迟到首次 Read（上游 N.NewEarlyConn 语义）。
class WsFastOpenConn <: net.Conn {
    private let underlay: net.Conn
    private var checked = false
    private var fail: Option<Exception> = None
    private var pending = Array<Byte>(0, repeat: 0)
    private var poff: Int64 = 0

    init(underlay: net.Conn) {
        this.underlay = underlay
    }

    func verify(): Option<Exception> {
        if (checked) {
            return fail
        }
        checked = true
        let (statusLine, lines, extra, e) = readHandshakeResponse(underlay)
        if (e.isSome()) {
            fail = e
            return fail
        }
        pending = extra
        fail = checkUpgradeResponse(statusLine, lines)
        return fail
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let e = verify()
        if (e.isSome()) {
            return (0, e)
        }
        if (poff < pending.size) {
            let avail = pending.size - poff
            let n = if (length < avail) { length } else { avail }
            b[offset..offset + n] = pending[poff..poff + n]
            poff += n
            return (n, None)
        }
        return underlay.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return underlay.Write(b, offset, length)
    }

    public func Close(): Unit {
        underlay.Close()
    }

    public func LocalAddr(): net.Addr {
        return underlay.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return underlay.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        underlay.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        underlay.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        underlay.SetWriteDeadline(t)
    }
}

// WebsocketEarlyDataConn：上游 websocketWithEarlyDataConn——首次 Write 取前
// MaxEarlyData 字节做 RawURLEncoding，按 EarlyDataHeaderName 决定进头还是接在
// path 尾巴上，握手续写剩余字节；握手未完成时 Read 阻塞（上游 select { case <-dialed }）。
public class WebsocketEarlyDataConn <: net.Conn {
    private let underlay: net.Conn
    private let cfg: WebsocketConfig
    private let mon: MultiConditionMonitor = MultiConditionMonitor()
    private let cid: ConditionID
    private var inner: Option<net.Conn> = None
    private var fail: Option<Exception> = None
    private var done = false
    private var busy = false
    private var closed = false

    init(underlay: net.Conn, cfg: WebsocketConfig) {
        this.underlay = underlay
        this.cfg = cfg
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    func waitReady(): (Option<net.Conn>, Option<Exception>) {
        this.mon.lock()
        while ((!this.done) && (!this.closed)) {
            this.mon.wait(this.cid, timeout: Duration.millisecond * 3600000)
        }
        let inn = this.inner
        let f = this.fail
        let wasClosed = this.closed
        this.mon.unlock()
        if (let Some(err) <- f) {
            return (None, Some(err))
        }
        if (let Some(conn) <- inn) {
            return (Some(conn), None)
        }
        return (None, Some(Exception(if (wasClosed) {
            "websocket: use of closed connection"
        } else {
            "websocket: not dialed"
        })))
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let (inn, e) = waitReady()
        if (e.isSome()) {
            return (0, e)
        }
        return inn.getOrThrow().Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return (0, Some(Exception("websocket: use of closed connection")))
        }
        if (let Some(err) <- this.fail) {
            this.mon.unlock()
            return (0, Some(err))
        }
        if (let Some(conn) <- this.inner) {
            this.mon.unlock()
            return conn.Write(b, offset, length)
        }
        if (this.busy) {
            // 已有纤维在握手中：等它结束走常规写（早期数据由先到的那次写承载）
            this.mon.unlock()
            let (conn, e) = waitReady()
            if (e.isSome()) {
                return (0, e)
            }
            return conn.getOrThrow().Write(b, offset, length)
        }
        this.busy = true
        this.mon.unlock()
        let take = if (length < this.cfg.MaxEarlyData) { length } else { this.cfg.MaxEarlyData }
        let ed = base64.RawURLEncoding.encode(b[offset..offset + take])
        let (wc, de) = dialWebsocket(this.underlay, this.cfg, ed)
        this.mon.lock()
        this.busy = false
        this.done = true
        if (de.isSome()) {
            this.fail = de
        } else {
            this.inner = wc
        }
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        if (de.isSome()) {
            this.underlay.Close()
            return (0, de)
        }
        let conn = wc.getOrThrow()
        if (take < length) {
            let (_, we) = conn.Write(b, offset + take, length - take)
            if (we.isSome()) {
                return (0, we)
            }
        }
        return (length, None)
    }

    public func Close(): Unit {
        this.mon.lock()
        this.closed = true
        let inn = this.inner
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        match (inn) {
            case Some(conn) => conn.Close()
            case None => this.underlay.Close()
        }
    }

    func current(): net.Conn {
        this.mon.lock()
        let inn = this.inner
        this.mon.unlock()
        match (inn) {
            case Some(conn) => return conn
            case None => return this.underlay
        }
    }

    public func LocalAddr(): net.Addr {
        return current().LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return current().RemoteAddr()
    }

    // 上游：握完成立前 SetReadDeadline/SetWriteDeadline 直接 return nil（不落到底层）。
    public func SetDeadline(t: Int64): Unit {
        this.SetReadDeadline(t)
        this.SetWriteDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.mon.lock()
        let inn = this.inner
        this.mon.unlock()
        if (let Some(conn) <- inn) {
            conn.SetReadDeadline(t)
        }
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.mon.lock()
        let inn = this.inner
        this.mon.unlock()
        if (let Some(conn) <- inn) {
            conn.SetWriteDeadline(t)
        }
    }
}

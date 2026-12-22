package mortis_ctl.hub.route

// 手写最小 HTTP/1.1 服务器层（上游用 metacubex/http（Go net/http fork）；
// MiaoMeng 无 http 栈 [-]，按 net/http 服务端语义实现 route 所需子集）。
// 覆盖：
//   - 请求解析：请求行/头域/Content-Length 与 chunked body/keep-alive 循环
//   - 响应写出：状态行/头域/Content-Length 或 chunked 流式（Flush 即发一个 chunk）
//   - Hijack：WebSocket 升级接管（返回底层 net.Conn）
//   - http.Header 语义子集：文本规范化键（mime.CanonicalMIMEHeaderKey）
// 差异：
//   - 头域多值仅保留首值（map[string]string 承载；route 消费面均单值）
//   - Expect: 100-continue 不处理（route 客户端不发）

import std.collection.ArrayList
import std.collection.HashMap
import std.convert.*
import std.sync.AtomicBool

import mutsumi_base.common.context
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.url
import mutsumi_log.log

// probeTickMs：断连探针的读轮询粒度（毫秒），与 common.cj 的 wsTickMs 同口径。
let probeTickMs: Int64 = 250

// ===== Request =====

public class Request {
    public var Method: String = "GET"
    // Path：路由匹配用路径（无 query）。对齐 Go net/url + chi：
// 存在 RawPath（转义形态与默认转义不同）时用原文，否则用解码后的 Path。
    public var Path: String = "/"
    // RawQuery：query 原文
    public var RawQuery: String = ""
    public var Proto: String = "HTTP/1.1"
    public var ProtoMajor: Int64 = 1
    public var ProtoMinor: Int64 = 1
    public var Host: String = ""
    public let Header: HeaderMap = HeaderMap()
    public var Body: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var RemoteAddr: String = ""
    // URLParams：路由器填充的路径参数（原文，未转义）
    public let URLParams: HashMap<String, String> = HashMap<String, String>()

    // ===== 取消位（挂账 #110）=====
    // Ctx：对齐 Go r.Context()。/traffic、/memory、/logs、/connections 四条推流腿靠它
    // 在客户端 FIN/RST 后退出，而不是等下一次写失败才被动抛 WriteError。
    public var Ctx: context.Context = context.Background()
    private var cancelState: Option<context.CancelContext> = None
    // probeReader：handleConn 绑定的请求读取器（net.BufferedReader）。
    private var probeReader: Option<io.Reader> = None
    // probeConn：同一条连接的底层 net.Conn，探针靠它设/清短读截止（无它则起不了探针）。
    private var probeConn: Option<net.Conn> = None
    private var probeStarted: Bool = false
    private var probeStop: AtomicBool = AtomicBool(false)
    private var probeDone: AtomicBool = AtomicBool(true)

    public init() {
    }

    // AttachCancel：由 handleConn 在分发前调用（每请求一次）。父上下文取 Background，
    // 故本节点不挂到任何取消树上（见 context.cj:188 的 attach 分支），无需配对摘除。
    public func AttachCancel(cc: context.CancelContext): Unit {
        cancelState = Some(cc)
        Ctx = cc
    }

    // BindReader：绑定读取器，供 EnableDisconnectProbe 使用。
    public func BindReader(r: io.Reader): Unit {
        probeReader = Some(r)
    }

    // BindConn：绑定底层连接，供 EnableDisconnectProbe 设/清读截止。
    public func BindConn(c: net.Conn): Unit {
        probeConn = Some(c)
    }

    // CancelRequest：中断本请求，幂等（对照 Go cancel()）。
    public func CancelRequest(): Unit {
        match (cancelState) {
            case Some(cc) => cc.Cancel()
            case None => ()
        }
    }

    // IsCancelled：推流腿每拍查一次。
    public func IsCancelled(): Bool {
        return Ctx.Done()
    }

    // WaitCancelled：阻塞直到本请求被取消。腿用它 + 一条 spawn 把自己正在阻塞的
    // 无超时等待（如 observable.Subscription.Take）唤醒。
    public func WaitCancelled(): Bool {
        match (cancelState) {
            case Some(cc) => return cc.WaitDone()
            case None => return false
        }
    }

    // EnableDisconnectProbe：起一条只读探针，把 FIN/RST 变成 CancelRequest()。
    // 只能在"响应已 commit、handler 独占连接"的推流分支调用：此刻 parseRequest 已把
    // 请求体读净，读取器上剩下的字节只可能是对端下一句话或 FIN。
    // 幂等：重复调用只起一条探针。
    // 读腿按 StlsTickReader 的模式切成"短读截止轮询 + 停止标记"：cjnative 的阻塞读
    // 不会被同进程 Close/SetDeadline 唤醒，只靠标记 + 一个 tick 的自查才能保证退出。
    // TODO(拆包后统一修)：HTTP pipelining 下探针会与下一个请求体抢字节。面板客户端
    //   （metacubexd / Clash 系）不用 pipelining，且探针只在长驻推流腿上启用，故先按
    //   最小实现放行；StopProbe 会等探针真正退出后才把读取器交回 parseRequest。
    public func EnableDisconnectProbe(): Unit {
        if (probeStarted) {
            return
        }
        match (probeReader) {
            case Some(r) =>
                match (probeConn) {
                    case Some(c) =>
                        probeStarted = true
                        probeStop.store(false)
                        probeDone.store(false)
                        spawn {
                            let p = Array<Byte>(64, repeat: 0)
                            var alive: Bool = true
                            while (alive && !probeStop.load() && !this.IsCancelled()) {
                                try {
                                    c.SetReadDeadline(nowMsRoute() + probeTickMs)
                                } catch (_: Exception) {
                                    ()
                                }
                                let (n, err) = r.Read(p, 0, 64)
                                if (n > 0) {
                                    continue
                                }
                                match (err) {
                                    case Some(e) =>
                                        // 读超时不是断连（对端可能只是没话讲）。
                                        if (!wsIsTimeout(e)) {
                                            alive = false
                                        }
                                    case None => alive = false
                                }
                            }
                            try {
                                c.SetReadDeadline(0) // 不把 250ms 读截止留给下一个请求
                            } catch (_: Exception) {
                                ()
                            }
                            probeDone.store(true)
                            this.CancelRequest()
                        }
                    case None => ()
                }
            case None => ()
        }
    }

    // StopProbe：置停止标记并等探针真正退出（一个 tick 内必退）。必须等退出后才能把
    // 同一个读取器交回 parseRequest，否则两条读者会抢字节。
    public func StopProbe(): Unit {
        probeStop.store(true)
        var waited: Int64 = 0
        while (!probeDone.load() && waited < probeTickMs * 4) {
            sleep(Duration.millisecond * 10)
            waited += 10
        }
    }

    // URLParam 返回路径参数原文。
    public func URLParam(name: String): String {
        match (URLParams.get(name)) {
            case Some(v) => return v
            case None => return ""
        }
    }

    // Query 返回解析后的查询串。
    public func Query(): url.Values {
        return url.ParseQuery(RawQuery)
    }
}

// ===== Header =====

// canonicalMIMEHeaderKey：textproto 规范化（"content-type" → "Content-Type"）。
func canonicalMIMEHeaderKey(s: String): String {
    let bytes = s.toArray()
    let out = Array<Byte>(bytes.size, repeat: 0)
    var upper: Bool = true
    var i: Int64 = 0
    while (i < bytes.size) {
        var b = bytes[i]
        if (upper && b >= 0x61 && b <= 0x7A) { // 'a'-'z'
            b = b - 0x20
        } else if (!upper && b >= 0x41 && b <= 0x5A) { // 'A'-'Z'
            b = b + 0x20
        }
        out[i] = b
        upper = b == 0x2D // '-'
        i += 1
    }
    return String.fromUtf8(out)
}

// HeaderMap：大小写不敏感头域（canonical 键存储，仅保留首值）。
public class HeaderMap {
    private let m: HashMap<String, String> = HashMap<String, String>()

    public init() {
    }

    public func Get(key: String): String {
        match (m.get(canonicalMIMEHeaderKey(key))) {
            case Some(v) => return v
            case None => return ""
        }
    }

    public func Set(key: String, value: String): Unit {
        m.add(canonicalMIMEHeaderKey(key), value)
    }

    public func Add(key: String, value: String): Unit {
        let ck = canonicalMIMEHeaderKey(key)
        if (!m.contains(ck)) {
            m.add(ck, value)
        }
    }

    public func Del(key: String): Unit {
        m.remove(canonicalMIMEHeaderKey(key))
    }

    public func Keys(): Array<String> {
        return m.keys().toArray()
    }

    public func Contains(key: String): Bool {
        return m.contains(canonicalMIMEHeaderKey(key))
    }
}

// ===== ResponseWriter =====

// WriteError：写出错误。
public class WriteError <: Exception {
    public init(msg: String) {
        super(msg)
    }
}

public class ResponseWriter {
    private let conn: net.Conn
    private var status: Int64 = 200
    private let header: HeaderMap = HeaderMap()
    private var wroteHeader: Bool = false
    private var hijacked: Bool = false
    private var chunked: Bool = false
    private var buf: ArrayList<Byte> = ArrayList<Byte>()
    private var closeAfterReply: Bool = false

    public init(conn: net.Conn) {
        this.conn = conn
    }

    // Header 返回响应头（提交前可修改）。
    public func Header(): HeaderMap {
        return header
    }

    // WriteHeader 设置状态码（首次生效）。
    public func WriteHeader(code: Int64): Unit {
        if (!wroteHeader) {
            status = code
        }
    }

    // Status 返回当前状态码（测试用）。
    public func Status(): Int64 {
        return status
    }

    // Hijacked 是否已被接管。
    public func Hijacked(): Bool {
        return hijacked
    }

    // StatusCommitted：状态行是否已提交（handler panic 兜底用）。
    public func StatusCommitted(): Bool {
        return wroteHeader || hijacked
    }

    // Hijack 接管连接（WebSocket 升级用）。
    public func Hijack(): net.Conn {
        wroteHeader = true
        hijacked = true
        return conn
    }

    public func Conn(): net.Conn {
        return conn
    }

    // Write 追加写入缓冲。
    public func Write(data: Array<Byte>): Unit {
        for (b in data) {
            buf.add(b)
        }
    }

    public func WriteString(s: String): Unit {
        Write(s.toArray())
    }

    // commit：写状态行+头域（首个 chunk 前）。
    private func commit(): Unit {
        if (wroteHeader) {
            return
        }
        wroteHeader = true
        let sb = StringBuilder()
        sb.append("HTTP/1.1 ${status} ${statusText(status)}\r\n")
        if (header.Get("Content-Length") == "" && status != 204 && status != 304) {
            chunked = true
            header.Set("Transfer-Encoding", "chunked")
        }
        for (k in header.Keys()) {
            sb.append("${k}: ${header.Get(k)}\r\n")
        }
        sb.append("\r\n")
        writeAll(sb.toString().toArray())
    }

    // Flush：提交（如未提交）并把缓冲作为一个 chunk 发出。
    public func Flush(): Unit {
        if (hijacked) {
            return
        }
        commit()
        if (chunked) {
            let data = buf.toArray()
            buf = ArrayList<Byte>()
            if (data.size > 0) {
                // RFC 9112：chunk-size 为十六进制
                writeAll("${chunkSizeToHex(data.size)}\r\n".toArray())
                writeAll(data)
                writeAll("\r\n".toArray())
            }
            return
        }
        // 非 chunked（带 Content-Length）流式直写
        let data = buf.toArray()
        buf = ArrayList<Byte>()
        if (data.size > 0) {
            writeAll(data)
        }
    }

    // finish：handler 返回后收尾（写终块/补 Content-Length 响应/关连接标记）。
    public func finish(): Unit {
        if (hijacked) {
            return
        }
        if (!wroteHeader) {
            // 整体响应：补 Content-Length 一次写出（204/304 无 body 无长度头）
            if (status != 204 && status != 304) {
                header.Set("Content-Length", "${buf.size}")
            }
            commit()
            let data = buf.toArray()
            if (data.size > 0) {
                writeAll(data)
            }
            return
        }
        if (chunked) {
            Flush()
            writeAll("0\r\n\r\n".toArray())
        } else {
            Flush()
        }
    }

    private func writeAll(data: Array<Byte>): Unit {
        var off: Int64 = 0
        while (off < data.size) {
            let (n, err) = conn.Write(data, off, data.size - off)
            if (err.isSome()) {
                throw WriteError(err.getOrThrow().message)
            }
            off += n
        }
    }
}

// statusText：常用状态码原因短语。
func statusText(code: Int64): String {
    match (code) {
        case 200 => return "OK"
        case 204 => return "No Content"
        case 301 => return "Moved Permanently"
        case 302 => return "Found"
        case 304 => return "Not Modified"
        case 307 => return "Temporary Redirect"
        case 400 => return "Bad Request"
        case 401 => return "Unauthorized"
        case 403 => return "Forbidden"
        case 404 => return "Not Found"
        case 405 => return "Method Not Allowed"
        case 408 => return "Request Timeout"
        case 411 => return "Length Required"
        case 413 => return "Request Entity Too Large"
        case 426 => return "Upgrade Required"
        case 500 => return "Internal Server Error"
        case 501 => return "Not Implemented"
        case 502 => return "Bad Gateway"
        case 503 => return "Service Unavailable"
        case 504 => return "Gateway Timeout"
        case _ => return "Status"
    }
}

// ===== 请求解析 =====

// readHeaderLine：读一行（\r\n / \n 结尾剥除）。
private func readHeaderLine(r: io.Reader): (String, Option<Exception>) {
    let buf = ArrayList<Byte>()
    let one = Array<Byte>(1, repeat: 0)
    while (true) {
        let (_, err) = io.ReadFull(r, one, 0, 1)
        if (err.isSome()) {
            if (buf.size == 0) {
                return ("", err)
            }
            return (String.fromUtf8(buf.toArray()), None)
        }
        if (one[0] == 0x0A) { // '\n'
            var n = buf.size
            if (n > 0 && buf[n - 1] == 0x0D) {
                n -= 1
            }
            return (String.fromUtf8(buf.toArray()[0..n]), None)
        }
        if (buf.size >= 16384) {
            return ("", Some(Exception("http: line too long")))
        }
        buf.add(one[0])
    }
    throw IllegalStateException("unreachable")
}

func trimSpace(s: String): String {
    let bytes = s.toArray()
    var start: Int64 = 0
    var end: Int64 = bytes.size
    while (start < end && (bytes[start] == 0x20 || bytes[start] == 0x09)) {
        start += 1
    }
    while (end > start && (bytes[end - 1] == 0x20 || bytes[end - 1] == 0x09)) {
        end -= 1
    }
    return String.fromUtf8(bytes[start..end])
}

// parseRequest 从连接解析一个请求（EOF 时返回 None）。
private func parseRequest(r: io.Reader, remoteAddr: String): Option<Request> {
    let req = Request()
    req.RemoteAddr = remoteAddr
    var (line, err) = readHeaderLine(r)
    if (err.isSome()) {
        return None
    }
    line = trimSpace(line)
    if (line == "") {
        // 容忍前导空行（robustness），再读一行
        let (l2, err2) = readHeaderLine(r)
        if (err2.isSome()) {
            return None
        }
        line = trimSpace(l2)
        if (line == "") {
            return None
        }
    }
    // 请求行：METHOD SP TARGET SP PROTO
    let sp1 = line.indexOf(" ")
    if (sp1.isNone() || sp1.getOrThrow() <= 0) {
        return None
    }
    let rest = line[(sp1.getOrThrow() + 1)..line.size]
    let sp2 = rest.lastIndexOf(" ")
    if (sp2.isNone() || sp2.getOrThrow() <= 0) {
        return None
    }
    req.Method = line[0..sp1.getOrThrow()]
    req.Proto = rest[(sp2.getOrThrow() + 1)..rest.size]
    let target = rest[0..sp2.getOrThrow()]
    // proto 解析
    if (req.Proto.startsWith("HTTP/")) {
        let parts = req.Proto.split(".")
        if (parts.size == 2) {
            let majorOpt = Int64.tryParse(parts[0]["HTTP/".size..parts[0].size])
            let minorOpt = Int64.tryParse(parts[1])
            if (majorOpt.isSome() && minorOpt.isSome()) {
                req.ProtoMajor = majorOpt.getOrThrow()
                req.ProtoMinor = minorOpt.getOrThrow()
            }
        }
    }
    // target → path + query（origin-form 与 absolute URI 均处理）
    let u = url.Parse(target)
    // 对齐 chi：RawPath 非空时按原文路由（%2F 保持单段），URLParam 再由 getEscapeParam 解码
    req.Path = if (u.rawPath != "") {
        u.rawPath
    } else {
        u.path
    }
    req.RawQuery = u.rawQuery
    if (req.Path == "") {
        req.Path = "/"
    }
    // 头域
    var contentLength: Int64 = -1
    var chunkedBody: Bool = false
    var connHeader: String = ""
    while (true) {
        let (h, herr) = readHeaderLine(r)
        if (herr.isSome()) {
            return None
        }
        if (h == "") {
            break
        }
        let ci = h.indexOf(":")
        if (ci.isNone()) {
            continue
        }
        let key = trimSpace(h[0..ci.getOrThrow()])
        let value = trimSpace(h[(ci.getOrThrow() + 1)..h.size])
        if (key == "") {
            continue
        }
        req.Header.Add(key, value)
        let ck = canonicalMIMEHeaderKey(key)
        if (ck == "Host") {
            req.Host = value
        } else if (ck == "Content-Length") {
            let nOpt = Int64.tryParse(value)
            if (nOpt.isSome()) {
                contentLength = nOpt.getOrThrow()
            }
        } else if (ck == "Transfer-Encoding") {
            let lower = lowerASCII(value)
            if (lower.contains("chunked")) {
                chunkedBody = true
            }
        } else if (ck == "Connection") {
            connHeader = lowerASCII(value)
        }
    }
    // body
    if (chunkedBody) {
        var body = ArrayList<Byte>()
        while (true) {
            let (sizeLine, serr) = readHeaderLine(r)
            if (serr.isSome()) {
                return None
            }
            let sl = sizeLine.indexOf(";")
            let sizeText = if (sl.isSome()) {
                sizeLine[0..sl.getOrThrow()]
            } else {
                sizeLine
            }
            let sizeOpt = Int64.tryParse(trimSpace(sizeText), radix: 16)
            if (sizeOpt.isNone()) {
                return None
            }
            let size = sizeOpt.getOrThrow()
            if (size == 0) {
                // trailing headers 至空行
                while (true) {
                    let (tl, terr) = readHeaderLine(r)
                    if (terr.isSome() || tl == "") {
                        break
                    }
                }
                break
            }
            let chunk = Array<Byte>(size, repeat: 0)
            let (_, rerr) = io.ReadFull(r, chunk, 0, size)
            if (rerr.isSome()) {
                return None
            }
            for (b in chunk) {
                body.add(b)
            }
            // 尾部 CRLF
            let (cr, crerr) = readHeaderLine(r)
            if (crerr.isSome()) {
                return None
            }
        }
        req.Body = body.toArray()
    } else if (contentLength > 0) {
        let body = Array<Byte>(contentLength, repeat: 0)
        let (_, rerr) = io.ReadFull(r, body, 0, contentLength)
        if (rerr.isSome()) {
            return None
        }
        req.Body = body
    }
    // keep-alive 判定记入请求（由 serve 循环消费）
    if (connHeader.contains("close")) {
        req.Header.Set("X-MiaoMeng-Conn-Close", "1")
    }
    return Some(req)
}

func lowerASCII(s: String): String {
    let bytes = s.toArray()
    let out = Array<Byte>(bytes.size, repeat: 0)
    var i: Int64 = 0
    while (i < bytes.size) {
        var b = bytes[i]
        if (b >= 0x41 && b <= 0x5A) {
            b = b + 0x20
        }
        out[i] = b
        i += 1
    }
    return String.fromUtf8(out)
}

// ===== 服务器 =====

// Handler：请求处理函数。
public type Handler = (ResponseWriter, Request) -> Unit

// Middleware：中间件（包一层 Handler）。
public type Middleware = (Handler) -> Handler

// Server：HTTP/1.1 服务器（每连接单线程处理，keep-alive 循环）。
public class Server {
    private let handler: Handler
    private let listener: net.Listener

    public init(listener: net.Listener, handler: Handler) {
        this.listener = listener
        this.handler = handler
    }

    // Serve 阻塞接收连接（异常即返回）。
    public func Serve(): Unit {
        while (true) {
            let conn = try {
                listener.Accept()
            } catch (_: Exception) {
                return
            }
            spawn {
                handleConn(conn)
            }
        }
    }

    private func handleConn(conn: net.Conn): Unit {
        let br = net.BufferedReader(conn, 4096)
        while (true) {
            let reqOpt = parseRequest(br, conn.RemoteAddr().toString())
            if (reqOpt.isNone()) {
                break
            }
            let req = reqOpt.getOrThrow()
            req.BindReader(br)
            req.BindConn(conn)
            let (cc, _) = context.WithCancel(context.Background())
            req.AttachCancel(cc)
            let w = ResponseWriter(conn)
            try {
                handler(w, req)
                w.finish()
            } catch (_: WriteError) {
                // 客户端断开：先停探针并置取消位（推流腿若在别的纤程上等 Ctx，能立刻醒），再关连接
                req.StopProbe()
                req.CancelRequest()
                conn.Close()
                return
            } catch (e: Exception) {
                // handler panic 兜底（对应 Go net/http recover）：500
                req.StopProbe()
                log.Errorln("http: handler error: ${e.message}")
                try {
                    if (!w.StatusCommitted()) {
                        w.Header().Set("Content-Type", "application/json")
                        w.WriteHeader(500)
                        w.WriteString("{\"message\":\"Internal Server Error\"}")
                        w.finish()
                    }
                } catch (_: Exception) {
                    ()
                }
            }
            // 探针若还在跑，必须等它退出后再把读取器交回 parseRequest（两条读者会抢字节）。
            req.StopProbe()
            if (w.Hijacked()) {
                return // ws 接管，所有权移交升级方
            }
            if (req.Header.Get("X-MiaoMeng-Conn-Close") == "1" ||
                w.Header().Get("Connection") == "close") {
                break
            }
            // 推流腿被取消后不再回到 parseRequest：探针可能正阻塞在同一读取器上，
            // 再开一个读者会与之抢字节（见 EnableDisconnectProbe 的 TODO）。
            if (req.IsCancelled()) {
                break
            }
        }
        conn.Close()
    }
}

// chunkSizeToHex：chunked 编码的 chunk-size（十六进制小写）。
func chunkSizeToHex(n: Int64): String {
    let hex = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
    if (n < 16) {
        return hex[n]
    }
    return chunkSizeToHex(n / 16) + hex[n % 16]
}

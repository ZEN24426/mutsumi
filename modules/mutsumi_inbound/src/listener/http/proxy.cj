package mutsumi_inbound.listener.http

// 对齐 mihomo listener/http/proxy.go。
// 差异（无 http 栈 [-]）：
//   - 明文请求：keep-alive 循环（逐请求 dial+Pipe 走 tunnel）；按 Content-Length/
//     chunked/EOF 三种 body 分帧转发请求与响应；redirect 由客户端自行处理（raw 中继）；
//     连接复用判定同上游（proxy.go:52）——只看 Proxy-Connection: keep-alive，其余回完即关；
//     响应头原样中继（上游由 net/http 重新分帧并按字母序写出，顺序/Connection 取值有差异）；
//   - websocket/upgrade（upgrade.go）[-]，按普通明文请求中继；
//   - 认证（Basic）/CONNECT hijack 语义与上游一致。

import std.collection.ArrayList
import std.convert.*
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_log.log
import mutsumi_proto.transport.socks5

func authStoreAuthenticator(store: Option<constant.AuthStore>): Option<constant.Authenticator> {
    match (store) {
        case Some(s) =>
            return s.Authenticator()
        case None =>
            return None
    }
}

// parseAddrWithDefaultPort：host[:port] → socks5.Addr；缺端口补 defaultPort。
func parseAddrWithDefaultPort(host: String, defaultPort: String): Option<socks5.Addr> {
    var hp = host
    try {
        let _ = net.SplitHostPort(host)
    } catch (e: Exception) {
        hp = net.JoinHostPort(host, defaultPort)
    }
    return socks5.ParseAddr(hp)
}

// originForm：绝对 URI → origin-form 路径；其余原样返回。
func originForm(uri: String): String {
    let lower = uri.toAsciiLower()
    let schemeEnd: Int64 = if (lower.startsWith("http://")) {
        "http://".size
    } else if (lower.startsWith("https://")) {
        "https://".size
    } else {
        return uri
    }
    let authority = uri[schemeEnd..uri.size]
    let slashOpt = authority.indexOf("/")
    if (slashOpt.isNone()) {
        return "/"
    }
    let slash = slashOpt.getOrThrow()
    return authority[slash..authority.size]
}

// writeSimpleResponse：写一个无 body 的状态响应（对齐 responseWith + resp.Write）。
func writeSimpleResponse(conn: net.Conn, proto: String, code: Int64, status: String,
    extraHeaders: Array<(String, String)>): Option<Exception> {
    var head = "HTTP/1.1 ${code} ${status}\r\n"
    head += "Content-Length: 0\r\n"
    for ((n, v) in extraHeaders) {
        head += "${n}: ${v}\r\n"
    }
    head += "\r\n"
    let bytes = head.toArray()
    let (_, err) = conn.Write(bytes, 0, bytes.size)
    return err
}

func badRequest(conn: net.Conn, request: Request): Unit {
    let _ = writeSimpleResponse(conn, request.Proto, 400, "Bad Request", Array<(String, String)>(0, repeat: ("", "")))
    conn.Close()
}

// HandleConn：HTTP(S) 代理主入口。
public func HandleConn(c: net.Conn, tunnel: constant.Tunnel, store: Option<constant.AuthStore>,
    additions: Array<inbound.Addition>): Unit {
    let conn = net.NewBufferedConn(c)

    let authenticator = authStoreAuthenticator(store)
    // trusted := authenticator == nil // disable authenticate if lru is nil

    let (reqOpt, rerr) = ReadRequest(conn)
    if (rerr.isSome()) {
        c.Close()
        return
    }
    let request = reqOpt.getOrThrow()
    request.RemoteAddr = conn.RemoteAddr().toString()

    // authenticate：Basic 代理认证（语义对齐上游 authenticate()）
    if (authenticator.isSome()) {
        let credential = parseBasicProxyAuthorization(request)
        if (credential == "") {
            let _ = writeSimpleResponse(conn, request.Proto, 407, "Proxy Authentication Required",
                [("Proxy-Authenticate", "Basic")])
            c.Close()
            return
        }
        let (user, pass, derr) = decodeBasicProxyAuthorization(credential)
        if (derr.isSome() || !((authenticator.getOrThrow()).Verify(user, pass))) {
            log.Infoln("Auth failed from ${request.RemoteAddr}")
            let _ = writeSimpleResponse(conn, request.Proto, 403, "Forbidden", Array<(String, String)>(0, repeat: ("", "")))
            c.Close()
            return
        }
        log.Debugln("Auth success from ${request.RemoteAddr} -> ${user}")
    }

    if (request.Method == "CONNECT") {
        // Manual writing to support CONNECT for http 1.0 (workaround for uplay client)
        let established = "HTTP/${request.ProtoMajor}.${request.ProtoMinor} 200 Connection established\r\n\r\n"
        let establishedBytes = established.toArray()
        let (_, werr) = conn.Write(establishedBytes, 0, establishedBytes.size)
        if (werr.isSome()) {
            c.Close()
            return
        }

        match (parseAddrWithDefaultPort(request.Host, "443")) {
            case Some(target) =>
                let (nc, metadata) = inbound.NewHTTPS(target, conn, additions)
                tunnel.HandleTCPConn(nc, metadata)
            case None =>
                badRequest(conn, request)
        }
        return // hijack connection
    }

    // 明文请求：改写+中继
    if (request.Host == "") {
        badRequest(conn, request)
        return
    }

    // 注意：Connection/Proxy-Connection 必须留给 handlePlainHTTP 自行判定后再剥，
    // 提前剥掉会让首个请求的客户端复用意图丢失（实测挂到超时）。

    match (parseAddrWithDefaultPort(request.Host, "80")) {
        case Some(target) =>
            handlePlainHTTP(conn, request, tunnel, additions)
        case None =>
            badRequest(conn, request)
    }
}

// ===== HTTP/1 分帧辅助（keep-alive） =====

func readHTTPLine(r: io.Reader): (String, Option<Exception>) {
    let buf = ArrayList<Byte>()
    let one = Array<Byte>(1, repeat: 0)
    while (true) {
        let (_, err) = io.ReadFull(r, one, 0, 1)
        if (err.isSome()) {
            return ("", err)
        }
        if (one[0] == 0x0A) {
            var n = buf.size
            if (n > 0 && buf[n - 1] == 0x0D) {
                n -= 1
            }
            return (String.fromUtf8(buf.toArray()[0..n]), None)
        }
        if (buf.size >= 8192) {
            return ("", Some(Exception("http: line too long")))
        }
        buf.add(one[0])
    }
    throw IllegalStateException("unreachable")
}

func copyExact(dst: io.Writer, src: io.Reader, n: Int64): Option<Exception> {
    let buf = Array<Byte>(16384, repeat: 0)
    var left = n
    while (left > 0) {
        let want = if (left < buf.size) { left } else { buf.size }
        let (rn, re) = io.ReadFull(src, buf, 0, want)
        if (re.isSome()) {
            return re
        }
        let (_, we) = dst.Write(buf, 0, rn)
        if (we.isSome()) {
            return we
        }
        left -= rn
    }
    return None
}

func parseHexInt(s: String): Int64 {
    if (s == "") {
        return -1
    }
    var v: Int64 = 0
    for (c in s.toArray()) {
        var d: Int64 = -1
        if (c >= 48 && c <= 57) {
            d = Int64(c - 48)
        } else if (c >= 97 && c <= 102) {
            d = Int64(c - 87)
        } else if (c >= 65 && c <= 70) {
            d = Int64(c - 55)
        }
        if (d < 0) {
            return -1
        }
        v = v * 16 + d
    }
    return v
}

// copyChunkedRaw：原样转发 chunked body（含 trailer 结束空行）。
func copyChunkedRaw(dst: io.Writer, src: io.Reader): Option<Exception> {
    while (true) {
        let (line, le) = readHTTPLine(src)
        if (le.isSome()) {
            return le
        }
        let lb = (line + "\r\n").toArray()
        let (_, we) = dst.Write(lb, 0, lb.size)
        if (we.isSome()) {
            return we
        }
        var sizeStr = line
        let semi = sizeStr.indexOf(";")
        if (let Some(si) <- semi) {
            sizeStr = sizeStr[0..si]
        }
        let sz = parseHexInt(sizeStr.trimAscii())
        if (sz < 0) {
            return Some(Exception("http: bad chunk size"))
        }
        if (sz == 0) {
            // trailers 至空行
            while (true) {
                let (tl, te) = readHTTPLine(src)
                if (te.isSome()) {
                    return te
                }
                let tb = (tl + "\r\n").toArray()
                let (_, twe) = dst.Write(tb, 0, tb.size)
                if (twe.isSome()) {
                    return twe
                }
                if (tl == "") {
                    return None
                }
            }
        }
        let ce = copyExact(dst, src, sz)
        if (ce.isSome()) {
            return ce
        }
        // chunk 尾 CRLF
        let crlf = Array<Byte>(2, repeat: 0)
        let (_, cfe) = io.ReadFull(src, crlf, 0, 2)
        if (cfe.isSome()) {
            return cfe
        }
        let (_, cwe) = dst.Write(crlf, 0, 2)
        if (cwe.isSome()) {
            return cwe
        }
    }
    throw IllegalStateException("unreachable")
}

func connectionKeepAlive(protoMinor: Int64, connHdr: String): Bool {
    let v = connHdr.toAsciiLower()
    if (protoMinor >= 1) {
        return !v.contains("close")
    }
    return v.contains("keep-alive")
}

// responseHead：状态行 + 头块原文 + 解析结果。
class ResponseHead {
    var status: Int64 = 0
    var protoMinor: Int64 = 1
    var chunked: Bool = false
    var contentLength: Int64 = -1
    var connClose: Bool = false
    var connKeepAlive: Bool = false
    var raw: Array<Byte> = Array<Byte>(0, repeat: 0)
}

// readResponseHead：读一个完整响应头块（含 1xx 时循环转发中间响应）。
func readResponseHead(src: io.Reader, client: io.Writer): (Option<ResponseHead>, Option<Exception>) {
    while (true) {
        let block = ArrayList<Byte>()
        let one = Array<Byte>(1, repeat: 0)
        var matched = 0
        while (true) {
            let (_, e) = io.ReadFull(src, one, 0, 1)
            if (e.isSome()) {
                return (None, e)
            }
            block.add(one[0])
            if ((matched == 0 || matched == 2) && one[0] == 0x0D) {
                matched += 1
            } else if ((matched == 1 || matched == 3) && one[0] == 0x0A) {
                matched += 1
                if (matched == 4) {
                    break
                }
            } else {
                matched = if (one[0] == 0x0D) { 1 } else { 0 }
            }
            if (block.size > 1 << 20) {
                return (None, Some(Exception("http: response header too large")))
            }
        }
        let text = String.fromUtf8(block.toArray())
        let lines = text.split("\r\n")
        if (lines.size == 0) {
            return (None, Some(Exception("http: empty response")))
        }
        let parts = lines[0].split(" ")
        if (parts.size < 2) {
            return (None, Some(Exception("http: bad status line")))
        }
        let h = ResponseHead()
        h.raw = block.toArray()
        h.status = try {
            Int64.parse(parts[1])
        } catch (_: Exception) {
            0
        }
        if (parts[0].startsWith("HTTP/1.")) {
            h.protoMinor = try {
                Int64.parse(parts[0][7..parts[0].size])
            } catch (_: Exception) {
                1
            }
        }
        for (i in 1..lines.size) {
            let line = lines[i]
            let idx = line.indexOf(":")
            if (let Some(ci) <- idx) {
                let name = line[0..ci].trimAscii().toAsciiLower()
                let value = line[(ci + 1)..line.size].trimAscii()
                if (name == "transfer-encoding" && value.toAsciiLower().contains("chunked")) {
                    h.chunked = true
                } else if (name == "content-length") {
                    h.contentLength = try {
                        Int64.parse(value)
                    } catch (_: Exception) {
                        -1
                    }
                } else if (name == "connection") {
                    let lv = value.toAsciiLower()
                    if (lv.contains("close")) {
                        h.connClose = true
                    }
                    if (lv.contains("keep-alive")) {
                        h.connKeepAlive = true
                    }
                }
            }
        }
        // 1xx（101 除外）为中间响应：转发后继续读最终响应
        if (h.status >= 100 && h.status < 200 && h.status != 101) {
            let (_, we) = client.Write(h.raw, 0, h.raw.size)
            if (we.isSome()) {
                return (None, we)
            }
            continue
        }
        return (Some(h), None)
    }
    return (None, Some(Exception("unreachable")))
}

// handlePlainHTTP：keep-alive 循环处理明文请求（每个请求独立上游连接）。
func handlePlainHTTP(conn: net.BufferedConn, firstReq: Request, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): Unit {
    // 读侧互斥：看门狗的 Peek 与下一次 ReadRequest 不得并发动同一个缓冲读（对齐上游 peekMutex）。
    let peekLock = Mutex()
    var request = firstReq
    while (true) {
        if (request.Host == "") {
            badRequest(conn, request)
            return
        }
        let reqTE = request.Header.Get("Transfer-Encoding").toAsciiLower().contains("chunked")
        let reqCLRaw = request.Header.Get("Content-Length")
        var reqCL: Int64 = -1
        if (reqCLRaw != "") {
            reqCL = try {
                Int64.parse(reqCLRaw.trimAscii())
            } catch (_: Exception) {
                -1
            }
        }
        // 对齐上游 proxy.go:52：明文转发仅在 Proxy-Connection: keep-alive 时复用连接，
        // 其余一律回完即关（客户端多为“读到 EOF 为止”的实现，挂着不等）。
        let clientKA = request.Header.Get("Proxy-Connection").trimAscii().toAsciiLower() == "keep-alive"

        removeHopByHopHeaders(request.Header)
        removeExtraHTTPHostPort(request)

        let targetOpt = parseAddrWithDefaultPort(request.Host, "80")
        if (targetOpt.isNone()) {
            badRequest(conn, request)
            return
        }
        let target = targetOpt.getOrThrow()

        let hs = StringBuilder()
        hs.append("${request.Method} ${originForm(request.URI)} ${request.Proto}\r\n")
        hs.append("Host: ${request.Host}\r\n")
        for ((n, v) in request.Header.All()) {
            if (n.toAsciiLower() == "host") {
                continue
            }
            hs.append("${n}: ${v}\r\n")
        }
        if (reqTE) {
            hs.append("Transfer-Encoding: chunked\r\n")
        }
        hs.append(if (clientKA) { "\r\n" } else { "Connection: close\r\n\r\n" })
        let headBytes = hs.toString().toArray()

        let (left, right) = net.Pipe()
        // 响应侧带缓冲：上游头是逐字节 io.ReadFull 读的，pipe 上每字节一次交接
        let lbr = net.BufferedReader(left, 8192)
        let (nc, metadata) = inbound.NewHTTP(target, conn, right, additions)
        spawn {
            tunnel.HandleTCPConn(nc, metadata)
        }
        let (_, hwe) = left.Write(headBytes, 0, headBytes.size)
        if (hwe.isSome()) {
            left.Close()
            conn.Close()
            return
        }
        // 请求 body 原样转发（chunked / Content-Length）
        var be: Option<Exception> = None
        if (reqTE) {
            be = copyChunkedRaw(left, conn)
        } else if (reqCL > 0) {
            be = copyExact(left, conn, reqCL)
        }
        if (be.isSome()) {
            left.Close()
            conn.Close()
            return
        }

        // 客户端 EOF 看门狗（对齐上游 startBackgroundRead：Peek(1) 出错即 cancel）：
        // 等上游响应期间主腿只读管道、没人读客户端连接，客户端整条 close 后管道不 EOF，
        // relay 两腿都收不到结束信号 ⇒ 入站/出站 fd 与面板条目全挂（#69）。
        // 只关管道不关 socket：主腿读管道被唤醒后自己按既有错误路径收尾，避免双 close。
        spawn {
            peekLock.lock()
            try {
                let (_, pe) = conn.Peek(1)
                if (pe.isSome()) {
                    left.Close()
                }
            } catch (_: Exception) {
                try {
                    left.Close()
                } catch (_: Exception) {
                    let _ = 1
                }
            } finally {
                peekLock.unlock()
            }
        }

        // 响应头 + body
        let (rhOpt, rhe) = readResponseHead(lbr, conn)
        if (rhe.isSome()) {
            left.Close()
            conn.Close()
            return
        }
        let rh = rhOpt.getOrThrow()
        let (_, rhwe) = conn.Write(rh.raw, 0, rh.raw.size)
        if (rhwe.isSome()) {
            left.Close()
            conn.Close()
            return
        }
        var serverKA = connectionKeepAlive(rh.protoMinor, if (rh.connClose) { "close" } else if (rh.connKeepAlive) { "keep-alive" } else { "" })
        var noBody = request.Method == "HEAD" || rh.status == 204 || rh.status == 304
        if (rh.status == 101) {
            // upgrade：后续字节原样中继直至关闭
            let _ = net.Copy(conn, lbr)
            left.Close()
            conn.Close()
            return
        }
        if (!noBody) {
            if (rh.chunked) {
                let ce = copyChunkedRaw(conn, lbr)
                if (ce.isSome()) {
                    left.Close()
                    conn.Close()
                    return
                }
            } else if (rh.contentLength >= 0) {
                if (rh.contentLength > 0) {
                    let ce = copyExact(conn, lbr, rh.contentLength)
                    if (ce.isSome()) {
                        left.Close()
                        conn.Close()
                        return
                    }
                }
            } else {
                // 无长度：EOF 界定，不可复用
                serverKA = false
                let _ = net.Copy(conn, lbr)
            }
        }
        left.Close()
        if (!clientKA || !serverKA) {
            conn.Close()
            return
        }
        // 读取下一个请求（与看门狗的 Peek 互斥：看门狗持锁直到客户端发来数据或断开）
        peekLock.lock()
        var nextOpt: Option<Request> = None
        var nre: Option<Exception> = None
        try {
            let (o, e) = ReadRequest(conn)
            nextOpt = o
            nre = e
        } finally {
            peekLock.unlock()
        }
        if (nre.isSome() || nextOpt.isNone()) {
            conn.Close()
            return
        }
        let next = nextOpt.getOrThrow()
        next.RemoteAddr = conn.RemoteAddr().toString()
        request = next
    }
    throw IllegalStateException("unreachable")
}

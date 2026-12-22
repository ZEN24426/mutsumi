package mutsumi_inbound.listener.http

// 最小 HTTP/1 请求解析器（上游用 Go net/http.ReadRequest；
// MiaoMeng 无 http 栈 [-]，仅解析代理所需：请求行 + 头域，body 不解析）。

import std.collection.ArrayList
import std.convert.*

import mutsumi_base.common.io

// Request：代理所需的最小请求结构。
public class Request {
    public var Method: String = "GET"
    // URI：请求行 request-target 原文（可能是绝对 URI 或 origin-form）。
    public var URI: String = "/"
    public var Proto: String = "HTTP/1.1"
    public var ProtoMajor: Int64 = 1
    public var ProtoMinor: Int64 = 1
    // Host：Host 头的值（代理目标）。
    public var Host: String = ""
    public let Header: Headers = Headers()
    public var RemoteAddr: String = ""
}

// 读一行（\r\n 或 \n 结尾，剥除行尾符）；maxLen 防御恶意长头。
private func readLine(r: io.Reader, maxLen: Int64): (String, Option<Exception>) {
    let buf = ArrayList<Byte>()
    let one = Array<Byte>(1, repeat: 0)
    while (true) {
        let (_, err) = io.ReadFull(r, one, 0, 1)
        if (err.isSome()) {
            return ("", err)
        }
        if (one[0] == 0x0A) { // '\n'
            var n = buf.size
            if (n > 0 && buf[n - 1] == 0x0D) { // 剥 '\r'
                n -= 1
            }
            return (String.fromUtf8(buf.toArray()[0..n]), None)
        }
        if (buf.size >= maxLen) {
            return ("", Some(Exception("http: line too long")))
        }
        buf.add(one[0])
    }
    throw IllegalStateException("unreachable")
}

// parseProto："HTTP/1.1" → (major, minor)。
private func parseProto(proto: String): (Int64, Int64) {
    let parts = proto.split(".")
    if (parts.size != 2 || !parts[0].startsWith("HTTP/")) {
        return (1, 1)
    }
    let majorStr = parts[0]["HTTP/".size..parts[0].size]
    let majorOpt = Int64.tryParse(majorStr)
    let minorOpt = Int64.tryParse(parts[1])
    if (majorOpt.isNone() || minorOpt.isNone()) {
        return (1, 1)
    }
    return (majorOpt.getOrThrow(), minorOpt.getOrThrow())
}

// trimASCIISpaces：去首尾空格/制表符。
func trimASCIISpaces(s: String): String {
    let bytes = s.toArray()
    var start = 0
    var end = bytes.size
    while (start < end && (bytes[start] == 0x20 || bytes[start] == 0x09)) {
        start += 1
    }
    while (end > start && (bytes[end - 1] == 0x20 || bytes[end - 1] == 0x09)) {
        end -= 1
    }
    return String.fromUtf8(bytes[start..end])
}

// ReadRequest：从 r 解析一个请求头（不含 body）。
// 对齐 Go http.ReadRequest 的代理必要语义：
//   - 请求行 "METHOD SP request-target SP HTTP/x.y"；
//   - 头域 "Name: value" 直至空行；
//   - Host 头写入 request.Host（保留原头域，供改写使用）。
public func ReadRequest(r: io.Reader): (Option<Request>, Option<Exception>) {
    let (line, lerr) = readLine(r, 8192)
    if (lerr.isSome()) {
        return (None, lerr)
    }
    if (line == "") {
        return (None, Some(Exception("http: empty request line")))
    }

    let req = Request()
    let sp1Opt = line.indexOf(" ")
    if (sp1Opt.isNone()) {
        return (None, Some(Exception("http: malformed request line")))
    }
    let sp1 = sp1Opt.getOrThrow()
    let rest = line[(sp1 + 1)..line.size]
    let sp2Opt = rest.indexOf(" ")
    if (sp2Opt.isNone()) {
        return (None, Some(Exception("http: malformed request line")))
    }
    let sp2 = sp2Opt.getOrThrow()
    req.Method = line[0..sp1]
    req.URI = rest[0..sp2]
    req.Proto = rest[(sp2 + 1)..rest.size]
    let (major, minor) = parseProto(req.Proto)
    req.ProtoMajor = major
    req.ProtoMinor = minor

    while (true) {
        let (h, herr) = readLine(r, 8192)
        if (herr.isSome()) {
            return (None, herr)
        }
        if (h == "") {
            break
        }
        let colonOpt = h.indexOf(":")
        if (colonOpt.isNone()) {
            continue // 容错：跳过畸形头
        }
        let colon = colonOpt.getOrThrow()
        let name = h[0..colon]
        let value = trimASCIISpaces(h[(colon + 1)..h.size])
        req.Header.Add(name, value)
        if (name.toAsciiLower() == "host") {
            req.Host = value
        }
    }

    return (Some(req), None)
}

package mutsumi_proto.transport.simpleobfs

// 对照 mihomo transport/simple-obfs（http.go/http_server.go/tls.go/tls_server.go）。
// 用途：shadowsocks TCP 插件层混淆（obfs=http / obfs=tls）。
// HTTP 客户端：首写伪装为 WebSocket Upgrade 的 GET 请求（body=首载荷），
//   首读跳过响应头；HTTP 服务端：解析首请求（GET + Connection: Upgrade +
//   Content-Length body），回 101 响应头。
// TLS 客户端：首写伪造 ClientHello（载荷塞进 session_ticket 扩展），
//   首读跳过 ServerHello+CCS（105B）取首载荷；服务端反向。
// 差异：HTTP 响应头不生成 Date（客户端仅跳过不解析）；随机数用 cryptoRand。

import std.convert.*
import std.time.DateTime

import mutsumi_base.common.base64.URLEncoding
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.io
import mutsumi_base.common.net

let tlsObfsChunkSize: Int64 = 1 << 14

func obfsWriteAll(conn: net.Conn, b: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < b.size) {
        let (n, e) = conn.Write(b, off, b.size - off)
        if (e.isSome()) {
            return e
        }
        if (n <= 0) {
            return Some(Exception("obfs: short write"))
        }
        off += n
    }
    return None
}

// ===== HTTP obfs（客户端） =====

public class HTTPObfsClient <: net.Conn {
    private let conn: net.Conn
    private let host: String
    private let port: String
    private var firstRequest: Bool = true
    private var firstResponse: Bool = true
    private var rbuf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var roff: Int64 = 0

    public init(conn: net.Conn, host: String, port: String) {
        this.conn = conn
        this.host = host
        this.port = port
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (firstRequest) {
            firstRequest = false
            let key = cryptoRand(16)
            let hostHdr = if (port == "80") { host } else { "${host}:${port}" }
            var req = "GET / HTTP/1.1\r\n"
            req += "Host: ${hostHdr}\r\n"
            req += "User-Agent: curl/7.${cryptoRandByte(54)}.${cryptoRandByte(2)}\r\n"
            req += "Upgrade: websocket\r\n"
            req += "Connection: Upgrade\r\n"
            req += "Sec-WebSocket-Key: ${URLEncoding.encode(key)}\r\n"
            req += "Content-Length: ${length}\r\n"
            req += "\r\n"
            let head = req.toArray()
            let out = Array<Byte>(head.size + length, repeat: 0)
            out[0..head.size] = head[0..head.size]
            out[head.size..out.size] = b[offset..(offset + length)]
            let e = obfsWriteAll(conn, out)
            if (e.isSome()) {
                return (0, e)
            }
            return (length, None)
        }
        return conn.Write(b, offset, length)
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (roff < rbuf.size) {
            let avail = rbuf.size - roff
            let n = if (length < avail) { length } else { avail }
            b[offset..(offset + n)] = rbuf[roff..(roff + n)]
            roff += n
            return (n, None)
        }
        if (firstResponse) {
            // 累积到 \r\n\r\n（容忍响应头跨包）
            var acc = Array<Byte>(0, repeat: 0)
            while (true) {
                let tmp = Array<Byte>(2048, repeat: 0)
                let (n, e) = conn.Read(tmp, 0, tmp.size)
                if (e.isSome()) {
                    return (0, e)
                }
                let merged = Array<Byte>(acc.size + n, repeat: 0)
                merged[0..acc.size] = acc[0..acc.size]
                merged[acc.size..merged.size] = tmp[0..n]
                acc = merged
                let idx = obfsIndexOf(acc, 0, "\r\n\r\n".toArray())
                if (idx >= 0) {
                    firstResponse = false
                    let bodyStart = idx + 4
                    let payloadLen = acc.size - bodyStart
                    let out = Array<Byte>(payloadLen, repeat: 0)
                    out[0..payloadLen] = acc[bodyStart..acc.size]
                    let nn = if (length < payloadLen) { length } else { payloadLen }
                    b[offset..(offset + nn)] = out[0..nn]
                    if (nn < payloadLen) {
                        rbuf = out
                        roff = nn
                    }
                    return (nn, None)
                }
                if (acc.size > 65536) {
                    return (0, Some(Exception("obfs http: response header too large")))
                }
            }
        }
        return conn.Read(b, offset, length)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// ===== HTTP obfs（服务端） =====

public class HTTPObfsServer <: net.Conn {
    private let conn: net.Conn
    private var firstRequest: Bool = true
    private var firstResponse: Bool = true
    private var rbuf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var roff: Int64 = 0

    public init(conn: net.Conn) {
        this.conn = conn
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (roff < rbuf.size) {
            let avail = rbuf.size - roff
            let n = if (length < avail) { length } else { avail }
            b[offset..(offset + n)] = rbuf[roff..(roff + n)]
            roff += n
            return (n, None)
        }
        if (firstRequest) {
            firstRequest = false
            // 读请求头至 \r\n\r\n
            var acc = Array<Byte>(0, repeat: 0)
            var hdrEnd: Int64 = -1
            while (hdrEnd < 0) {
                let tmp = Array<Byte>(2048, repeat: 0)
                let (n, e) = conn.Read(tmp, 0, tmp.size)
                if (e.isSome()) {
                    return (0, e)
                }
                let merged = Array<Byte>(acc.size + n, repeat: 0)
                merged[0..acc.size] = acc[0..acc.size]
                merged[acc.size..merged.size] = tmp[0..n]
                acc = merged
                hdrEnd = obfsIndexOf(acc, 0, "\r\n\r\n".toArray())
                if (hdrEnd < 0 && acc.size > 65536) {
                    return (0, Some(Exception("obfs http: request header too large")))
                }
            }
            let head = String.fromUtf8(acc[0..hdrEnd])
            let lines = head.split("\r\n")
            if (lines.size == 0) {
                return (0, Some(Exception("obfs http: empty request")))
            }
            let parts = lines[0].split(" ")
            if (parts.size < 3 || parts[0] != "GET") {
                return (0, Some(Exception("obfs http: bad request line")))
            }
            var connUpgrade = false
            var contentLen: Int64 = 0
            for (i in 1..lines.size) {
                let line = lines[i]
                let colon = line.indexOf(":")
                if (let Some(ci) <- colon) {
                    let name = line[0..ci].trimAscii()
                    let value = line[(ci + 1)..line.size].trimAscii()
                    if (name.toAsciiLower() == "connection" && value.toAsciiLower() == "upgrade") {
                        connUpgrade = true
                    } else if (name.toAsciiLower() == "content-length") {
                        contentLen = try {
                            Int64.parse(value)
                        } catch (_: Exception) {
                            0
                        }
                    }
                }
            }
            if (!connUpgrade) {
                return (0, Some(Exception("obfs http: not upgrade")))
            }
            let bodyStart = hdrEnd + 4
            let avail = acc.size - bodyStart
            var remainder = Array<Byte>(0, repeat: 0)
            if (avail < contentLen) {
                let need = contentLen - avail
                let more = Array<Byte>(need, repeat: 0)
                let (_, e2) = io.ReadFull(conn, more, 0, need)
                if (e2.isSome()) {
                    return (0, e2)
                }
                remainder = Array<Byte>(contentLen, repeat: 0)
                remainder[0..avail] = acc[bodyStart..acc.size]
                remainder[avail..contentLen] = more[0..need]
            } else {
                remainder = Array<Byte>(contentLen, repeat: 0)
                remainder[0..contentLen] = acc[bodyStart..(bodyStart + contentLen)]
                let extra = acc.size - bodyStart - contentLen
                if (extra > 0) {
                    rbuf = acc[(bodyStart + contentLen)..acc.size]
                    roff = 0
                }
            }
            let n = if (length < remainder.size) { length } else { remainder.size }
            b[offset..(offset + n)] = remainder[0..n]
            if (n < remainder.size) {
                rbuf = remainder
                roff = n
            }
            return (n, None)
        }
        return conn.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (firstResponse) {
            firstResponse = false
            let key = cryptoRand(16)
            var resp = "HTTP/1.1 101 Switching Protocols\r\n"
            resp += "Server: nginx/1.${cryptoRandByte(11)}.${cryptoRandByte(12)}\r\n"
            resp += "Upgrade: websocket\r\n"
            resp += "Connection: Upgrade\r\n"
            resp += "Sec-WebSocket-Accept: ${URLEncoding.encode(key)}\r\n"
            resp += "\r\n"
            let head = resp.toArray()
            let out = Array<Byte>(head.size + length, repeat: 0)
            out[0..head.size] = head[0..head.size]
            out[head.size..out.size] = b[offset..(offset + length)]
            let e = obfsWriteAll(conn, out)
            if (e.isSome()) {
                return (0, e)
            }
            return (length, None)
        }
        return conn.Write(b, offset, length)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// ===== TLS obfs（客户端） =====

public class TLSObfsClient <: net.Conn {
    private let conn: net.Conn
    private let server: String
    private var remain: Int64 = 0
    private var firstRequest: Bool = true
    private var firstResponse: Bool = true

    public init(conn: net.Conn, server: String) {
        this.conn = conn
        this.server = server
    }

    func readPayload(b: Array<Byte>, offset: Int64, discardN: Int64): (Int64, Option<Exception>) {
        if (discardN > 0) {
            let discard = Array<Byte>(discardN, repeat: 0)
            let (_, e) = io.ReadFull(conn, discard, 0, discardN)
            if (e.isSome()) {
                return (0, e)
            }
        }
        let sizeBuf = Array<Byte>(2, repeat: 0)
        let (_, e2) = io.ReadFull(conn, sizeBuf, 0, 2)
        if (e2.isSome()) {
            return (0, None) // 对照上游：尺寸读取失败视为 EOF 返回 0
        }
        let length = Int64(sizeBuf[0]) << 8 | Int64(sizeBuf[1])
        if (length > b.size - offset) {
            let (n, e3) = conn.Read(b, offset, b.size - offset)
            if (e3.isSome()) {
                return (n, e3)
            }
            remain = length - n
            return (n, None)
        }
        return io.ReadFull(conn, b, offset, length)
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (remain > 0) {
            let n0 = if (length < remain) { length } else { remain }
            let (n, e) = io.ReadFull(conn, b, offset, n0)
            remain -= n
            return (n, e)
        }
        if (firstResponse) {
            firstResponse = false
            return readPayload(b, offset, 105)
        }
        return readPayload(b, offset, 3)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        var written: Int64 = 0
        while (written < length) {
            var chunk = tlsObfsChunkSize
            if (written + chunk > length) {
                chunk = length - written
            }
            let e = writeChunk(b, offset + written, chunk)
            if (e.isSome()) {
                return (written, e)
            }
            written += chunk
        }
        return (length, None)
    }

    func writeChunk(b: Array<Byte>, offset: Int64, length: Int64): Option<Exception> {
        if (firstRequest) {
            firstRequest = false
            let hello = makeClientHello(b[offset..(offset + length)], server)
            return obfsWriteAll(conn, hello)
        }
        let out = Array<Byte>(5 + length, repeat: 0)
        out[0] = 0x17
        out[1] = 0x03
        out[2] = 0x03
        out[3] = UInt8((UInt32(length) >> 8) & 0xff)
        out[4] = UInt8(UInt32(length) & 0xff)
        out[5..out.size] = b[offset..(offset + length)]
        return obfsWriteAll(conn, out)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// ===== TLS obfs（服务端） =====

public class TLSObfsServer <: net.Conn {
    private let conn: net.Conn
    private var remain: Int64 = 0
    private var firstRequest: Bool = true
    private var sessionTicketDone: Bool = false
    private var firstResponse: Bool = true

    public init(conn: net.Conn) {
        this.conn = conn
    }

    func readPayload(b: Array<Byte>, offset: Int64, discardN: Int64): (Int64, Option<Exception>) {
        if (discardN > 0) {
            let discard = Array<Byte>(discardN, repeat: 0)
            let (_, e) = io.ReadFull(conn, discard, 0, discardN)
            if (e.isSome()) {
                return (0, e)
            }
        }
        let sizeBuf = Array<Byte>(2, repeat: 0)
        let (_, e2) = io.ReadFull(conn, sizeBuf, 0, 2)
        if (e2.isSome()) {
            return (0, None)
        }
        let length = Int64(sizeBuf[0]) << 8 | Int64(sizeBuf[1])
        if (length > b.size - offset) {
            let (n, e3) = conn.Read(b, offset, b.size - offset)
            if (e3.isSome()) {
                return (n, e3)
            }
            remain = length - n
            return (n, None)
        }
        return io.ReadFull(conn, b, offset, length)
    }

    // skipOtherExts：跳过 SNI 与其余扩展（对照上游固定偏移）。
    func skipOtherExts(): Option<Exception> {
        let buf = Array<Byte>(256, repeat: 0)
        let (hostLen, e) = readPayload(buf, 0, 7)
        if (e.isSome()) {
            return e
        }
        let _ = hostLen
        let rest = Array<Byte>(4 * 16 + 2, repeat: 0)
        let (_, e2) = io.ReadFull(conn, rest, 0, rest.size)
        return e2
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (remain > 0) {
            let n0 = if (length < remain) { length } else { remain }
            let (n, e) = io.ReadFull(conn, b, offset, n0)
            remain -= n
            return (n, e)
        }
        if (firstRequest) {
            firstRequest = false
            return readPayload(b, offset, 9 * 16 - 4)
        }
        if (!sessionTicketDone) {
            sessionTicketDone = true
            let e = skipOtherExts()
            if (e.isSome()) {
                return (0, e)
            }
        }
        return readPayload(b, offset, 3)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        var written: Int64 = 0
        while (written < length) {
            var chunk = tlsObfsChunkSize
            if (written + chunk > length) {
                chunk = length - written
            }
            let e = writeChunk(b, offset + written, chunk)
            if (e.isSome()) {
                return (written, e)
            }
            written += chunk
        }
        return (length, None)
    }

    func writeChunk(b: Array<Byte>, offset: Int64, length: Int64): Option<Exception> {
        if (firstResponse) {
            firstResponse = false
            let hello = makeServerHello(b[offset..(offset + length)])
            return obfsWriteAll(conn, hello)
        }
        let out = Array<Byte>(5 + length, repeat: 0)
        out[0] = 0x17
        out[1] = 0x03
        out[2] = 0x03
        out[3] = UInt8((UInt32(length) >> 8) & 0xff)
        out[4] = UInt8(UInt32(length) & 0xff)
        out[5..out.size] = b[offset..(offset + length)]
        return obfsWriteAll(conn, out)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// ===== 辅助 =====

func cryptoRandByte(n: Int64): Int64 {
    let b = cryptoRand(1)
    return Int64(b[0]) % n
}

func obfsIndexOf(hay: Array<Byte>, from: Int64, needle: Array<Byte>): Int64 {
    if (needle.size == 0 || hay.size < needle.size) {
        return -1
    }
    var i = from
    while (i + needle.size <= hay.size) {
        var ok = true
        for (j in 0..needle.size) {
            if (hay[i + j] != needle[j]) {
                ok = false
                break
            }
        }
        if (ok) {
            return i
        }
        i += 1
    }
    return -1
}

func appendBytes(a: Array<Byte>, b: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(a.size + b.size, repeat: 0)
    out[0..a.size] = a[0..a.size]
    out[a.size..out.size] = b[0..b.size]
    return out
}

func makeClientHello(data: Array<Byte>, server: String): Array<Byte> {
    let random = cryptoRand(28)
    let sessionID = cryptoRand(32)
    let sb = server.toArray()
    var out = Array<Byte>(0, repeat: 0)
    // record: handshake, TLS1.0, length
    let recLen = 212 + data.size + sb.size
    out = appendBytes(out, [22, 0x03, 0x01, UInt8((recLen >> 8) & 0xff),
        UInt8(recLen & 0xff)])
    // handshake clientHello len, TLS1.2
    let hsLen = 208 + data.size + sb.size
    out = appendBytes(out, [1, 0, UInt8((hsLen >> 8) & 0xff), UInt8(hsLen & 0xff),
        0x03, 0x03])
    // random with timestamp
    let ts = UInt32(DateTimeNowSec())
    out = appendBytes(out, [UInt8((ts >> 24) & 0xff), UInt8((ts >> 16) & 0xff),
        UInt8((ts >> 8) & 0xff), UInt8(ts & 0xff)])
    out = appendBytes(out, random)
    out = appendBytes(out, [32])
    out = appendBytes(out, sessionID)
    // cipher suites
    out = appendBytes(out, [0x00, 0x38])
    out = appendBytes(out, [
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
        0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
        0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
        0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff])
    // compression
    out = appendBytes(out, [0x01, 0x00])
    // ext length
    let extLen = 79 + data.size + sb.size
    out = appendBytes(out, [UInt8((extLen >> 8) & 0xff), UInt8(extLen & 0xff)])
    // session ticket (payload here)
    out = appendBytes(out, [0x00, 0x23, UInt8((data.size >> 8) & 0xff),
        UInt8(data.size & 0xff)])
    out = appendBytes(out, data)
    // server name
    out = appendBytes(out, [0x00, 0x00,
        UInt8(((sb.size + 5) >> 8) & 0xff), UInt8((sb.size + 5) & 0xff),
        UInt8(((sb.size + 3) >> 8) & 0xff), UInt8((sb.size + 3) & 0xff),
        0x00, UInt8((sb.size >> 8) & 0xff), UInt8(sb.size & 0xff)])
    out = appendBytes(out, sb)
    // ec_point
    out = appendBytes(out, [0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02])
    // groups
    out = appendBytes(out, [0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d,
        0x00, 0x17, 0x00, 0x19, 0x00, 0x18])
    // signature algorithms
    out = appendBytes(out, [
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05,
        0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01,
        0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03])
    // encrypt then mac / extended master secret
    out = appendBytes(out, [0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00])
    return out
}

func makeServerHello(data: Array<Byte>): Array<Byte> {
    let random = cryptoRand(28)
    let sessionID = cryptoRand(32)
    var out = Array<Byte>(0, repeat: 0)
    // ServerHello record
    out = appendBytes(out, [0x16, 0x03, 0x01, 0x00, 91])
    out = appendBytes(out, [2, 0, 0, 87, 0x03, 0x03])
    let ts = UInt32(DateTimeNowSec())
    out = appendBytes(out, [UInt8((ts >> 24) & 0xff), UInt8((ts >> 16) & 0xff),
        UInt8((ts >> 8) & 0xff), UInt8(ts & 0xff)])
    out = appendBytes(out, random)
    out = appendBytes(out, [32])
    out = appendBytes(out, sessionID)
    out = appendBytes(out, [0xcc, 0xa8, 0x00, 0x00, 0x00])
    out = appendBytes(out, [0xff, 0x01, 0x00, 0x01, 0x00])
    out = appendBytes(out, [0x00, 0x17, 0x00, 0x00])
    out = appendBytes(out, [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00])
    // CCS
    out = appendBytes(out, [0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
    // data record
    out = appendBytes(out, [0x16, 0x03, 0x03, UInt8((data.size >> 8) & 0xff),
        UInt8(data.size & 0xff)])
    out = appendBytes(out, data)
    return out
}

func DateTimeNowSec(): Int64 {
    return DateTime.now().toUnixTimeStamp().toSeconds()
}
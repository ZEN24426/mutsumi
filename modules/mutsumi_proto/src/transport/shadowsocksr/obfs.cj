package mutsumi_proto.transport.shadowsocksr

// SSR obfs 客户端：plain / http_simple / http_post（tls1.2_ticket_auth 后续）。
// 对照 mihomo transport/ssr/obfs。

import std.collection.ArrayList
import std.time.DateTime

import mutsumi_base.common.crypto.HMAC
import mutsumi_base.common.crypto.crc32IEEE
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.net
import mutsumi_base.common.sha1.SHA1

func randInt(n: Int64): Int64 {
    if (n <= 1) { return 0 }
    let b = cryptoRand(4)
    let v = Int64(b[0]) | (Int64(b[1]) << 8) | (Int64(b[2]) << 16) | (Int64(b[3]) << 24)
    return v % n
}

let userAgents = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/65.0.3325.162 Safari/537.36",
    "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/45.0.2454.85 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 7.0; Moto C Build/NRD90M.059) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3497.100 Mobile Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3497.100 Safari/537.36"
]

let hexChars = "0123456789abcdef".toArray()

func urlEncodeBytes(b: Array<Byte>): String {
    let out = ArrayList<Byte>()
    for (x in b) {
        out.add(37) // %
        out.add(hexChars[Int64(x) >> 4])
        out.add(hexChars[Int64(x) & 0x0f])
    }
    return String.fromUtf8(out.toArray())
}

func writeAll(conn: net.Conn, b: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < b.size) {
        let (n, e) = conn.Write(b, off, b.size - off)
        if (e.isSome()) { return e }
        if (n <= 0) { return Some(Exception("ssr obfs: short write")) }
        off += n
    }
    return None
}

public interface Obfs {
    func Wrap(conn: net.Conn, host: String, port: Int64, param: String,
        ivSize: Int64, key: Array<Byte>): net.Conn
}

class PlainObfs <: Obfs {
    public func Wrap(conn: net.Conn, host: String, port: Int64, param: String,
        ivSize: Int64, key: Array<Byte>): net.Conn {
        return conn
    }
}

class HttpObfs <: net.Conn & Obfs {
    private let post: Bool
    private var sentHeader: Bool = false
    private var recvHeader: Bool = false
    private var pending: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var pendOff: Int64 = 0
    private var connRef: Option<net.Conn> = None
    private let host: String
    private let port: Int64
    private let param: String
    private let ivSize: Int64

    init(post: Bool, host: String, port: Int64, param: String, ivSize: Int64) {
        this.post = post
        this.host = host
        this.port = port
        this.param = param
        this.ivSize = ivSize
    }

    public func Wrap(conn: net.Conn, host: String, port: Int64, param: String,
        ivSize: Int64, key: Array<Byte>): net.Conn {
        let h = HttpObfs(post, host, port, param, ivSize)
        h.connRef = Some(conn)
        return h
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let conn = connRef.getOrThrow()
        if (pendOff < pending.size) {
            let avail = pending.size - pendOff
            let n = if (length < avail) { length } else { avail }
            for (i in 0..n) { b[offset + i] = pending[pendOff + i] }
            pendOff += n
            return (n, None)
        }
        if (recvHeader) {
            return conn.Read(b, offset, length)
        }
        let buf = Array<Byte>(16384, repeat: 0)
        var acc = ArrayList<Byte>()
        while (true) {
            let (n, e) = conn.Read(buf, 0, buf.size)
            if (e.isSome()) { return (0, e) }
            for (i in 0..n) { acc.add(buf[i]) }
            let arr = acc.toArray()
            var pos: Int64 = -1
            var i: Int64 = 0
            while (i + 3 < arr.size) {
                if (arr[i] == 13 && arr[i + 1] == 10 && arr[i + 2] == 13 && arr[i + 3] == 10) {
                    pos = i
                    break
                }
                i += 1
            }
            if (pos >= 0) {
                recvHeader = true
                let bodyOff = pos + 4
                let bodyLen = arr.size - bodyOff
                pending = Array<Byte>(bodyLen, repeat: 0)
                for (j in 0..bodyLen) { pending[j] = arr[bodyOff + j] }
                pendOff = 0
                let avail = pending.size
                let m = if (length < avail) { length } else { avail }
                for (j in 0..m) { b[offset + j] = pending[j] }
                pendOff = m
                return (m, None)
            }
            if (acc.size > 65536) {
                return (0, Some(Exception("ssr obfs: response header too large")))
            }
        }
        return (0, None)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let conn = connRef.getOrThrow()
        if (sentHeader) {
            return conn.Write(b, offset, length)
        }
        let headLength = ivSize + 30
        var headDataLength = length
        if (length - headLength > 64) {
            headDataLength = headLength + randInt(65)
        }
        let head = Array<Byte>(headDataLength, repeat: 0)
        for (i in 0..headDataLength) { head[i] = b[offset + i] }
        let out = ArrayList<Byte>()
        let headText = if (post) { "POST /" } else { "GET /" }
        for (x in headText.toArray()) { out.add(x) }
        for (x in urlEncodeBytes(head).toArray()) { out.add(x) }
        for (x in " HTTP/1.1\r\nHost: ".toArray()) { out.add(x) }
        var hostsText = if (param != "") { param } else { host }
        var body = ""
        let hashPos = hostsText.indexOf("#")
        if (let Some(hp) <- hashPos) {
            body = hostsText[hp + 1..hostsText.size]
            body = body.replace("\\n", "\r\n")
            hostsText = hostsText[0..hp]
        }
        let hostPart = ArrayList<String>()
        for (h in hostsText.split(",")) { hostPart.add(h) }
        let chosen = if (hostPart.size > 0) {
            hostPart[randInt(Int64(hostPart.size))]
        } else {
            host
        }
        for (x in chosen.toArray()) { out.add(x) }
        if (port != 80) {
            for (x in ":${port}".toArray()) { out.add(x) }
        }
        if (body != "") {
            for (x in (body + "\r\n\r\n").toArray()) { out.add(x) }
        } else {
            for (x in "\r\nUser-Agent: ".toArray()) { out.add(x) }
            for (x in userAgents[randInt(Int64(userAgents.size))].toArray()) { out.add(x) }
            if (post) {
                for (x in "\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\nContent-Type: multipart/form-data; boundary=".toArray()) {
                    out.add(x)
                }
                let set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
                let sb = Array<Byte>(32, repeat: 0)
                for (i in 0..32) { sb[i] = UInt8(set.toArray()[randInt(62)]) }
                for (x in sb) { out.add(x) }
            } else {
                for (x in "\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate".toArray()) {
                    out.add(x)
                }
            }
            for (x in "\r\nDNT: 1\r\nConnection: keep-alive\r\n\r\n".toArray()) { out.add(x) }
        }
        for (i in headDataLength..length) { out.add(b[offset + i]) }
        let we = writeAll(conn, out.toArray())
        if (we.isSome()) { return (0, we) }
        sentHeader = true
        return (length, None)
    }

    public func Close(): Unit {
        connRef.getOrThrow().Close()
    }

    public func LocalAddr(): net.Addr {
        return connRef.getOrThrow().LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return connRef.getOrThrow().RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        connRef.getOrThrow().SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        connRef.getOrThrow().SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        connRef.getOrThrow().SetWriteDeadline(t)
    }
}

public func NewObfs(name: String): Option<Obfs> {
    let n = name.replace("_compatible", "")
    if (n == "" || n == "plain") {
        return Some(PlainObfs())
    }
    if (n == "http_simple") {
        return Some(HttpObfs(false, "", 0, "", 0))
    }
    if (n == "http_post") {
        return Some(HttpObfs(true, "", 0, "", 0))
    }
    if (n == "tls1.2_ticket_auth" || n == "tls1.2_ticket_fastauth") {
        return Some(TlsTicketObfs(None<net.Conn>, Array<Byte>(0, repeat: 0), "", 0, ""))
    }
    // random_head 客户端尚未与 Python SSR 互通（保留实现但暂不启用）
    return None
}
// ===== tls1.2_ticket_auth =====

func hmacSHA1Key(key: Array<Byte>): HMAC {
    return HMAC(SHA1(), key)
}

func appendU16(out: ArrayList<Byte>, v: Int64): Unit {
    out.add(UInt8((v >> 8) & 0xff))
    out.add(UInt8(v & 0xff))
}

func appendU32(out: ArrayList<Byte>, v: Int64): Unit {
    out.add(UInt8((v >> 24) & 0xff))
    out.add(UInt8((v >> 16) & 0xff))
    out.add(UInt8((v >> 8) & 0xff))
    out.add(UInt8(v & 0xff))
}

class TlsTicketObfs <: net.Conn & Obfs {
    private let rawOpt: Option<net.Conn>
    private let key: Array<Byte>
    private let clientId: Array<Byte>
    private let host: String
    private let port: Int64
    private let param: String
    private var status: Int64 = 0
    private var decoded: ArrayList<Byte> = ArrayList<Byte>()
    private var underDecoded: ArrayList<Byte> = ArrayList<Byte>()
    private var sendBuf: ArrayList<Byte> = ArrayList<Byte>()
    private var lastReadPkt: Int64 = 0

    init(rawOpt: Option<net.Conn>, key: Array<Byte>, host: String, port: Int64,
        param: String) {
        this.rawOpt = rawOpt
        this.key = key
        this.clientId = cryptoRand(32)
        this.host = host
        this.port = port
        this.param = param
    }

    public func Wrap(conn: net.Conn, host: String, port: Int64, param: String,
        ivSize: Int64, key: Array<Byte>): net.Conn {
        return TlsTicketObfs(Some(conn), key, host, port, param)
    }

    func mac(data: Array<Byte>): Array<Byte> {
        let kb = ArrayList<Byte>()
        for (b in key) { kb.add(b) }
        for (b in clientId) { kb.add(b) }
        let h = hmacSHA1Key(kb.toArray())
        h.write(data)
        let sum = h.sum()
        let out = Array<Byte>(10, repeat: 0)
        for (i in 0..10) { out[i] = sum[i] }
        return out
    }

    func chosenHost(): String {
        var h = param
        if (h == "") { h = host }
        if (h != "") {
            let last = h.toArray()[h.toArray().size - 1]
            if (last >= 48 && last <= 57) { h = "" }
        }
        let parts = h.split(",")
        if (parts.size == 0) { return "" }
        return parts[randInt(Int64(parts.size))]
    }

    func packAuthData(out: ArrayList<Byte>): Unit {
        appendU32(out, DateTime.now().toUnixTimeStamp().toMilliseconds() / 1000)
        let rnd = cryptoRand(18)
        for (b in rnd) { out.add(b) }
        let tail = Array<Byte>(22, repeat: 0)
        for (i in 0..22) { tail[i] = out[out.size - 22 + i] }
        for (b in mac(tail)) { out.add(b) }
    }

    func packSni(out: ArrayList<Byte>, u: String): Unit {
        let len = Int64(u.toArray().size)
        out.add(0)
        out.add(0)
        appendU16(out, len + 5)
        appendU16(out, len + 3)
        out.add(0)
        appendU16(out, len)
        for (b in u.toArray()) { out.add(b) }
    }

    func packTicket(out: ArrayList<Byte>): Unit {
        let length = 16 * (randInt(17) + 8)
        out.add(0)
        out.add(0x23)
        appendU16(out, length)
        let rnd = cryptoRand(length)
        for (b in rnd) { out.add(b) }
    }

    func packData(out: ArrayList<Byte>, data: Array<Byte>): Unit {
        out.add(0x17)
        out.add(3)
        out.add(3)
        appendU16(out, Int64(data.size))
        for (b in data) { out.add(b) }
    }

    func sendStage2(): Unit {
        let conn = rawOpt.getOrThrow()
        let out = ArrayList<Byte>()
        out.add(0x14)
        out.add(3)
        out.add(3)
        out.add(0)
        out.add(1)
        out.add(1)
        out.add(0x16)
        out.add(3)
        out.add(3)
        out.add(0)
        out.add(0x20)
        let rnd = cryptoRand(22)
        for (b in rnd) { out.add(b) }
        let covered = out.toArray()
        for (b in mac(covered)) { out.add(b) }
        for (b in sendBuf) { out.add(b) }
        sendBuf.clear()
        status = 8
        let _ = writeAll(conn, out.toArray())
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let conn = rawOpt.getOrThrow()
        if (status == 8) {
            let out = ArrayList<Byte>()
            var off = offset
            let end = offset + length
            while (end - off > 2048) {
                var size = randInt(4096) + 100
                if (end - off < size) { size = end - off }
                let chunk = Array<Byte>(size, repeat: 0)
                for (i in 0..size) { chunk[i] = b[off + i] }
                packData(out, chunk)
                off += size
            }
            if (end > off) {
                let chunk = Array<Byte>(end - off, repeat: 0)
                for (i in 0..chunk.size) { chunk[i] = b[off + i] }
                packData(out, chunk)
            }
            let we = writeAll(conn, out.toArray())
            if (we.isSome()) { return (0, we) }
            return (length, None)
        }
        if (length > 0) {
            let chunk = Array<Byte>(length, repeat: 0)
            for (i in 0..length) { chunk[i] = b[offset + i] }
            packData(sendBuf, chunk)
        }
        if (status == 0) {
            status = 1
            let data = ArrayList<Byte>()
            data.add(3)
            data.add(3)
            packAuthData(data)
            data.add(0x20)
            for (x in clientId) { data.add(x) }
            for (x in [0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13,
                0xc0, 0x0a, 0xc0, 0x14, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x9c, 0x00, 0x35,
                0x00, 0x2f, 0x00, 0x0a]) {
                data.add(UInt8(x))
            }
            data.add(1)
            data.add(0)
            let ext = ArrayList<Byte>()
            for (x in [0xff, 0x01, 0x00, 0x01, 0x00]) { ext.add(UInt8(x)) }
            packSni(ext, chosenHost())
            ext.add(0)
            ext.add(0x17)
            ext.add(0)
            ext.add(0)
            packTicket(ext)
            for (x in [0x00, 0x0d, 0x00, 0x16, 0x00, 0x14, 0x06, 0x01, 0x06, 0x03, 0x05, 0x01,
                0x05, 0x03, 0x04, 0x01, 0x04, 0x03, 0x03, 0x01, 0x03, 0x03, 0x02, 0x01,
                0x02, 0x03]) {
                ext.add(UInt8(x))
            }
            for (x in [0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]) { ext.add(UInt8(x)) }
            for (x in [0x00, 0x12, 0x00, 0x00]) { ext.add(UInt8(x)) }
            for (x in [0x75, 0x50, 0x00, 0x00]) { ext.add(UInt8(x)) }
            for (x in [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]) { ext.add(UInt8(x)) }
            for (x in [0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18]) { ext.add(UInt8(x)) }
            appendU16(data, Int64(ext.size))
            for (b2 in ext) { data.add(b2) }
            let ret = ArrayList<Byte>()
            ret.add(0x16)
            ret.add(3)
            ret.add(1)
            appendU16(ret, Int64(data.size) + 4)
            ret.add(1)
            ret.add(0)
            appendU16(ret, Int64(data.size))
            for (b2 in data) { ret.add(b2) }
            let we = writeAll(conn, ret.toArray())
            if (we.isSome()) { return (0, we) }
            return (length, None)
        }
        return (length, None)
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let conn = rawOpt.getOrThrow()
        var guard = 0
        while (guard < 64) {
            guard += 1
            if (decoded.size > 0) {
                let n = if (length < decoded.size) { length } else { decoded.size }
                for (i in 0..n) { b[offset + i] = decoded[i] }
                let rest = ArrayList<Byte>()
                for (i in n..decoded.size) { rest.add(decoded[i]) }
                decoded = rest
                return (n, None)
            }
            let buf = Array<Byte>(16384, repeat: 0)
            let (n, e) = conn.Read(buf, 0, buf.size)
            if (e.isSome()) { return (0, e) }
            if (status == 8) {
                for (i in 0..n) { underDecoded.add(buf[i]) }
                var consumed: Int64 = 0
                while (underDecoded.size - consumed > 5) {
                    if (underDecoded[consumed] != 0x17 || underDecoded[consumed + 1] != 3 ||
                        underDecoded[consumed + 2] != 3) {
                        return (0, Some(Exception("ssr tls obfs: bad record magic")))
                    }
                    let size = (Int64(underDecoded[consumed + 3]) << 8) | Int64(underDecoded[consumed + 4])
                    if (underDecoded.size - consumed < 5 + size) { break }
                    for (i in 0..size) { decoded.add(underDecoded[consumed + 5 + i]) }
                    consumed += 5 + size
                }
                if (consumed > 0) {
                    let rest = ArrayList<Byte>()
                    for (i in consumed..underDecoded.size) { rest.add(underDecoded[i]) }
                    underDecoded = rest
                }
                continue
            }
            if (n < 76) {
                return (0, Some(Exception("ssr tls obfs: hello too short")))
            }
            let in1 = Array<Byte>(22, repeat: 0)
            for (i in 0..22) { in1[i] = buf[11 + i] }
            let m1 = mac(in1)
            var ok = true
            for (i in 0..10) { if (buf[33 + i] != m1[i]) { ok = false } }
            let in2 = Array<Byte>(n - 10, repeat: 0)
            for (i in 0..(n - 10)) { in2[i] = buf[i] }
            let m2 = mac(in2)
            for (i in 0..10) { if (buf[n - 10 + i] != m2[i]) { ok = false } }
            if (!ok) {
                return (0, Some(Exception("ssr tls obfs: hmac mismatch")))
            }
            sendStage2()
            // 服务端可能在同一次读取里跟了应用数据；交由下一轮按 TLS 记录解析。
            continue
        }
        return (0, Some(Exception("ssr tls obfs: read loop guard")))
    }

    public func Close(): Unit {
        rawOpt.getOrThrow().Close()
    }

    public func LocalAddr(): net.Addr {
        return rawOpt.getOrThrow().LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return rawOpt.getOrThrow().RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        rawOpt.getOrThrow().SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        rawOpt.getOrThrow().SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        rawOpt.getOrThrow().SetWriteDeadline(t)
    }
}

// ===== random_head =====

class RandomHeadObfs <: net.Conn & Obfs {
    private let rawOpt: Option<net.Conn>
    private var sentHeader: Bool = false
    private var rawSent: Bool = false
    private var rawRecv: Bool = false
    private var buf: ArrayList<Byte> = ArrayList<Byte>()

    init(rawOpt: Option<net.Conn>) {
        this.rawOpt = rawOpt
    }

    public func Wrap(conn: net.Conn, host: String, port: Int64, param: String,
        ivSize: Int64, key: Array<Byte>): net.Conn {
        return RandomHeadObfs(Some(conn))
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let conn = rawOpt.getOrThrow()
        if (rawSent) {
            return conn.Write(b, offset, length)
        }
        for (i in 0..length) { buf.add(b[offset + i]) }
        if (!sentHeader) {
            sentHeader = true
            let n = randInt(96) + 4
            let out = Array<Byte>(n + 4, repeat: 0)
            let rnd = cryptoRand(n)
            for (i in 0..n) { out[i] = rnd[i] }
            let crc = Int64(crc32IEEE(out[0..n]) & 0xffffffff)
            let want: Int64 = 0xffffffff - crc
            out[n] = UInt8(want & 0xff)
            out[n + 1] = UInt8((want >> 8) & 0xff)
            out[n + 2] = UInt8((want >> 16) & 0xff)
            out[n + 3] = UInt8((want >> 24) & 0xff)
            let we = writeAll(conn, out)
            if (we.isSome()) { return (0, we) }
            return (length, None)
        }
        if (rawRecv) {
            let out = buf.toArray()
            buf.clear()
            rawSent = true
            let we = writeAll(conn, out)
            if (we.isSome()) { return (0, we) }
        }
        return (length, None)
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let conn = rawOpt.getOrThrow()
        if (rawRecv) {
            return conn.Read(b, offset, length)
        }
        let tmp = Array<Byte>(4096, repeat: 0)
        let (n, e) = conn.Read(tmp, 0, tmp.size)
        let _ = n
        rawRecv = true
        if (e.isSome()) { return (0, e) }
        // 收到服务端随机头后，冲刷缓存的首段数据
        if (!rawSent) {
            let out = buf.toArray()
            buf.clear()
            rawSent = true
            let we = writeAll(conn, out)
            if (we.isSome()) { return (0, we) }
        }
        return conn.Read(b, offset, length)
    }

    public func Close(): Unit {
        rawOpt.getOrThrow().Close()
    }

    public func LocalAddr(): net.Addr {
        return rawOpt.getOrThrow().LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return rawOpt.getOrThrow().RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        rawOpt.getOrThrow().SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        rawOpt.getOrThrow().SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        rawOpt.getOrThrow().SetWriteDeadline(t)
    }
}

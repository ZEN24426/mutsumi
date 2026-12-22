package mutsumi_proto.transport.v2rayplugin

// 对照 mihomo transport/v2ray-plugin（websocket.go + mux.go）。
// WebsocketConn：RFC6455 客户端（握手 + 掩码帧；ping→pong；close→EOF）。
// MuxConn：v2ray-plugin mux 帧（[len2][id2][status][option][len2][payload]，
//   首写前插入 SessionNew 元数据帧）。
// 差异：TLS 由调用方在握手前包裹（ALPN http/1.1）；v2ray-http-upgrade [-]；
//   mux 仅单会话（ID 0,0）语义，与上游 mux 兼容。

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex

import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.net.GetWebSocketSecAccept
import mutsumi_base.common.netip

let wsMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func wsWriteAll(conn: net.Conn, b: Array<Byte>, offset: Int64,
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

// ===== WebSocket 客户端 =====

public class WebsocketConn <: net.Conn {
    private let conn: net.Conn
    private let writeMux: Mutex
    private var pending: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var poff: Int64 = 0
    private var rawBuf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var rawOff: Int64 = 0
    private var closed: Bool = false

    init(conn: net.Conn) {
        this.conn = conn
        this.writeMux = Mutex()
    }

    func sendFrame(opcode: Byte, payload: Array<Byte>, offset: Int64,
        length: Int64): Option<Exception> {
        // 客户端帧必须掩码（RFC6455 §5.3）
        let mask = cryptoRand(4)
        var hdrLen: Int64 = 2
        if (length < 126) {
            hdrLen = 2
        } else if (length <= 0xFFFF) {
            hdrLen = 4
        } else {
            hdrLen = 10
        }
        let out = Array<Byte>(hdrLen + 4 + length, repeat: 0)
        out[0] = 0x80 | opcode
        if (length < 126) {
            out[1] = UInt8(0x80 | length)
        } else if (length <= 0xFFFF) {
            out[1] = 0x80 | 126
            out[2] = UInt8((UInt32(length) >> 8) & 0xff)
            out[3] = UInt8(UInt32(length) & 0xff)
        } else {
            out[1] = 0x80 | 127
            var i: Int64 = 0
            while (i < 8) {
                out[2 + i] = UInt8((UInt64(length) >> UInt64(56 - 8 * i)) & 0xff)
                i += 1
            }
        }
        out[hdrLen..(hdrLen + 4)] = mask[0..4]
        for (i in 0..length) {
            out[hdrLen + 4 + i] = UInt8(UInt32(payload[offset + i] ^ mask[i % 4]) & 0xff)
        }
        writeMux.lock()
        try {
            return wsWriteAll(conn, out, 0, out.size)
        } finally {
            writeMux.unlock()
        }
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (closed) {
            return (0, Some(io.EOFException()))
        }
        var written: Int64 = 0
        while (written < length) {
            var chunk = length - written
            if (chunk > 32768) {
                chunk = 32768
            }
            let e = sendFrame(0x2, b, offset + written, chunk)
            if (e.isSome()) {
                return (written, e)
            }
            written += chunk
        }
        return (length, None)
    }

    // readOneFrame：读一帧；返回 (opcode, payload)；控制帧在内部处理。
    // SeedRaw：把"HTTP 握手响应之后已预读的未解帧字节"灌进帧层的字节源。
    // 与 Seed 是两条完全不同的路径：Seed 灌的是已解帧的载荷前缀（xray 0-RTT 的
    // 早期数据），SeedRaw 灌的还要再过一次帧解析。混用会把 0x82 0x08 这样的帧头
    // 当成业务数据吐给上层，上层 ReadFull 随后永远等不满——表现为偶发挂死。
    public func SeedRaw(data: Array<Byte>): Unit {
        this.rawBuf = data
        this.rawOff = 0
    }

    // readRaw：帧层字节源——先吐 SeedRaw 的预读字节，再落到底层 conn。
    func readRaw(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (this.rawOff < this.rawBuf.size) {
            let avail = this.rawBuf.size - this.rawOff
            let n = if (length < avail) { length } else { avail }
            b[offset..(offset + n)] = this.rawBuf[this.rawOff..(this.rawOff + n)]
            this.rawOff += n
            return (n, None)
        }
        return this.conn.Read(b, offset, length)
    }

    func fillRaw(dst: Array<Byte>, off: Int64, want: Int64): Option<Exception> {
        var got: Int64 = 0
        while (got < want) {
            let (k, e) = this.readRaw(dst, off + got, want - got)
            if (e.isSome()) {
                return e
            }
            if (k <= 0) {
                return Some(io.EOFException())
            }
            got += k
        }
        return None
    }

    func readOneFrame(): (Byte, Array<Byte>, Option<Exception>) {
        let h = Array<Byte>(2, repeat: 0)
        let he = this.fillRaw(h, 0, 2)
        if (he.isSome()) {
            return (0, Array<Byte>(0, repeat: 0), he)
        }
        let opcode = h[0] & 0x0f
        let masked = (h[1] & 0x80) != 0
        var len = Int64(h[1] & 0x7f)
        if (len == 126) {
            let ext = Array<Byte>(2, repeat: 0)
            let e = this.fillRaw(ext, 0, 2)
            if (e.isSome()) {
                return (0, Array<Byte>(0, repeat: 0), e)
            }
            len = Int64(ext[0]) << 8 | Int64(ext[1])
        } else if (len == 127) {
            let ext = Array<Byte>(8, repeat: 0)
            let e = this.fillRaw(ext, 0, 8)
            if (e.isSome()) {
                return (0, Array<Byte>(0, repeat: 0), e)
            }
            var v: UInt64 = 0
            for (i in 0..8) {
                v = (v << 8) | UInt64(ext[i])
            }
            len = Int64(v)
        }
        var mask = Array<Byte>(0, repeat: 0)
        if (masked) {
            mask = Array<Byte>(4, repeat: 0)
            let me = this.fillRaw(mask, 0, 4)
            if (me.isSome()) {
                return (0, Array<Byte>(0, repeat: 0), me)
            }
        }
        let payload = Array<Byte>(len, repeat: 0)
        if (len > 0) {
            let pe = this.fillRaw(payload, 0, len)
            if (pe.isSome()) {
                return (0, Array<Byte>(0, repeat: 0), pe)
            }
            if (masked) {
                for (i in 0..len) {
                    payload[i] = UInt8(UInt32(payload[i] ^ mask[i % 4]) & 0xff)
                }
            }
        }
        return (opcode, payload, None)
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (poff < pending.size) {
            let avail = pending.size - poff
            let n = if (length < avail) { length } else { avail }
            b[offset..(offset + n)] = pending[poff..(poff + n)]
            poff += n
            return (n, None)
        }
        if (closed) {
            return (0, Some(io.EOFException()))
        }
        while (true) {
            let (opcode, payload, e) = readOneFrame()
            if (e.isSome()) {
                return (0, e)
            }
            if (opcode == 0x8) { // close
                closed = true
                return (0, Some(io.EOFException()))
            }
            if (opcode == 0x9) { // ping → pong
                let _ = sendFrame(0xA, payload, 0, payload.size)
                continue
            }
            if (opcode == 0xA) { // pong
                continue
            }
            // 0x1 text / 0x2 binary / 0x0 continuation：按字节流返回
            if (payload.size == 0) {
                continue
            }
            let n = if (length < payload.size) { length } else { payload.size }
            b[offset..(offset + n)] = payload[0..n]
            if (n < payload.size) {
                pending = payload
                poff = n
            }
            return (n, None)
        }
        return (0, Some(io.EOFException()))
    }

    // Seed：注入握手响应后预读的字节（调用方解析头后剩余）。
    public func Seed(data: Array<Byte>): Unit {
        pending = data
        poff = 0
    }

    public func Close(): Unit {
        if (!closed) {
            closed = true
            let empty = Array<Byte>(0, repeat: 0)
            let _ = sendFrame(0x8, empty, 0, 0)
        }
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

// NewWebsocketConn：跨包构造客户端帧层（握手由调用方自己做，
// transport/vmess 的 v2ray-http-upgrade / 早期数据那套需要自己掌握握手字节）。
public func NewWebsocketConn(conn: net.Conn): WebsocketConn {
    return WebsocketConn(conn)
}

// DialWebsocket：在已建立（可选已 TLS）的连接上做 WS 客户端握手。
public func DialWebsocket(conn: net.Conn, host: String, path: String,
    headers: HashMap<String, String>): (Option<WebsocketConn>, Option<Exception>) {
    let keyBytes = cryptoRand(16)
    let key = StdEncoding.encode(keyBytes)
    let p = if (path == "") { "/" } else { path }
    var req = "GET ${p} HTTP/1.1\r\n"
    req += "Host: ${host}\r\n"
    req += "Upgrade: websocket\r\n"
    req += "Connection: Upgrade\r\n"
    req += "Sec-WebSocket-Key: ${key}\r\n"
    req += "Sec-WebSocket-Version: 13\r\n"
    for (k in headers.keys()) {
        req += "${k}: ${headers.get(k).getOrThrow()}\r\n"
    }
    req += "\r\n"
    let data = req.toArray()
    let we = wsWriteAll(conn, data, 0, data.size)
    if (we.isSome()) {
        return (None, we)
    }
    // 读响应头
    var acc = Array<Byte>(0, repeat: 0)
    var end: Int64 = -1
    while (end < 0) {
        let tmp = Array<Byte>(2048, repeat: 0)
        let (n, e) = conn.Read(tmp, 0, tmp.size)
        if (e.isSome()) {
            return (None, e)
        }
        let merged = Array<Byte>(acc.size + n, repeat: 0)
        merged[0..acc.size] = acc[0..acc.size]
        merged[acc.size..merged.size] = tmp[0..n]
        acc = merged
        end = wsIndexOf(acc, "\r\n\r\n".toArray())
        if (end < 0 && acc.size > 65536) {
            return (None, Some(Exception("websocket: response too large")))
        }
    }
    let head = String.fromUtf8(acc[0..end])
    let lines = head.split("\r\n")
    if (lines.size == 0) {
        return (None, Some(Exception("websocket: empty response")))
    }
    let status = lines[0].split(" ")
    if (status.size < 2 || status[1] != "101") {
        return (None, Some(Exception("websocket: handshake status ${lines[0]}")))
    }
    var accept = ""
    for (i in 1..lines.size) {
        let line = lines[i]
        let idx = line.indexOf(":")
        if (let Some(ci) <- idx) {
            if (line[0..ci].trimAscii().toAsciiLower() == "sec-websocket-accept") {
                accept = line[(ci + 1)..line.size].trimAscii()
            }
        }
    }
    let expect = GetWebSocketSecAccept(key)
    if (accept != "" && accept != expect) {
        return (None, Some(Exception("websocket: bad accept")))
    }
    let wc = WebsocketConn(conn)
    let extra = acc.size - end - 4
    if (extra > 0) {
        let pre = Array<Byte>(extra, repeat: 0)
        pre[0..extra] = acc[(end + 4)..acc.size]
        wc.SeedRaw(pre)
    }
    return (Some(wc), None)
}

func wsIndexOf(hay: Array<Byte>, needle: Array<Byte>): Int64 {
    if (hay.size < needle.size) {
        return -1
    }
    var i: Int64 = 0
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

// PrefixedConn：先吐出握手后预读字节，再交给底层连接。
public class PrefixedConn <: net.Conn {
    private let conn: net.Conn
    private var prefix: Array<Byte>

    public init(conn: net.Conn, prefix: Array<Byte>) {
        this.conn = conn
        this.prefix = prefix
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (prefix.size > 0) {
            let n = if (length < prefix.size) { length } else { prefix.size }
            b[offset..(offset + n)] = prefix[0..n]
            prefix = prefix[n..prefix.size]
            return (n, None)
        }
        return conn.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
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

// DialHTTPUpgrade：v2ray-http-upgrade 客户端（GET Upgrade，不带 WS Key；
// 101 后裸字节流，与 WS 帧无关）。
public func DialHTTPUpgrade(conn: net.Conn, host: String, path: String,
    headers: HashMap<String, String>): (Option<net.Conn>, Option<Exception>) {
    let p = if (path == "") { "/" } else { path }
    var req = "GET ${p} HTTP/1.1\r\n"
    req += "Host: ${host}\r\n"
    req += "Connection: Upgrade\r\n"
    req += "Upgrade: websocket\r\n"
    for (k in headers.keys()) {
        req += "${k}: ${headers.get(k).getOrThrow()}\r\n"
    }
    req += "\r\n"
    let data = req.toArray()
    let we = wsWriteAll(conn, data, 0, data.size)
    if (we.isSome()) {
        return (None, we)
    }
    var acc = Array<Byte>(0, repeat: 0)
    var end: Int64 = -1
    while (end < 0) {
        let tmp = Array<Byte>(2048, repeat: 0)
        let (n, e) = conn.Read(tmp, 0, tmp.size)
        if (e.isSome()) {
            return (None, e)
        }
        let merged = Array<Byte>(acc.size + n, repeat: 0)
        merged[0..acc.size] = acc[0..acc.size]
        merged[acc.size..merged.size] = tmp[0..n]
        acc = merged
        end = wsIndexOf(acc, "\r\n\r\n".toArray())
        if (end < 0 && acc.size > 65536) {
            return (None, Some(Exception("http-upgrade: response too large")))
        }
    }
    let head = String.fromUtf8(acc[0..end])
    let lines = head.split("\r\n")
    if (lines.size == 0) {
        return (None, Some(Exception("http-upgrade: empty response")))
    }
    let status = lines[0].split(" ")
    if (status.size < 2 || status[1] != "101") {
        return (None, Some(Exception("http-upgrade: unexpected status ${lines[0]}")))
    }
    var connUpgrade = false
    var upUpgrade = false
    for (i in 1..lines.size) {
        let line = lines[i]
        let idx = line.indexOf(":")
        if (let Some(ci) <- idx) {
            let name = line[0..ci].trimAscii().toAsciiLower()
            let value = line[(ci + 1)..line.size].trimAscii().toAsciiLower()
            if (name == "connection" && value.contains("upgrade")) {
                connUpgrade = true
            } else if (name == "upgrade" && value.contains("websocket")) {
                upUpgrade = true
            }
        }
    }
    if (!connUpgrade || !upUpgrade) {
        return (None, Some(Exception("http-upgrade: missing upgrade headers")))
    }
    let extra = acc.size - end - 4
    if (extra > 0) {
        let pre = Array<Byte>(extra, repeat: 0)
        pre[0..extra] = acc[(end + 4)..acc.size]
        return (Some(PrefixedConn(conn, pre)), None)
    }
    return (Some(conn), None)
}

// ===== v2ray-plugin mux =====

let muxStatusNew: Byte = 0x01
let muxStatusKeep: Byte = 0x02
let muxStatusEnd: Byte = 0x03
let muxStatusKeepAlive: Byte = 0x04
let muxOptionNone: Byte = 0x00
let muxOptionData: Byte = 0x01

public class MuxConn <: net.Conn {
    private let conn: net.Conn
    private let id: Array<Byte> // 2 bytes
    private let writeMux: Mutex
    private var remain: Int64 = 0

    init(conn: net.Conn, id: Array<Byte>) {
        this.conn = conn
        this.id = id
        this.writeMux = Mutex()
    }

    // NewMuxConn：发送 SessionNew 元数据帧（id, tcp, host/port 编码）。
    public func InitMeta(host: String, port: UInt16): Option<Exception> {
        let hostB = host.toArray()
        var atyp: Byte = 0x2
        var addrBytes: Array<Byte> = hostB
        let ipOpt = netip.ParseAddr(host)
        if (let Some(ip) <- ipOpt) {
            if (ip.Is4()) {
                atyp = 0x1
                addrBytes = ip.AsSlice()
            } else {
                atyp = 0x3
                addrBytes = ip.As16()
            }
        }
        let metaLen = 2 + 1 + 1 + 1 + 2 + 1 + addrBytes.size
        let out = Array<Byte>(2 + metaLen, repeat: 0)
        out[0] = UInt8((UInt32(metaLen) >> 8) & 0xff)
        out[1] = UInt8(UInt32(metaLen) & 0xff)
        out[2] = id[0]
        out[3] = id[1]
        out[4] = muxStatusNew
        out[5] = muxOptionNone
        out[6] = 1 // tcp
        out[7] = UInt8((UInt32(port) >> 8) & 0xff)
        out[8] = UInt8(UInt32(port) & 0xff)
        out[9] = atyp
        out[10..(10 + addrBytes.size)] = addrBytes[0..addrBytes.size]
        return wsWriteAll(conn, out, 0, out.size)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let out = Array<Byte>(8 + length, repeat: 0)
        out[0] = 0x00
        out[1] = 0x04
        out[2] = id[0]
        out[3] = id[1]
        out[4] = muxStatusKeep
        out[5] = muxOptionData
        out[6] = UInt8((UInt32(length) >> 8) & 0xff)
        out[7] = UInt8(UInt32(length) & 0xff)
        out[8..out.size] = b[offset..(offset + length)]
        writeMux.lock()
        try {
            let e = wsWriteAll(conn, out, 0, out.size)
            if (e.isSome()) {
                return (0, e)
            }
            return (length, None)
        } finally {
            writeMux.unlock()
        }
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (remain > 0) {
            let n0 = if (length < remain) { length } else { remain }
            let (n, e) = conn.Read(b, offset, n0)
            remain -= n
            return (n, e)
        }
        while (true) {
            let lenB = Array<Byte>(2, repeat: 0)
            let (_, le) = io.ReadFull(conn, lenB, 0, 2)
            if (le.isSome()) {
                return (0, le)
            }
            let metaLen = Int64(lenB[0]) << 8 | Int64(lenB[1])
            if (metaLen > 512) {
                return (0, Some(Exception("v2ray-plugin mux: invalid metalen")))
            }
            let meta = Array<Byte>(metaLen, repeat: 0)
            let (_, me) = io.ReadFull(conn, meta, 0, metaLen)
            if (me.isSome()) {
                return (0, me)
            }
            if (metaLen < 2) {
                continue
            }
            let opcode = meta[2]
            if (opcode == muxStatusKeepAlive) {
                continue
            }
            let opt = if (metaLen > 3) { meta[3] } else { muxOptionNone }
            if (opt != muxOptionData) {
                continue
            }
            let dl = Array<Byte>(2, repeat: 0)
            let (_, de) = io.ReadFull(conn, dl, 0, 2)
            if (de.isSome()) {
                return (0, de)
            }
            let dataLen = Int64(dl[0]) << 8 | Int64(dl[1])
            remain = dataLen
            let n0 = if (length < dataLen) { length } else { dataLen }
            let (n, e) = conn.Read(b, offset, n0)
            remain -= n
            return (n, e)
        }
        throw IllegalStateException("unreachable")
    }

    public func Close(): Unit {
        let end = Array<Byte>(6, repeat: 0)
        end[0] = 0x00
        end[1] = 0x04
        end[2] = id[0]
        end[3] = id[1]
        end[4] = muxStatusEnd
        end[5] = muxOptionNone
        let _ = wsWriteAll(conn, end, 0, end.size)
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

// NewV2rayObfs：WS 握手 + 可选 mux（对照上游 NewV2rayObfs；TLS 已由调用方包裹）。
public func NewV2rayObfs(conn: net.Conn, host: String, path: String,
    headers: HashMap<String, String>, mux: Bool,
    httpUpgrade!: Bool = false): (Option<net.Conn>, Option<Exception>) {
    var wcOpt: Option<net.Conn> = None
    var we: Option<Exception> = None
    if (httpUpgrade) {
        let (o, e) = DialHTTPUpgrade(conn, host, path, headers)
        wcOpt = o
        we = e
    } else {
        let (o, e) = DialWebsocket(conn, host, path, headers)
        if (let Some(x) <- o) {
            wcOpt = Some(x)
        }
        we = e
    }
    if (we.isSome()) {
        return (None, we)
    }
    let wc = wcOpt.getOrThrow()
    if (!mux) {
        return (Some(wc), None)
    }
    let id = Array<Byte>(2, repeat: 0)
    let m = MuxConn(wc, id)
    let ie = m.InitMeta("127.0.0.1", 0)
    if (ie.isSome()) {
        m.Close()
        return (None, ie)
    }
    return (Some(m), None)
}
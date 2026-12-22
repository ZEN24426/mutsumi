package mutsumi_base.common.net

// 对齐 mihomo common/net/websocket.go 的 GetWebSocketSecAccept。
// 差异：MaskWebSocket（客户端帧掩码算法）[-]——route 仅写服务端帧（不掩码），
// 不读客户端帧，掩码算法无消费方；需要时按 RFC6455 §5.3 补齐。

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex

import mutsumi_base.common.base64
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.io
import mutsumi_base.common.sha1

// GetWebSocketSecAccept 计算 WebSocket 握手 Sec-WebSocket-Accept 值
//（RFC6455 §4.2.2：base64(SHA1(secKey + magic))）。
public func GetWebSocketSecAccept(secKey: String): String {
    let magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    let keyBytes = secKey.toArray()
    let magicBytes = magic.toArray()
    var p = Array<Byte>(keyBytes.size + magicBytes.size, repeat: 0)
    var i: Int64 = 0
    while (i < keyBytes.size) {
        p[i] = keyBytes[i]
        i += 1
    }
    i = 0
    while (i < magicBytes.size) {
        p[keyBytes.size + i] = magicBytes[i]
        i += 1
    }
    let h = sha1.SHA1()
    h.write(p)
    let sum = h.finish()
    return base64.StdEncoding.encode(sum)
}

// ===== WebSocket 服务端（vmess ws 入站等） =====

// WebsocketServerConn：RFC6455 服务端连接（读掩码帧，写不掩码帧）。
public class WebsocketServerConn <: Conn {
    private let conn: Conn
    private let writeMux: Mutex
    private var pending: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var poff: Int64 = 0
    private var rawBuf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var rawOff: Int64 = 0
    private var closed: Bool = false

    public init(conn: Conn) {
        this.conn = conn
        this.writeMux = Mutex()
    }

    public func Seed(data: Array<Byte>): Unit {
        pending = data
        poff = 0
    }

    func sendFrame(opcode: Byte, payload: Array<Byte>, offset: Int64,
        length: Int64): Option<Exception> {
        var hdrLen: Int64 = 2
        if (length >= 126 && length <= 0xFFFF) {
            hdrLen = 4
        } else if (length > 0xFFFF) {
            hdrLen = 10
        }
        let out = Array<Byte>(hdrLen + length, repeat: 0)
        out[0] = 0x80 | opcode
        if (length < 126) {
            out[1] = UInt8(length)
        } else if (length <= 0xFFFF) {
            out[1] = 126
            out[2] = UInt8((UInt32(length) >> 8) & 0xff)
            out[3] = UInt8(UInt32(length) & 0xff)
        } else {
            out[1] = 127
            var i: Int64 = 0
            while (i < 8) {
                out[2 + i] = UInt8((UInt64(length) >> UInt64(56 - 8 * i)) & 0xff)
                i += 1
            }
        }
        out[hdrLen..out.size] = payload[offset..(offset + length)]
        writeMux.lock()
        try {
            var off: Int64 = 0
            while (off < out.size) {
                let (n, e) = conn.Write(out, off, out.size - off)
                if (e.isSome()) {
                    return e
                }
                if (n <= 0) {
                    return Some(Exception("websocket: short write"))
                }
                off += n
            }
            return None
        } finally {
            writeMux.unlock()
        }
    }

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
            if (opcode == 0x8) {
                closed = true
                return (0, Some(io.EOFException()))
            }
            if (opcode == 0x9) {
                let _ = sendFrame(0xA, payload, 0, payload.size)
                continue
            }
            if (opcode == 0xA) {
                continue
            }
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

    public func Close(): Unit {
        if (!closed) {
            closed = true
            let empty = Array<Byte>(0, repeat: 0)
            let _ = sendFrame(0x8, empty, 0, 0)
        }
        conn.Close()
    }

    public func LocalAddr(): Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): Addr {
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

// IsWebSocketUpgrade：对照 tip transport/vmess/websocket.go（4ffa6eea）——整值
// EqualFold("websocket")，不是 contains；上游从不看 Connection 头。
public func IsWebSocketUpgrade(upgrade: String): Bool {
    return upgrade.toAsciiLower() == "websocket"
}

// IsV2rayHttpUpdate：对照 tip 同名函数——Upgrade 到位但没带 Sec-WebSocket-Key。
// 上游把这视作 v2ray-http-upgrade **裸模式**（照回 101、但不发 Sec-WebSocket-Accept、
// 之后也不套 WS 帧），不是错误。
public func IsV2rayHttpUpdate(upgrade: String, key: String): Bool {
    return IsWebSocketUpgrade(upgrade) && key == ""
}

// DecodeXray0rtt：对照 tip decodeXray0rtt——xray 把首段应用数据 base64url 塞进
// Sec-WebSocket-Protocol。上游先把 "+"/"/" 换成 "-"/"_"、去掉 "=" 再 RawURLEncoding
// 解码，解失败就当作没有（本端 decode 是抛异常，catch 成空数组）。
public func DecodeXray0rtt(secProtocol: String): Array<Byte> {
    if (secProtocol.size == 0) {
        return Array<Byte>(0, repeat: 0)
    }
    let fixed = ArrayList<Byte>()
    for (c in secProtocol.toArray()) {
        if (c == 0x2b) {
            fixed.add(0x2d)
        } else if (c == 0x2f) {
            fixed.add(0x5f)
        } else if (c != 0x3d) {
            fixed.add(c)
        }
    }
    return try {
        base64.RawURLEncoding.decode(String.fromUtf8(fixed.toArray()))
    } catch (_: Exception) {
        Array<Byte>(0, repeat: 0)
    }
}

// WriteWebsocketError：拒绝响应按上游 http.Error 形态写。mux 未命中路径是
// "404 page not found\n"，ErrNotWebSocketUpgrade 是 StatusText(400)="Bad Request\n"，
// 其余错误是 err.Error()+"\n" 配 500。此前这里写的是自创的
// "HTTP/1.1 <code> Error\r\nContent-Length: 0\r\nConnection: close"。
public func WriteWebsocketError(conn: Conn, status: Int64, err: Option<Exception>): Unit {
    if (status <= 0) {
        // 请求根本没读全（对端提前断开）：上游也是直接关连接，不写响应。
        return
    }
    var body: String
    var reason: String
    if (status == 404) {
        body = "404 page not found\n"
        reason = "Not Found"
    } else if (status == 400) {
        body = "Bad Request\n"
        reason = "Bad Request"
    } else {
        reason = "Internal Server Error"
        body = "Internal Server Error\n"
        if (let Some(e) <- err) {
            body = "${e.message}\n"
        }
    }
    let payload = body.toArray()
    let head = ("HTTP/1.1 ${status} ${reason}\r\nContent-Length: ${payload.size}\r\n" +
        "Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\n").toArray()
    if (!writeAllBytes(conn, head)) {
        return
    }
    writeAllBytes(conn, payload)
}

func writeAllBytes(conn: Conn, data: Array<Byte>): Bool {
    var off: Int64 = 0
    while (off < data.size) {
        let (n, e) = conn.Write(data, off, data.size - off)
        if (e.isSome() || n <= 0) {
            return false
        }
        off += n
    }
    return true
}

// AcceptWebsocket：读 HTTP 升级请求并回 101，校验次序对齐 tip
// StreamUpgradedWebsocketConn（4ffa6eea 之后所有校验都排在 WriteHeader(101) 之前，
// "不是 WS upgrade" 是一等错误而不是握手后半段的失败）。
// 返回 (conn, httpStatus, err)：status != 101 时 conn=None，由调用方 WriteWebsocketError。
// 常规模式返回 WebsocketServerConn；裸 v2ray-http-upgrade 模式返回 CachedConn，
// 且 0-RTT 前缀排在预读字节之前（上游注释：头部带的首段应用数据必须先于
// HTTP reader 已缓冲的后续数据）。
public func AcceptWebsocket(conn: Conn, path: String): (Option<Conn>, Int64, Option<Exception>) {
    var acc = ArrayList<Byte>()
    var end: Int64 = -1
    while (end < 0) {
        let tmp = Array<Byte>(2048, repeat: 0)
        let (n, e) = conn.Read(tmp, 0, tmp.size)
        if (e.isSome()) {
            return (None, 0, e)
        }
        for (i in 0..n) {
            acc.add(tmp[i])
        }
        end = wsServerIndexOf(acc.toArray(), "\r\n\r\n".toArray())
        if (end < 0 && acc.size > 65536) {
            return (None, 400, Some(Exception("websocket: request too large")))
        }
    }
    let head = String.fromUtf8(acc.toArray()[0..end])
    let lines = head.split("\r\n")
    if (lines.size == 0) {
        return (None, 400, Some(Exception("websocket: empty request")))
    }
    let reqLine = lines[0].split(" ")
    // method 不参与判定：上游挂在 http.ServeMux 上，pattern 不带 "GET " 前缀就只按
    // 路径匹配，handler 里也从不读 r.Method——v2ray-http-upgrade 的客户端 GET/POST 都有。
    // 这里只保留 Go 的 ReadRequest 那层"请求行必须至少两段"的形状要求。
    if (reqLine.size < 2) {
        return (None, 400, Some(Exception("websocket: bad request line")))
    }
    var target = reqLine[1]
    let q = target.indexOf("?")
    if (let Some(qi) <- q) {
        target = target[0..qi]
    }
    if (target != path) {
        return (None, 404, Some(Exception("websocket: path not found")))
    }
    var upgrade = ""
    var key = ""
    var secProtocol = ""
    var seenUpgrade = false
    var seenKey = false
    var seenProto = false
    for (i in 1..lines.size) {
        let line = lines[i]
        let idx = line.indexOf(":")
        if (let Some(ci) <- idx) {
            let name = line[0..ci].trimAscii().toAsciiLower()
            let value = line[(ci + 1)..line.size].trimAscii()
            // 重复头取**第一个**值：上游读的是 textproto Header.Values(key)[0]
            // （Get 是 Values[0] 的语法糖），不是"后写覆盖前写"（坑 363）。
            if (name == "upgrade" && !seenUpgrade) {
                upgrade = value
                seenUpgrade = true
            } else if (name == "sec-websocket-key" && !seenKey) {
                key = value
                seenKey = true
            } else if (name == "sec-websocket-protocol" && !seenProto) {
                secProtocol = value
                seenProto = true
            }
        }
    }
    if (!IsWebSocketUpgrade(upgrade)) {
        return (None, 400, Some(Exception("not a websocket upgrade request")))
    }
    let isRaw = IsV2rayHttpUpdate(upgrade, key)
    let edBuf = DecodeXray0rtt(secProtocol)
    let respText = if (isRaw) {
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"
    } else {
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n" +
            "Sec-WebSocket-Accept: ${GetWebSocketSecAccept(key)}\r\n\r\n"
    }
    let resp = respText.toArray()
    if (!writeAllBytes(conn, resp)) {
        return (None, 500, Some(Exception("websocket: write 101 failed")))
    }
    let extra = acc.size - end - 4
    var pre = Array<Byte>(0, repeat: 0)
    if (extra > 0) {
        pre = acc.toArray()[(end + 4)..acc.size]
    }
    if (isRaw) {
        let joined = ArrayList<Byte>()
        for (b in edBuf) {
            joined.add(b)
        }
        for (b in pre) {
            joined.add(b)
        }
        let cached: Conn = NewCachedConn(conn, joined.toArray())
        return (Some(cached), 101, None)
    }
    let wc = WebsocketServerConn(conn)
    if (pre.size > 0) {
        wc.SeedRaw(pre)
    }
    if (edBuf.size > 0) {
        wc.Seed(edBuf)
    }
    let framed: Conn = wc
    return (Some(framed), 101, None)
}

func wsServerIndexOf(hay: Array<Byte>, needle: Array<Byte>): Int64 {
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

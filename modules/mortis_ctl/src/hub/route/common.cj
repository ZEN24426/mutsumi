package mortis_ctl.hub.route

// 对齐 mihomo hub/route/common.go + render（metacubex/chi/render）消费面。
// 覆盖：
//   - getEscapeParam：路径参数 URL 反转义
//   - render.JSON / NoContent / PlainText / Status / DecodeJSON
//   - wsUpgrade：RFC6455 §4.1 握手校验 + Hijack + 101 应答
//   - wsWriteServerMessage / wsWriteServerText / wsWriteServerBinary
// 差异：
//   - render.JSON 经 common/json Marshal（RawJson 透传预序列化文本）
//   - wsUpgrade 校验失败时按上游逐条写 text/plain 错误响应（等价复刻）

import std.collection.HashMap
import std.convert.*
import std.sync.AtomicBool
import std.sync.Mutex
import std.time.DateTime

import mutsumi_schema.common.json
import mutsumi_base.common.net
import mutsumi_base.common.url

// getEscapeParam：路径参数反转义（上游注释：Golang 对部分转义串不解码，此处显式解码）。
func getEscapeParam(r: Request, paramName: String): String {
    let param = r.URLParam(paramName)
    return url.PathUnescape(param)
}

// ===== render =====

// renderJSON：写 JSON 响应（Content-Type: application/json）。
func renderJSON(w: ResponseWriter, r: Request, v: Any): Unit {
    w.Header().Set("Content-Type", "application/json")
    w.WriteString(json.Marshal(v))
}

// renderJSONText：写已序列化好的 JSON 文本（与 renderJSON 同头同语义，省一次 Marshal）。
func renderJSONText(w: ResponseWriter, r: Request, text: String): Unit {
    w.Header().Set("Content-Type", "application/json")
    w.WriteString(text)
}

// renderNoContent：204 无内容。
func renderNoContent(w: ResponseWriter, r: Request): Unit {
    w.WriteHeader(204)
}

// renderPlainText：纯文本响应。
func renderPlainText(w: ResponseWriter, r: Request, text: String): Unit {
    w.Header().Set("Content-Type", "text/plain; charset=utf-8")
    w.WriteString(text)
}

// decodeJSONBody：解析请求 body 为动态 JSON 树。
// 空 body 或非法 JSON 均返回 None，由调用方按 400 处理（对齐上游 DecodeJSON）。
func decodeJSONBody(r: Request): Option<Any> {
    if (r.Body.size == 0) {
        return None
    }
    return try {
        Some(json.Parse(String.fromUtf8(r.Body)))
    } catch (_: Exception) {
        None
    }
}

// ===== WebSocket =====

// wsUpgrade 将 HTTP 连接升级为 WebSocket（RFC6455 §4.1 完整校验链）。
// 成功：写 101 应答并返回接管的 net.Conn；失败：已写错误响应，返回 None。
func wsUpgrade(r: Request, w: ResponseWriter): Option<net.Conn> {
    let plainTextErr = { status: Int64, body: String =>
        w.Header().Set("Content-Type", "text/plain; charset=utf-8")
        w.Header().Set("Content-Length", "${body.size}")
        w.WriteHeader(status)
        w.WriteString(body)
    }
    let nonce: String
    if (r.Method != "GET") {
        let err = "handshake error: bad HTTP request method"
        plainTextErr(405, err)
        return None
    } else if (r.ProtoMajor < 1 || (r.ProtoMajor == 1 && r.ProtoMinor < 1)) {
        let err = "handshake error: bad HTTP protocol version"
        plainTextErr(505, err)
        return None
    } else if (r.Host == "") {
        let err = "handshake error: bad Host header"
        plainTextErr(400, err)
        return None
    } else {
        let u = r.Header.Get("Upgrade")
        if (u != "websocket" && lowerASCII(u) != "websocket") {
            let err = "handshake error: bad Upgrade header"
            plainTextErr(400, err)
            return None
        }
        let c = r.Header.Get("Connection")
        let cl = lowerASCII(c)
        if (c != "Upgrade" && !cl.contains("upgrade")) {
            let err = "handshake error: bad Connection header"
            plainTextErr(400, err)
            return None
        }
        let k = r.Header.Get("Sec-WebSocket-Key")
        if (k.size != 24) {
            let err = "handshake error: bad Sec-WebSocket-Key header"
            w.Header().Set("Content-Type", "text/plain; charset=utf-8")
            w.Header().Set("Content-Length", "${err.size}")
            w.WriteHeader(400)
            w.WriteString(err)
            return None
        }
        nonce = k
        let v = r.Header.Get("Sec-WebSocket-Version")
        if (v != "13") {
            let err = "handshake error: bad Sec-WebSocket-Version header"
            w.Header().Set("Content-Type", "text/plain; charset=utf-8")
            w.Header().Set("Content-Length", "${err.size}")
            if (v != "") {
                // RFC6455：版本不匹配 → 426 + Sec-WebSocket-Version: 13
                w.Header().Set("Sec-WebSocket-Version", "13")
                w.WriteHeader(426)
            } else {
                w.WriteHeader(400)
            }
            w.WriteString(err)
            return None
        }
    }

    // Hijack 连接并写 101 应答
    let conn = w.Hijack()
    let sb = StringBuilder()
    sb.append("HTTP/1.1 101 Switching Protocols\r\n")
    sb.append("Upgrade: websocket\r\n")
    sb.append("Connection: Upgrade\r\n")
    sb.append("Sec-WebSocket-Accept: ${net.GetWebSocketSecAccept(nonce)}\r\n")
    sb.append("\r\n")
    let data = sb.toString().toArray()
    var off: Int64 = 0
    while (off < data.size) {
        let (n, err) = conn.Write(data, off, data.size - off)
        if (err.isSome()) {
            return None
        }
        off += n
    }
    // 清除服务器侧 deadline（上游 conn.SetDeadline(time.Time{})）
    conn.SetDeadline(0)
    return Some(conn)
}

// wsWriteServerMessage 以服务端身份写 WebSocket 帧（FIN+opcode，无掩码）。
func wsWriteServerMessage(w: net.Conn, op: UInt8, p: Array<Byte>): Option<Exception> {
    let dataLen = p.size
    var bts = Array<Byte>(14, repeat: 0)
    bts[0] = 0x80 | UInt8(op) // FIN + OPCODE
    var n: Int64 = 0
    if (dataLen < 126) {
        bts[1] = UInt8(dataLen)
        n = 2
    } else if (dataLen < 65536) {
        bts[1] = 126
        bts[2] = UInt8((dataLen >> 8) & 0xFF)
        bts[3] = UInt8(dataLen & 0xFF)
        n = 4
    } else {
        bts[1] = 127
        var i: Int64 = 0
        while (i < 8) {
            bts[2 + i] = UInt8((dataLen >> (8 * (7 - i))) & 0xFF)
            i += 1
        }
        n = 10
    }
    let head = bts[0..n]
    var off: Int64 = 0
    while (off < head.size) {
        let (wn, err) = w.Write(head, off, head.size - off)
        if (err.isSome()) {
            return err
        }
        off += wn
    }
    off = 0
    while (off < p.size) {
        let (wn, err) = w.Write(p, off, p.size - off)
        if (err.isSome()) {
            return err
        }
        off += wn
    }
    return None
}

// wsWriteServerText：文本帧。
func wsWriteServerText(w: net.Conn, p: Array<Byte>): Option<Exception> {
    return wsWriteServerMessage(w, 0x1, p)
}

// wsWriteServerBinary：二进制帧。
func wsWriteServerBinary(w: net.Conn, p: Array<Byte>): Option<Exception> {
    return wsWriteServerMessage(w, 0x2, p)
}

// ===== WS 读腿（批次 A）=====

// wsTickMs：读腿轮询粒度。cjnative 的阻塞 read 不会被同进程 Close/SetDeadline 唤醒
// （实测记录见 mutsumi_proto/src/transport/shadowtls/server.cj:44-47 与 :578-581），
// 故本腿照仓内 StlsTickReader 的模式切成「短截止轮询 + 停止标记」：handler 收尾先置停止
// 标记再 Close()，读腿在一个 tick 内自查退出，不留协程。
let wsTickMs: Int64 = 250

func nowMsRoute(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// wsIsTimeout：读超时不是断连（对端可能只是没话讲），必须与 EOF/其它错误区分。
func wsIsTimeout(e: Exception): Bool {
    return e is net.NetTimeoutException || e.message.contains("i/o timeout")
}

// WsWriter：同一条连接上服务端帧的**串行出口**。读腿回 Pong/Close 与主推流腿发数据帧
// 是两条纤程写同一个 net.Conn，不串行化两帧会在字节流上交叉 ⇒ 帧损坏。
class WsWriter {
    private let mux: Mutex = Mutex()
    private let conn: net.Conn

    public init(conn: net.Conn) {
        this.conn = conn
    }

    public func Conn(): net.Conn {
        return conn
    }

    public func Message(op: UInt8, p: Array<Byte>): Option<Exception> {
        mux.lock()
        try {
            return wsWriteServerMessage(conn, op, p)
        } finally {
            mux.unlock()
        }
    }

    public func Text(p: Array<Byte>): Option<Exception> {
        mux.lock()
        try {
            return wsWriteServerText(conn, p)
        } finally {
            mux.unlock()
        }
    }
}

// WsClientFrames：客户端帧的**最小**解析器（不做客户端消息栈）。
// 只认三件事：Ping(0x9) 回 Pong(0xA)、Close(0x8) 回 Close 并让读腿退出、其余帧整帧丢弃。
// 数据帧只数长度不存内容 ⇒ 内存有界（帧头 ≤14 字节 + 控制帧载荷 ≤125 字节）。
class WsClientFrames {
    private var phase: Int64 = 0 // 0 首字节 / 1 次字节 / 2 扩展长度 / 3 掩码 / 4 载荷
    private var b0: Int64 = 0
    private var b1: Int64 = 0
    private var ext: Array<Byte> = Array<Byte>(8, repeat: 0)
    private var extNeed: Int64 = 0
    private var extGot: Int64 = 0
    private var mask: Array<Byte> = Array<Byte>(4, repeat: 0)
    private var maskGot: Int64 = 0
    private var payload: Array<Byte> = Array<Byte>(125, repeat: 0)
    private var payloadLen: Int64 = 0
    private var payloadGot: Int64 = 0
    private var opcode: Int64 = 0
    private var keep: Bool = false

    private func reset(): Unit {
        phase = 0
        extNeed = 0
        extGot = 0
        maskGot = 0
        payloadLen = 0
        payloadGot = 0
        keep = false
    }

    // Feed 喂入 n 字节；返回 false 表示读腿应当结束（已收到并回应 Close 帧）。
    public func Feed(data: Array<Byte>, n: Int64, c: WsWriter): Bool {
        var i: Int64 = 0
        while (i < n) {
            if (!this.step(data[i], c)) {
                return false
            }
            i += 1
        }
        return true
    }

    private func step(b: Byte, c: WsWriter): Bool {
        if (phase == 0) {
            b0 = Int64(b)
            opcode = b0 & 0x0F
            phase = 1
            return true
        }
        if (phase == 1) {
            b1 = Int64(b)
            let len7 = b1 & 0x7F
            extGot = 0
            if (len7 == 126) {
                extNeed = 2
                phase = 2
                return true
            }
            if (len7 == 127) {
                extNeed = 8
                phase = 2
                return true
            }
            payloadLen = len7
            return this.beginPayload(c)
        }
        if (phase == 2) {
            ext[extGot] = b
            extGot += 1
            if (extGot < extNeed) {
                return true
            }
            var v: Int64 = 0
            var i: Int64 = 0
            while (i < extNeed) {
                v = (v << 8) | Int64(ext[i])
                i += 1
            }
            payloadLen = v
            return this.beginPayload(c)
        }
        if (phase == 3) {
            mask[maskGot] = b
            maskGot += 1
            if (maskGot < 4) {
                return true
            }
            phase = 4
            if (payloadLen == 0) {
                return this.finish(c)
            }
            return true
        }
        if (keep && payloadGot < 125) {
            payload[payloadGot] = b
        }
        payloadGot += 1
        if (payloadGot < payloadLen) {
            return true
        }
        return this.finish(c)
    }

    private func beginPayload(c: WsWriter): Bool {
        payloadGot = 0
        maskGot = 0
        // 控制帧载荷 ≤125 且要原样回声（Ping→Pong / Close→Close），故留；其余帧只数长度。
        keep = (opcode == 0x8 || opcode == 0x9) && payloadLen <= 125
        if ((b1 & 0x80) != 0) {
            phase = 3
            return true
        }
        phase = 4
        if (payloadLen == 0) {
            return this.finish(c)
        }
        return true
    }

    // unmasked：客户端帧按 RFC6455 必须带掩码，回声前先解掩码。
    private func unmasked(): Array<Byte> {
        let n = if (payloadGot < 125) { payloadGot } else { 125 }
        var out = Array<Byte>(n, repeat: 0)
        var i: Int64 = 0
        while (i < n) {
            if ((b1 & 0x80) != 0) {
                out[i] = payload[i] ^ mask[i % 4]
            } else {
                out[i] = payload[i]
            }
            i += 1
        }
        return out
    }

    private func finish(c: WsWriter): Bool {
        var keepGoing = true
        if (opcode == 0x9) {
            let _ = c.Message(0xA, this.unmasked())
        } else if (opcode == 0x8) {
            let _ = c.Message(0x8, this.unmasked())
            keepGoing = false
        }
        this.reset()
        return keepGoing
    }
}

// wsWatchDisconnect：WS 分支的取消源。wsUpgrade 接管后本层只写不读，对端 FIN/RST 只能由
// 读侧感知；起一条读腿，读到 EOF/错误/Close 帧即置本请求的取消位。
// 返回**停止标记**：handler 收尾必须先 store(true) 再 Close()——阻塞读不被 Close 唤醒，
// 只靠这条标记才能让读腿在 wsTickMs 内必然退出（否则每次服务端主动收流漏一条协程）。
func wsWatchDisconnect(r: Request, w: WsWriter): AtomicBool {
    let c = w.Conn()
    let stop = AtomicBool(false)
    spawn {
        let p = Array<Byte>(512, repeat: 0)
        let frames = WsClientFrames()
        var alive: Bool = true
        while (alive && !stop.load()) {
            try {
                c.SetReadDeadline(nowMsRoute() + wsTickMs)
            } catch (_: Exception) {
                ()
            }
            let (n, err) = c.Read(p, 0, 512)
            if (n > 0) {
                alive = frames.Feed(p, n, w)
            } else if (err.isSome()) {
                if (!wsIsTimeout(err.getOrThrow())) {
                    alive = false
                }
            } else {
                alive = false
            }
        }
        try {
            c.SetReadDeadline(0) // 不把 250ms 读截止留给后面的读
        } catch (_: Exception) {
            ()
        }
        r.CancelRequest()
    }
    return stop
}

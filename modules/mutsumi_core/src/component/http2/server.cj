package mutsumi_core.component.http2

// HTTP/2 服务端会话（vless/trojan 入站 gRPC(gun) 用）。
// 每条 TLS/h2c 连接一个会话，可承载多个 stream（gun 客户端会复用连接）。
//
// 覆盖：preface 校验、SETTINGS(ACK + INITIAL_WINDOW_SIZE/MAX_FRAME_SIZE)、
//   HEADERS/CONTINUATION（hpack 解码 :path/:method）、响应 HEADERS(:status 200)、
//   DATA 入队 + 连接/流窗口回补、WINDOW_UPDATE、PING(ACK)、RST/GOAWAY、
//   读/写 deadline、stream Close 发 END_STREAM。
// 差异（[-]）：不解析请求其余头、无优先级/推送、不做 HTTP 协议语义
//   （方法/路径匹配交调用方）、无请求体大小限制。

import std.collection.{ArrayList, HashMap}
import std.sync.{ConditionID, MultiConditionMonitor, Mutex}

import mutsumi_base.common.hpack
import mutsumi_base.common.io
import mutsumi_base.common.net

// ServerStream：服务端单个 h2 stream 的双向 net.Conn（状态由会话 mon 守护）。
public class ServerStream <: net.Conn {
    private let sess: H2Server
    private let sid: Int64
    private var chunks = ArrayList<Array<Byte>>()
    private var chunkOff: Int64 = 0
    private var remoteDone = false
    private var sendClosed = false
    private var closed = false
    private var errMsg = ""
    private var sendWindow: Int64 = 65535
    private var readDeadline: Int64 = 0
    private var writeDeadline: Int64 = 0

    init(sess: H2Server, sid: Int64, sendWindow: Int64) {
        this.sess = sess
        this.sid = sid
        this.sendWindow = sendWindow
    }

    func markRemoteDoneLocked(): Unit {
        this.remoteDone = true
        this.sess.mon.notifyAll(this.sess.cid)
    }

    func pushInLocked(data: Array<Byte>): Unit {
        if (data.size == 0) {
            return
        }
        this.chunks.add(data)
        this.sess.mon.notifyAll(this.sess.cid)
    }

    func failLocked(msg: String): Unit {
        if (this.errMsg == "") {
            this.errMsg = msg
        }
        this.remoteDone = true
        this.sess.mon.notifyAll(this.sess.cid)
    }

    func addSendWindowLocked(inc: Int64): Unit {
        this.sendWindow += inc
        this.sess.mon.notifyAll(this.sess.cid)
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        let sess = this.sess
        sess.mon.lock()
        try {
            while (true) {
                if (this.chunks.size > 0) {
                    let head = this.chunks[0]
                    if (this.chunkOff >= head.size) {
                        this.chunks.remove(at: 0)
                        this.chunkOff = 0
                        continue
                    }
                    let avail = head.size - this.chunkOff
                    let n = if (length < avail) { length } else { avail }
                    b[offset..(offset + n)] = head[this.chunkOff..(this.chunkOff + n)]
                    this.chunkOff += n
                    if (this.chunkOff == head.size) {
                        this.chunks.remove(at: 0)
                        this.chunkOff = 0
                    }
                    return (n, None)
                }
                if (this.remoteDone || this.closed) {
                    if (this.errMsg != "") {
                        return (0, Some(Exception(this.errMsg)))
                    }
                    return (0, Some(io.EOFException()))
                }
                if (this.readDeadline > 0 && nowMs() >= this.readDeadline) {
                    return (0, Some(Exception("i/o timeout")))
                }
                var waitMs: Int64 = 1000
                if (this.readDeadline > 0) {
                    let left = this.readDeadline - nowMs()
                    if (left <= 0) {
                        return (0, Some(Exception("i/o timeout")))
                    }
                    if (left < waitMs) {
                        waitMs = left
                    }
                }
                sess.mon.wait(sess.cid, timeout: Duration.millisecond * waitMs)
            }
        } finally {
            sess.mon.unlock()
        }
        return (0, Some(io.EOFException()))
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        let sess = this.sess
        var written: Int64 = 0
        while (written < length) {
            var allow: Int64 = 0
            sess.mon.lock()
            while (true) {
                if (this.sendClosed || this.closed || this.errMsg != "") {
                    let msg = if (this.errMsg != "") { this.errMsg } else { "use of closed network connection" }
                    sess.mon.unlock()
                    return (written, Some(Exception(msg)))
                }
                if (this.sendWindow > 0 && sess.connSendWindow > 0) {
                    var n = length - written
                    if (n > sess.maxFrame) {
                        n = sess.maxFrame
                    }
                    if (n > this.sendWindow) {
                        n = this.sendWindow
                    }
                    if (n > sess.connSendWindow) {
                        n = sess.connSendWindow
                    }
                    if (n <= 0) {
                        sess.mon.unlock()
                        return (written, Some(Exception("h2: invalid window")))
                    }
                    this.sendWindow -= n
                    sess.connSendWindow -= n
                    allow = n
                    sess.mon.unlock()
                    break
                }
                if (this.writeDeadline > 0 && nowMs() >= this.writeDeadline) {
                    sess.mon.unlock()
                    return (written, Some(Exception("i/o timeout")))
                }
                var waitMs: Int64 = 1000
                if (this.writeDeadline > 0) {
                    let left = this.writeDeadline - nowMs()
                    if (left <= 0) {
                        sess.mon.unlock()
                        return (written, Some(Exception("i/o timeout")))
                    }
                    if (left < waitMs) {
                        waitMs = left
                    }
                }
                sess.mon.wait(sess.cid, timeout: Duration.millisecond * waitMs)
            }
            let chunk = Array<Byte>(allow, repeat: 0)
            for (i in 0..allow) {
                chunk[i] = b[offset + written + i]
            }
            let we = sess.sendFrame(h2FrameData, 0, this.sid, chunk)
            if (we.isSome()) {
                sess.mon.lock()
                this.failLocked("h2: ${we.getOrThrow().message}")
                sess.mon.unlock()
                return (written, we)
            }
            written += allow
        }
        return (written, None)
    }

    // SendStatus：发送响应头（CONNECT/自定义协议用，非 gRPC 自动响应模式）。
    public func SendStatus(code: Int64): Unit {
        let hdr = hpackEncode([(":status", code.toString())])
        let e = this.sess.sendFrame(h2FrameHeaders, h2FlagEndHeaders, this.sid, hdr)
        if (e.isSome()) {
            this.sess.mon.lock()
            this.failLocked("h2: write status failed")
            this.sess.mon.unlock()
        }
    }

    public func Finish(): Unit {
        let sess = this.sess
        sess.mon.lock()
        if (this.sendClosed || this.closed) {
            sess.mon.unlock()
            return
        }
        this.sendClosed = true
        sess.mon.unlock()
        let _ = sess.sendFrame(h2FrameData, h2FlagEndStream, this.sid, Array<Byte>(0, repeat: 0))
    }

    public func Close(): Unit {
        this.Finish()
        let sess = this.sess
        sess.mon.lock()
        if (this.closed) {
            sess.mon.unlock()
            return
        }
        this.closed = true
        if (this.errMsg == "" && !this.remoteDone) {
            this.errMsg = "use of closed network connection"
        }
        sess.mon.notifyAll(sess.cid)
        sess.mon.unlock()
    }

    public func LocalAddr(): net.Addr {
        return this.sess.conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.sess.conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.sess.mon.lock()
        this.readDeadline = t
        this.writeDeadline = t
        this.sess.mon.notifyAll(this.sess.cid)
        this.sess.mon.unlock()
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.sess.mon.lock()
        this.readDeadline = t
        this.sess.mon.notifyAll(this.sess.cid)
        this.sess.mon.unlock()
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.sess.mon.lock()
        this.writeDeadline = t
        this.sess.mon.notifyAll(this.sess.cid)
        this.sess.mon.unlock()
    }
}

class H2PathCapture {
    var path: String = ""
    var method: String = ""
}

// H2Server：单连接 HTTP/2 服务端会话。
public class H2RequestInfo {
    public var method: String = ""
    public var authority: String = ""
    public var path: String = ""
    public var authorization: String = ""
    public var userAgent: String = ""

    public init() {
    }
}

public class H2Server {
    let conn: net.Conn
    let writeMux = Mutex()
    let mon = MultiConditionMonitor()
    let cid: ConditionID
    let streams = HashMap<Int64, ServerStream>()
    let headerBlocks = HashMap<Int64, ArrayList<Byte>>()
    let onStream: (String, net.Conn) -> Unit
    let autoRespond: Bool
    let onStreamEx: Option<(H2RequestInfo, net.Conn) -> Unit>
    // 连接级 HPACK 解码器（动态表跨流共享；Go h2 客户端用增量索引复用头）
    let decoder: hpack.Decoder
    var connSendWindow: Int64 = 65535
    var initialSendWindow: Int64 = 65535
    var maxFrame: Int64 = 16384
    var closed = false

    init(conn: net.Conn, onStream: (String, net.Conn) -> Unit,
        autoRespond!: Bool = true,
        onStreamEx!: Option<(H2RequestInfo, net.Conn) -> Unit> = None) {
        this.conn = conn
        this.onStream = onStream
        this.autoRespond = autoRespond
        this.onStreamEx = onStreamEx
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
        this.decoder = hpack.Decoder(4096, { hf =>
            let _ = hf
        })
    }

    func sendFrame(typ: Int64, flags: Int64, sid: Int64, payload: Array<Byte>): Option<Exception> {
        this.writeMux.lock()
        try {
            return writeFrame(this.conn, typ, flags, sid, payload)
        } finally {
            this.writeMux.unlock()
        }
    }

    func start(): Unit {
        let se = this.sendFrame(h2FrameSettings, 0, 0, Array<Byte>(0, repeat: 0))
        if (se.isSome()) {
            return
        }
        spawn {
            this.recvLoop()
        }
    }

    func applyClientSettings(payload: Array<Byte>): Unit {
        var i: Int64 = 0
        while (i + 6 <= payload.size) {
            let id = Int64(payload[i]) << 8 | Int64(payload[i + 1])
            let val = Int64(UInt32(payload[i + 2]) << 24 | UInt32(payload[i + 3]) << 16 |
                UInt32(payload[i + 4]) << 8 | UInt32(payload[i + 5]))
            if (id == 0x4) {
                this.mon.lock()
                let delta = val - this.initialSendWindow
                this.initialSendWindow = val
                for (sid in this.streams.keys()) {
                    this.streams.get(sid).getOrThrow().addSendWindowLocked(delta)
                }
                this.mon.notifyAll(this.cid)
                this.mon.unlock()
            } else if (id == 0x5) {
                if (val >= 16384 && val <= 16777215) {
                    this.mon.lock()
                    this.maxFrame = val
                    this.mon.unlock()
                }
            }
            i += 6
        }
    }

    func onHeadersEnd(sid: Int64, flags: Int64): Unit {
        var block = ArrayList<Byte>()
        this.mon.lock()
        if (let Some(bb) <- this.headerBlocks.get(sid)) {
            block = bb
            this.headerBlocks.remove(sid)
        }
        this.mon.unlock()
        let cap = H2PathCapture()
        let info = H2RequestInfo()
        this.decoder.SetEmitFunc({ hf =>
            if (hf.name == ":path") {
                cap.path = hf.value
                info.path = hf.value
            } else if (hf.name == ":method") {
                cap.method = hf.value
                info.method = hf.value
            } else if (hf.name == ":authority") {
                info.authority = hf.value
            } else if (hf.name == "proxy-authorization") {
                info.authorization = hf.value
            } else if (hf.name == "user-agent") {
                info.userAgent = hf.value
            }
        })
        let de = this.decoder.Write(block.toArray())
        if (de.isSome()) {
            let _ = this.sendFrame(h2FrameRstStream, 0, sid, Array<Byte>(4, repeat: 0))
            return
        }
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return
        }
        let st = ServerStream(this, sid, this.initialSendWindow)
        this.streams.add(sid, st)
        if ((flags & h2FlagEndStream) != 0) {
            st.markRemoteDoneLocked()
        }
        this.mon.unlock()
        if (this.autoRespond) {
            // 响应头（gRPC 语义）
            let respHdr = hpackEncode([(":status", "200"), ("content-type", "application/grpc")])
            let he = this.sendFrame(h2FrameHeaders, h2FlagEndHeaders, sid, respHdr)
            if (he.isSome()) {
                this.mon.lock()
                st.failLocked("h2: write response headers failed")
                this.mon.unlock()
                return
            }
        }
        let path = cap.path
        match (this.onStreamEx) {
            case Some(handler) =>
                spawn {
                    handler(info, st)
                }
            case None =>
                spawn {
                    this.onStream(path, st)
                }
        }
    }

    func recvLoop(): Unit {
        try {
            while (true) {
                this.mon.lock()
                let dead = this.closed
                this.mon.unlock()
                if (dead) {
                    return
                }
                let (fOpt, fe) = readFrame(this.conn)
                if (fe.isSome()) {
                    break
                }
                let f = fOpt.getOrThrow()
                if (f.typ == h2FrameSettings) {
                    if ((f.flags & h2FlagAck) == 0) {
                        this.applyClientSettings(f.payload)
                        let _ = this.sendFrame(h2FrameSettings, h2FlagAck, 0, Array<Byte>(0, repeat: 0))
                    }
                } else if (f.typ == h2FramePing) {
                    if ((f.flags & h2FlagAck) == 0) {
                        let _ = this.sendFrame(h2FramePing, h2FlagAck, 0, f.payload)
                    }
                } else if (f.typ == h2FrameHeaders || f.typ == h2FrameContinuation) {
                    this.mon.lock()
                    var blk: ArrayList<Byte>
                    if (f.typ == h2FrameHeaders || !this.headerBlocks.contains(f.streamId)) {
                        blk = ArrayList<Byte>()
                    } else {
                        blk = this.headerBlocks.get(f.streamId).getOrThrow()
                    }
                    for (b in f.payload) {
                        blk.add(b)
                    }
                    this.headerBlocks.add(f.streamId, blk)
                    this.mon.unlock()
                    if ((f.flags & h2FlagEndHeaders) != 0) {
                        this.onHeadersEnd(f.streamId, f.flags)
                    }
                } else if (f.typ == h2FrameData) {
                    this.mon.lock()
                    let stOpt = this.streams.get(f.streamId)
                    if (let Some(st) <- stOpt) {
                        st.pushInLocked(f.payload)
                        if ((f.flags & h2FlagEndStream) != 0) {
                            st.markRemoteDoneLocked()
                        }
                    }
                    this.mon.unlock()
                    if (f.payload.size > 0) {
                        let inc = Array<Byte>(4, repeat: 0)
                        let n = UInt32(f.payload.size)
                        inc[0] = UInt8((n >> 24) & 0x7f)
                        inc[1] = UInt8((n >> 16) & 0xff)
                        inc[2] = UInt8((n >> 8) & 0xff)
                        inc[3] = UInt8(n & 0xff)
                        let _ = this.sendFrame(h2FrameWindowUpdate, 0, 0, inc)
                        let _ = this.sendFrame(h2FrameWindowUpdate, 0, f.streamId, inc)
                    }
                } else if (f.typ == h2FrameWindowUpdate) {
                    if (f.payload.size >= 4) {
                        let inc = (Int64(f.payload[0]) & 0x7f) << 24 |
                            Int64(f.payload[1]) << 16 | Int64(f.payload[2]) << 8 |
                            Int64(f.payload[3])
                        if (inc > 0) {
                            this.mon.lock()
                            if (f.streamId == 0) {
                                this.connSendWindow += inc
                                this.mon.notifyAll(this.cid)
                            } else if (let Some(st) <- this.streams.get(f.streamId)) {
                                st.addSendWindowLocked(inc)
                            }
                            this.mon.unlock()
                        }
                    }
                } else if (f.typ == h2FrameRstStream) {
                    this.mon.lock()
                    if (let Some(st) <- this.streams.get(f.streamId)) {
                        st.failLocked("h2: stream reset by peer")
                    }
                    this.mon.unlock()
                } else if (f.typ == h2FrameGoAway) {
                    break
                }
            }
        } catch (_: Exception) {
            ()
        }
        this.mon.lock()
        this.closed = true
        for (sid in this.streams.keys()) {
            this.streams.get(sid).getOrThrow().failLocked("h2: session closed")
        }
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        try {
            this.conn.Close()
        } catch (_: Exception) {
        }
    }

    public func Close(): Unit {
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return
        }
        this.closed = true
        for (sid in this.streams.keys()) {
            this.streams.get(sid).getOrThrow().failLocked("h2: session closed")
        }
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        try {
            this.conn.Close()
        } catch (_: Exception) {
        }
    }
}

// NewH2Server：校验客户端 preface 后启动服务端会话（失败时关闭 conn）。
public func NewH2Server(conn: net.Conn, onStream: (String, net.Conn) -> Unit): (Option<H2Server>, Option<Exception>) {
    let preface = Array<Byte>(24, repeat: 0)
    let (_, pe) = io.ReadFull(conn, preface, 0, 24)
    if (pe.isSome()) {
        try {
            conn.Close()
        } catch (_: Exception) {
        }
        return (None, pe)
    }
    let magic = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toArray()
    for (i in 0..magic.size) {
        if (preface[i] != magic[i]) {
            try {
                conn.Close()
            } catch (_: Exception) {
            }
            return (None, Some(Exception("h2: invalid connection preface")))
        }
    }
    let s = H2Server(conn, onStream)
    s.start()
    return (Some(s), None)
}
// NewH2ServerEx：带请求头回调的 H2 服务端（不做 gRPC 自动 200 响应）。
public func NewH2ServerEx(conn: net.Conn,
    onStreamEx: (H2RequestInfo, net.Conn) -> Unit): (Option<H2Server>, Option<Exception>) {
    let preface = Array<Byte>(24, repeat: 0)
    let (_, pe) = io.ReadFull(conn, preface, 0, 24)
    if (pe.isSome()) {
        try { conn.Close() } catch (_: Exception) {}
        return (None, pe)
    }
    let magic = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toArray()
    for (i in 0..magic.size) {
        if (preface[i] != magic[i]) {
            try { conn.Close() } catch (_: Exception) {}
            return (None, Some(Exception("h2: invalid connection preface")))
        }
    }
    let s = H2Server(conn, { _p: String, _c: net.Conn => () },
        autoRespond: false, onStreamEx: Some(onStreamEx))
    s.start()
    return (Some(s), None)
}

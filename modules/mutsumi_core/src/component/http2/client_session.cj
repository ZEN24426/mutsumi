package mutsumi_core.component.http2

// HTTP/2 多流客户端会话（gun 连接池 / 后续 h2 多路复用）。
// 与 h2.cj 的 H2Client（DoH 请求-响应聚合）和 stream.cj 的 StreamConn
// （单流连接）分离：单条 TCP/TLS 连接上开任意多条双向流（奇数 sid）。
//
// 覆盖：preface/SETTINGS(ACK + INITIAL_WINDOW_SIZE/MAX_FRAME_SIZE)、
//   请求 HEADERS（无 END_STREAM）、响应 HEADERS/CONTINUATION（仅取 END_STREAM）、
//   DATA 入队 + 窗口回补、WINDOW_UPDATE、PING(ACK)、RST/GOAWAY、读/写 deadline、
//   流 Close 发 END_STREAM 并注销（会话保留给后续流）。
// 差异（[-]）：不解析响应头、无优先级/推送、GOAWAY 即整体关闭会话。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.sync.{ConditionID, MultiConditionMonitor, Mutex}

import mutsumi_base.common.hpack
import mutsumi_base.common.io
import mutsumi_base.common.net

class H2StatusCapture2 {
    var value: Option<Int64> = None
}

public class ClientStream <: net.Conn {
    private let sess: H2Session
    private let sid: Int64
    private var chunks = ArrayList<Array<Byte>>()
    private var chunkOff: Int64 = 0
    private var remoteDone = false
    private var sendClosed = false
    private var closed = false
    private var errMsg = ""
    private var sendWindow: Int64
    private var readDeadline: Int64 = 0
    private var writeDeadline: Int64 = 0
    var status: Option<Int64> = None
    var headersDone: Bool = false

    init(sess: H2Session, sid: Int64, sendWindow: Int64) {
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

    func setStatusLocked(v: Option<Int64>): Unit {
        this.status = v
        this.headersDone = true
        this.sess.mon.notifyAll(this.sess.cid)
    }

    // WaitStatus：等待响应 HEADERS（TrustTunnel CONNECT 需 200）。
    public func WaitStatus(timeoutMs: Int64): Option<Int64> {
        let sess = this.sess
        let end = nowMs() + timeoutMs
        sess.mon.lock()
        try {
            while (!this.headersDone) {
                if (this.remoteDone) {
                    return None
                }
                let left = end - nowMs()
                if (left <= 0) {
                    return None
                }
                let waitMs = if (left < 100) { left } else { 100 }
                sess.mon.wait(sess.cid, timeout: Duration.millisecond * waitMs)
            }
            return this.status
        } finally {
            sess.mon.unlock()
        }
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
        sess.streams.remove(this.sid)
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

// H2Session：单连接多流客户端会话（gun 连接池的传输层）。
public class H2Session {
    let conn: net.Conn
    let writeMux = Mutex()
    let mon = MultiConditionMonitor()
    let cid: ConditionID
    let streams = HashMap<Int64, ClientStream>()
    // 响应头 CONTINUATION 聚合 + 连接级 HPACK 解码器（解析 :status）
    let headerBlocks = HashMap<Int64, ArrayList<Byte>>()
    let decoder: hpack.Decoder
    var connSendWindow: Int64 = 65535
    var initialSendWindow: Int64 = 65535
    var maxFrame: Int64 = 16384
    var closed = false
    var nextId: Int64 = 1

    init(conn: net.Conn) {
        this.decoder = hpack.Decoder(4096, { hf =>
            let _ = hf
        })
        this.conn = conn
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    func sendFrame(typ: Int64, flags: Int64, sid: Int64, payload: Array<Byte>): Option<Exception> {
        this.writeMux.lock()
        try {
            return writeFrame(this.conn, typ, flags, sid, payload)
        } finally {
            this.writeMux.unlock()
        }
    }

    public func IsClosed(): Bool {
        this.mon.lock()
        let c = this.closed
        this.mon.unlock()
        return c
    }

    func applyServerSettings(payload: Array<Byte>): Unit {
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

    public func StartPing(intervalMs: Int64): Unit {
        if (intervalMs <= 0) {
            return
        }
        spawn {
            while (true) {
                sleep(Duration.millisecond * intervalMs)
                if (this.IsClosed()) {
                    return
                }
                let _ = this.sendFrame(h2FramePing, 0, 0, Array<Byte>(8, repeat: 0))
            }
        }
    }

    // OpenStream：开一条双向流并发送请求头（method/path/content-type/UA）。
    public func OpenStream(authority: String, path: String, method: String,
        contentType: String, userAgent: String): (Option<ClientStream>, Option<Exception>) {
        return OpenStreamExtra(authority, path, method, contentType, userAgent,
            ArrayList<(String, String)>())
    }

    // OpenStreamExtra：额外请求头（TrustTunnel CONNECT 的 Proxy-Authorization 等）。
    public func OpenStreamExtra(authority: String, path: String, method: String,
        contentType: String, userAgent: String,
        extra: ArrayList<(String, String)>): (Option<ClientStream>, Option<Exception>) {
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return (None, Some(Exception("h2: session closed")))
        }
        let sid = this.nextId
        this.nextId += 2
        let st = ClientStream(this, sid, this.initialSendWindow)
        this.streams.add(sid, st)
        this.mon.unlock()

        let hs = ArrayList<(String, String)>()
        hs.add((":method", method))
        if (method == "CONNECT") {
            // RFC 7540：CONNECT 仅 :method + :authority；额外头（认证/UA）可选
            hs.add((":authority", authority))
            for ((k, v) in extra) {
                hs.add((k, v))
            }
        } else {
            hs.add((":scheme", "https"))
            hs.add((":authority", authority))
            hs.add((":path", path))
            if (contentType != "") {
                hs.add(("content-type", contentType))
            }
            if (userAgent != "") {
                hs.add(("user-agent", userAgent))
            }
            hs.add(("accept-encoding", "identity"))
            for ((k, v) in extra) {
                hs.add((k, v))
            }
        }
        let headers = hpackEncode(hs.toArray())
        let he = this.sendFrame(h2FrameHeaders, h2FlagEndHeaders, sid, headers)
        if (he.isSome()) {
            this.mon.lock()
            this.streams.remove(sid)
            this.mon.unlock()
            return (None, he)
        }
        return (Some(st), None)
    }

    func recvLoop(): Unit {
        try {
            while (true) {
                if (this.IsClosed()) {
                    return
                }
                let (fOpt, fe) = readFrame(this.conn)
                if (fe.isSome()) {
                    break
                }
                let f = fOpt.getOrThrow()
                if (f.typ == h2FrameSettings) {
                    if ((f.flags & h2FlagAck) == 0) {
                        this.applyServerSettings(f.payload)
                        let _ = this.sendFrame(h2FrameSettings, h2FlagAck, 0, Array<Byte>(0, repeat: 0))
                    }
                } else if (f.typ == h2FramePing) {
                    if ((f.flags & h2FlagAck) == 0) {
                        let _ = this.sendFrame(h2FramePing, h2FlagAck, 0, f.payload)
                    }
                } else if (f.typ == h2FrameHeaders || f.typ == h2FrameContinuation) {
                    var block: ArrayList<Byte>
                    this.mon.lock()
                    if (f.typ == h2FrameHeaders || !this.headerBlocks.contains(f.streamId)) {
                        block = ArrayList<Byte>()
                    } else {
                        block = this.headerBlocks.get(f.streamId).getOrThrow()
                    }
                    for (b in f.payload) {
                        block.add(b)
                    }
                    this.headerBlocks.add(f.streamId, block)
                    let endHeaders = (f.flags & h2FlagEndHeaders) != 0
                    if (endHeaders) {
                        this.headerBlocks.remove(f.streamId)
                    }
                    let endStream = (f.flags & h2FlagEndStream) != 0
                    this.mon.unlock()
                    if (endHeaders) {
                        let cap = H2StatusCapture2()
                        this.decoder.SetEmitFunc({ hf =>
                            if (hf.name == ":status") {
                                let v = try {
                                    Int64.parse(hf.value)
                                } catch (_: Exception) {
                                    -1
                                }
                                cap.value = Some(v)
                            }
                        })
                        let de = this.decoder.Write(block.toArray())
                        this.mon.lock()
                        if (let Some(st) <- this.streams.get(f.streamId)) {
                            if (de.isSome()) {
                                st.failLocked(de.getOrThrow().message)
                            } else {
                                st.setStatusLocked(cap.value)
                            }
                            if (endStream) {
                                st.markRemoteDoneLocked()
                            }
                        }
                        this.mon.unlock()
                    } else if (endStream) {
                        this.mon.lock()
                        if (let Some(st) <- this.streams.get(f.streamId)) {
                            st.markRemoteDoneLocked()
                        }
                        this.mon.unlock()
                    }
                } else if (f.typ == h2FrameData) {
                    this.mon.lock()
                    if (let Some(st) <- this.streams.get(f.streamId)) {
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
        this.Close()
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
        this.streams.clear()
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        try {
            this.conn.Close()
        } catch (_: Exception) {
        }
    }
}

// OpenSession：写 preface + SETTINGS 后启动客户端会话。
public func OpenSession(conn: net.Conn): (Option<H2Session>, Option<Exception>) {
    let preface = Array<Byte>(24, repeat: 0)
    let pb = "PRI * HTTP/2.0".toArray()
    for (i in 0..pb.size) {
        preface[i] = pb[i]
    }
    preface[14] = 0x0D
    preface[15] = 0x0A
    preface[16] = 0x0D
    preface[17] = 0x0A
    preface[18] = 0x53
    preface[19] = 0x4D
    preface[20] = 0x0D
    preface[21] = 0x0A
    preface[22] = 0x0D
    preface[23] = 0x0A
    let pe = writeAll2(conn, preface)
    if (pe.isSome()) {
        return (None, pe)
    }
    let s = H2Session(conn)
    let se = s.sendFrame(h2FrameSettings, 0, 0, Array<Byte>(0, repeat: 0))
    if (se.isSome()) {
        try {
            conn.Close()
        } catch (_: Exception) {
        }
        return (None, se)
    }
    spawn {
        s.recvLoop()
    }
    return (Some(s), None)
}
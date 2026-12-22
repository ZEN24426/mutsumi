package mutsumi_core.component.http2

// 单流双向 HTTP/2 连接（v2ray h2 transport / gRPC(gun) transport 用）。
// 与 h2.cj 的 H2Client（DoH 多请求会话）分离：本类固定一个 stream，
// 请求 HEADERS 不带 END_STREAM，DATA 双向流动，Write 遵守发送窗口。
//
// 覆盖：preface/SETTINGS(ACK+INITIAL_WINDOW_SIZE/MAX_FRAME_SIZE)、
//   HEADERS(END_STREAM 仅作远端 EOF 标记)、DATA 入队 + 连接/流窗口回补、
//   WINDOW_UPDATE、PING(ACK)、RST/GOAWAY、读/写 deadline、Finish 半关闭。
// 差异（[-]）：不解析响应头（h2/gun 传输不消费）、无优先级/推送、
//   无连接复用（每个传输连接独立一条 h2 会话）。

import std.collection.ArrayList
import std.sync.{ConditionID, MultiConditionMonitor, Mutex}

import mutsumi_base.common.io
import mutsumi_base.common.net

public class StreamConn <: net.Conn {
    private let conn: net.Conn
    private let sid: Int64
    private let writeMux = Mutex()
    private let mon = MultiConditionMonitor()
    private let cid: ConditionID
    private var chunks = ArrayList<Array<Byte>>()
    private var chunkOff: Int64 = 0
    private var remoteDone = false
    private var sendClosed = false
    private var closed = false
    private var errMsg = ""
    // 发送窗口：连接级 + 流级（对端 SETTINGS/WINDOW_UPDATE 维护）
    private var sendWindow: Int64 = 65535
    private var connSendWindow: Int64 = 65535
    private var initialWindow: Int64 = 65535
    private var maxFrame: Int64 = 16384
    private var readDeadline: Int64 = 0
    private var writeDeadline: Int64 = 0

    init(conn: net.Conn, sid: Int64) {
        this.conn = conn
        this.sid = sid
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    func handshake(authority: String, path: String, method: String,
        contentType: String, userAgent: String): Option<Exception> {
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
            return pe
        }
        let se = writeFrame(conn, h2FrameSettings, 0, 0, Array<Byte>(0, repeat: 0))
        if (se.isSome()) {
            return se
        }
        let hs = ArrayList<(String, String)>()
        hs.add((":method", method))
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
        let headers = hpackEncode(hs.toArray())
        return writeFrame(conn, h2FrameHeaders, h2FlagEndHeaders, sid, headers)
    }

    // ===== 发送窗口 =====

    func reserveWindow(maxN: Int64): (Int64, Option<Exception>) {
        this.mon.lock()
        try {
            while (true) {
                if (this.sendClosed || this.closed || this.errMsg != "") {
                    return (0, Some(closedError(this.errMsg)))
                }
                if (this.sendWindow > 0 && this.connSendWindow > 0) {
                    var n = maxN
                    if (n > this.maxFrame) {
                        n = this.maxFrame
                    }
                    if (n > this.sendWindow) {
                        n = this.sendWindow
                    }
                    if (n > this.connSendWindow) {
                        n = this.connSendWindow
                    }
                    if (n <= 0) {
                        return (0, Some(Exception("h2: invalid window")))
                    }
                    this.sendWindow -= n
                    this.connSendWindow -= n
                    return (n, None)
                }
                if (this.writeDeadline > 0 && nowMs() >= this.writeDeadline) {
                    return (0, Some(Exception("i/o timeout")))
                }
                var waitMs: Int64 = 1000
                if (this.writeDeadline > 0) {
                    let left = this.writeDeadline - nowMs()
                    if (left <= 0) {
                        return (0, Some(Exception("i/o timeout")))
                    }
                    if (left < waitMs) {
                        waitMs = left
                    }
                }
                this.mon.wait(this.cid, timeout: Duration.millisecond * waitMs)
            }
        } finally {
            this.mon.unlock()
        }
        return (0, Some(Exception("h2: unreachable")))
    }

    // ===== 内部状态 =====

    func fail(msg: String): Unit {
        this.mon.lock()
        if (this.errMsg == "") {
            this.errMsg = msg
        }
        this.remoteDone = true
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }

    func pushIn(data: Array<Byte>): Unit {
        if (data.size == 0) {
            return
        }
        this.mon.lock()
        this.chunks.add(data)
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }

    func markRemoteDone(): Unit {
        this.mon.lock()
        this.remoteDone = true
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }

    func applySettings(payload: Array<Byte>): Unit {
        var i: Int64 = 0
        while (i + 6 <= payload.size) {
            let id = Int64(payload[i]) << 8 | Int64(payload[i + 1])
            let val = Int64(UInt32(payload[i + 2]) << 24 | UInt32(payload[i + 3]) << 16 |
                UInt32(payload[i + 4]) << 8 | UInt32(payload[i + 5]))
            if (id == 0x4) {
                this.mon.lock()
                let delta = val - this.initialWindow
                this.initialWindow = val
                this.sendWindow += delta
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

    func addWindow(streamSid: Int64, inc: Int64): Unit {
        this.mon.lock()
        if (streamSid == 0) {
            this.connSendWindow += inc
        } else if (streamSid == this.sid) {
            this.sendWindow += inc
        }
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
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
                    this.fail("h2: ${fe.getOrThrow().message}")
                    break
                }
                let f = fOpt.getOrThrow()
                if (f.typ == h2FrameSettings) {
                    if ((f.flags & h2FlagAck) == 0) {
                        this.applySettings(f.payload)
                        this.writeMux.lock()
                        let _ = writeFrame(this.conn, h2FrameSettings, h2FlagAck, 0,
                            Array<Byte>(0, repeat: 0))
                        this.writeMux.unlock()
                    }
                } else if (f.typ == h2FramePing) {
                    if ((f.flags & h2FlagAck) == 0) {
                        this.writeMux.lock()
                        let _ = writeFrame(this.conn, h2FramePing, h2FlagAck, 0, f.payload)
                        this.writeMux.unlock()
                    }
                } else if (f.typ == h2FrameWindowUpdate) {
                    if (f.payload.size >= 4) {
                        let inc = (Int64(f.payload[0]) & 0x7f) << 24 |
                            Int64(f.payload[1]) << 16 | Int64(f.payload[2]) << 8 |
                            Int64(f.payload[3])
                        if (inc > 0) {
                            this.addWindow(f.streamId, inc)
                        }
                    }
                } else if (f.typ == h2FrameHeaders || f.typ == h2FrameContinuation) {
                    if (f.streamId == this.sid && (f.flags & h2FlagEndStream) != 0) {
                        this.markRemoteDone()
                    }
                } else if (f.typ == h2FrameData) {
                    if (f.streamId == this.sid) {
                        this.pushIn(f.payload)
                        if ((f.flags & h2FlagEndStream) != 0) {
                            this.markRemoteDone()
                        }
                    }
                    if (f.payload.size > 0) {
                        let inc = Array<Byte>(4, repeat: 0)
                        let n = UInt32(f.payload.size)
                        inc[0] = UInt8((n >> 24) & 0x7f)
                        inc[1] = UInt8((n >> 16) & 0xff)
                        inc[2] = UInt8((n >> 8) & 0xff)
                        inc[3] = UInt8(n & 0xff)
                        this.writeMux.lock()
                        let _ = writeFrame(this.conn, h2FrameWindowUpdate, 0, 0, inc)
                        let _ = writeFrame(this.conn, h2FrameWindowUpdate, 0, f.streamId, inc)
                        this.writeMux.unlock()
                    }
                } else if (f.typ == h2FrameRstStream) {
                    if (f.streamId == this.sid) {
                        this.fail("h2: stream reset by peer")
                        break
                    }
                } else if (f.typ == h2FrameGoAway) {
                    this.markRemoteDone()
                    break
                }
            }
        } catch (e: Exception) {
            this.fail("h2: ${e.message}")
        }
        try {
            this.conn.Close()
        } catch (_: Exception) {
        }
    }

    // ===== net.Conn =====

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        this.mon.lock()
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
                this.mon.wait(this.cid, timeout: Duration.millisecond * waitMs)
            }
        } finally {
            this.mon.unlock()
        }
        return (0, Some(io.EOFException()))
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        var written: Int64 = 0
        while (written < length) {
            let (allow, werr) = this.reserveWindow(length - written)
            if (werr.isSome()) {
                return (written, werr)
            }
            let chunk = Array<Byte>(allow, repeat: 0)
            for (i in 0..allow) {
                chunk[i] = b[offset + written + i]
            }
            this.writeMux.lock()
            let we = writeFrame(this.conn, h2FrameData, 0, this.sid, chunk)
            this.writeMux.unlock()
            if (we.isSome()) {
                this.fail("h2: ${we.getOrThrow().message}")
                return (written, we)
            }
            written += allow
        }
        return (written, None)
    }

    // StartPing：按间隔发送 h2 PING（对端应回 ACK；用于 gun ping-interval 保活）。
    public func StartPing(intervalMs: Int64): Unit {
        if (intervalMs <= 0) {
            return
        }
        spawn {
            while (true) {
                sleep(Duration.millisecond * intervalMs)
                this.mon.lock()
                let dead = this.closed || this.sendClosed
                this.mon.unlock()
                if (dead) {
                    return
                }
                this.writeMux.lock()
                let _ = writeFrame(this.conn, h2FramePing, 0, 0, Array<Byte>(8, repeat: 0))
                this.writeMux.unlock()
            }
        }
    }

    // Finish 发送 END_STREAM（半关闭发送侧），之后仍可读。
    public func Finish(): Unit {
        this.mon.lock()
        if (this.sendClosed || this.closed) {
            this.mon.unlock()
            return
        }
        this.sendClosed = true
        this.mon.unlock()
        this.writeMux.lock()
        let _ = writeFrame(this.conn, h2FrameData, h2FlagEndStream, this.sid,
            Array<Byte>(0, repeat: 0))
        this.writeMux.unlock()
    }

    public func Close(): Unit {
        this.Finish()
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return
        }
        this.closed = true
        if (this.errMsg == "" && !this.remoteDone) {
            this.errMsg = "use of closed network connection"
        }
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        try {
            this.conn.Close()
        } catch (_: Exception) {
        }
    }

    public func IsClosed(): Bool {
        this.mon.lock()
        let c = this.closed
        this.mon.unlock()
        return c
    }

    public func LocalAddr(): net.Addr {
        return this.conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.mon.lock()
        this.readDeadline = t
        this.writeDeadline = t
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.mon.lock()
        this.readDeadline = t
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.mon.lock()
        this.writeDeadline = t
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }
}

func closedError(msg: String): Exception {
    if (msg != "") {
        return Exception(msg)
    }
    return net.ErrClosedException()
}

// OpenStream：在已建立（TLS/h2c）连接上开一个双向流并返回。
// method=POST+content-type 走 gRPC(gun)；method=PUT 走 v2ray h2。
public func OpenStream(conn: net.Conn, authority: String, path: String, method: String,
    contentType: String, userAgent: String): (Option<StreamConn>, Option<Exception>) {
    let sid: Int64 = 1
    let sc = StreamConn(conn, sid)
    let he = sc.handshake(authority, path, method, contentType, userAgent)
    if (he.isSome()) {
        try {
            conn.Close()
        } catch (_: Exception) {
        }
        return (None, he)
    }
    spawn {
        sc.recvLoop()
    }
    return (Some(sc), None)
}
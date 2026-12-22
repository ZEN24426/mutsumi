package mutsumi_proto.transport.smux

// hashicorp/yamux 子集（sing-mux protocol=1；默认 12B 头、256KB 窗口）。
// 帧头（大端）：[ver 0][type][flags BE16][sid BE32][length BE32]
//   type: 0 Data / 1 WindowUpdate / 2 Ping / 3 GoAway
//   flags: 1 SYN / 2 ACK / 4 FIN / 8 RST
// 建流：WindowUpdate(SYN, len=初始窗口) → 对端回 WindowUpdate(ACK, len=窗口)；
//   Data 帧携带载荷；消费后回 WindowUpdate(增量) 回补窗口。
// 差异：无 keepalive 主动 ping、无 RTT 窗口自适应、无 GoAway 重连。

import std.collection.{ArrayList, HashMap}
import std.sync.{ConditionID, MultiConditionMonitor, Mutex}
import std.time.DateTime

import mutsumi_base.common.io
import mutsumi_base.common.net

let ymData: Byte = 0
let ymWindowUpdate: Byte = 1
let ymPing: Byte = 2
let ymGoAway: Byte = 3
let ymFlagSYN: UInt16 = 1
let ymFlagACK: UInt16 = 2
let ymFlagFIN: UInt16 = 4
let ymFlagRST: UInt16 = 8
let ymInitialWindow: Int64 = 262144
let ymMaxChunk: Int64 = 32768

func ymNowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func writeYamuxFrame(conn: net.Conn, wmux: Mutex, typ: Byte, flags: UInt16,
    sid: UInt32, length: UInt32, payload: Array<Byte>): Option<Exception> {
    let out = Array<Byte>(12 + payload.size, repeat: 0)
    out[0] = 0
    out[1] = typ
    out[2] = UInt8((flags >> 8) & 0xff)
    out[3] = UInt8(flags & 0xff)
    out[4] = UInt8((sid >> 24) & 0xff)
    out[5] = UInt8((sid >> 16) & 0xff)
    out[6] = UInt8((sid >> 8) & 0xff)
    out[7] = UInt8(sid & 0xff)
    out[8] = UInt8((length >> 24) & 0xff)
    out[9] = UInt8((length >> 16) & 0xff)
    out[10] = UInt8((length >> 8) & 0xff)
    out[11] = UInt8(length & 0xff)
    for (i in 0..payload.size) {
        out[12 + i] = payload[i]
    }
    wmux.lock()
    try {
        return writeAll(conn, out)
    } finally {
        wmux.unlock()
    }
}

func readYamuxFrame(conn: net.Conn): (Byte, UInt16, UInt32, UInt32, Array<Byte>, Option<Exception>) {
    let head = Array<Byte>(12, repeat: 0)
    let (_, he) = io.ReadFull(conn, head, 0, 12)
    if (he.isSome()) {
        return (0, 0, 0, 0, Array<Byte>(0, repeat: 0), he)
    }
    if (head[0] != 0) {
        return (0, 0, 0, 0, Array<Byte>(0, repeat: 0), Some(Exception("yamux: bad version ${head[0]}")))
    }
    let typ = head[1]
    let flags = UInt16(head[2]) << 8 | UInt16(head[3])
    let sid = UInt32(head[4]) << 24 | UInt32(head[5]) << 16 | UInt32(head[6]) << 8 |
        UInt32(head[7])
    let length = UInt32(head[8]) << 24 | UInt32(head[9]) << 16 | UInt32(head[10]) << 8 |
        UInt32(head[11])
    var payload: Array<Byte> = Array<Byte>(0, repeat: 0)
    if (typ == ymData && length > 0) {
        payload = Array<Byte>(Int64(length), repeat: 0)
        let (_, pe) = io.ReadFull(conn, payload, 0, Int64(length))
        if (pe.isSome()) {
            return (typ, flags, sid, length, payload, pe)
        }
    }
    return (typ, flags, sid, length, payload, None)
}

public class YamuxSession {
    let conn: net.Conn
    let writeMux: Mutex
    let mon: MultiConditionMonitor
    let cid: ConditionID
    let streams: HashMap<UInt32, YamuxStream> = HashMap<UInt32, YamuxStream>()
    let acceptQueue: ArrayList<YamuxStream> = ArrayList<YamuxStream>()
    let isServer: Bool
    var closed = false
    var nextSid: UInt32
    var pingId: UInt32 = 1

    init(conn: net.Conn, isServer: Bool) {
        this.conn = conn
        this.isServer = isServer
        this.nextSid = if (isServer) { 2 } else { 1 }
        this.writeMux = Mutex()
        this.mon = MultiConditionMonitor()
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
        spawn {
            this.recvLoop()
        }
    }

    public func IsClosed(): Bool {
        this.mon.lock()
        let c = this.closed
        this.mon.unlock()
        return c
    }

    func send(typ: Byte, flags: UInt16, sid: UInt32, length: UInt32): Option<Exception> {
        return writeYamuxFrame(this.conn, this.writeMux, typ, flags, sid, length,
            Array<Byte>(0, repeat: 0))
    }

    func sendData(sid: UInt32, payload: Array<Byte>): Option<Exception> {
        return writeYamuxFrame(this.conn, this.writeMux, ymData, 0, sid, UInt32(payload.size),
            payload)
    }

    func recvLoop(): Unit {
        try {
            while (true) {
                let (typ, flags, sid, length, payload, fe) = readYamuxFrame(this.conn)
                if (fe.isSome()) {
                    break
                }
                if (typ == ymData) {
                    this.mon.lock()
                    if (let Some(st) <- this.streams.get(sid)) {
                        st.pushInLocked(payload)
                    }
                    this.mon.unlock()
                } else if (typ == ymWindowUpdate) {
                    if ((flags & ymFlagSYN) != 0) {
                        // 新流：创建并回 ACK + 初始窗口
                        this.mon.lock()
                        var st: Option<YamuxStream> = None
                        if (!this.streams.contains(sid)) {
                            let ns = YamuxStream(this, sid)
                            this.streams.add(sid, ns)
                            if (this.isServer) {
                                this.acceptQueue.add(ns)
                            }
                            this.mon.notifyAll(this.cid)
                            st = Some(ns)
                        }
                        if (let Some(ss) <- st) {
                            ss.addSendWindowLocked(Int64(length))
                        }
                        this.mon.unlock()
                        let _ = this.send(ymWindowUpdate, ymFlagACK, sid, UInt32(ymInitialWindow))
                    } else if ((flags & ymFlagRST) != 0) {
                        this.mon.lock()
                        if (let Some(st) <- this.streams.get(sid)) {
                            st.failLocked("yamux: stream reset")
                        }
                        this.mon.unlock()
                    } else {
                        this.mon.lock()
                        if (let Some(st) <- this.streams.get(sid)) {
                            if ((flags & ymFlagFIN) != 0) {
                                st.markRemoteDoneLocked()
                            }
                            if (length > 0) {
                                st.addSendWindowLocked(Int64(length))
                            }
                        }
                        this.mon.unlock()
                    }
                } else if (typ == ymPing) {
                    if ((flags & ymFlagACK) == 0) {
                        let _ = this.send(ymPing, ymFlagACK, 0, length)
                    }
                } else if (typ == ymGoAway) {
                    break
                }
            }
        } catch (_: Exception) {
            ()
        }
        this.mon.lock()
        this.closed = true
        for (sid in this.streams.keys()) {
            this.streams.get(sid).getOrThrow().failLocked("yamux: session closed")
        }
        this.streams.clear()
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        try {
            this.conn.Close()
        } catch (_: Exception) {
        }
    }

    public func OpenStream(): (Option<YamuxStream>, Option<Exception>) {
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return (None, Some(Exception("yamux: session closed")))
        }
        let sid = this.nextSid
        this.nextSid += 2
        let st = YamuxStream(this, sid)
        this.streams.add(sid, st)
        this.mon.unlock()
        let se = this.send(ymWindowUpdate, ymFlagSYN, sid, UInt32(ymInitialWindow))
        if (se.isSome()) {
            this.mon.lock()
            this.streams.remove(sid)
            this.mon.unlock()
            return (None, se)
        }
        return (Some(st), None)
    }

    public func Accept(): (Option<YamuxStream>, Option<Exception>) {
        this.mon.lock()
        while (true) {
            if (this.acceptQueue.size > 0) {
                let st = this.acceptQueue.remove(at: 0)
                this.mon.unlock()
                return (Some(st), None)
            }
            if (this.closed) {
                this.mon.unlock()
                return (None, Some(Exception("yamux: session closed")))
            }
            this.mon.wait(this.cid, timeout: Duration.second)
        }
        this.mon.unlock()
        return (None, Some(Exception("yamux: unreachable")))
    }

    func streamClosed(sid: UInt32): Unit {
        this.mon.lock()
        this.streams.remove(sid)
        this.mon.unlock()
    }

    public func Close(): Unit {
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return
        }
        this.closed = true
        for (sid in this.streams.keys()) {
            this.streams.get(sid).getOrThrow().failLocked("yamux: session closed")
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

public class YamuxStream <: net.Conn {
    let sess: YamuxSession
    let sid: UInt32
    private var chunks = ArrayList<Array<Byte>>()
    private var chunkOff: Int64 = 0
    private var remoteDone = false
    private var closed = false
    private var errMsg = ""
    private var sentFin = false
    private var sendWindow: Int64 = ymInitialWindow
    private var unacked: Int64 = 0
    private var readDeadline: Int64 = 0
    private var writeDeadline: Int64 = 0

    init(sess: YamuxSession, sid: UInt32) {
        this.sess = sess
        this.sid = sid
    }

    func pushInLocked(data: Array<Byte>): Unit {
        if (data.size == 0) {
            return
        }
        this.chunks.add(data)
        this.sess.mon.notifyAll(this.sess.cid)
    }

    func markRemoteDoneLocked(): Unit {
        this.remoteDone = true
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
        this.sess.mon.lock()
        var resultN: Int64 = 0
        var notify: Int64 = 0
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
                    this.unacked += n
                    if (this.unacked >= ymInitialWindow / 2) {
                        notify = this.unacked
                        this.unacked = 0
                    }
                    if (this.chunkOff == head.size) {
                        this.chunks.remove(at: 0)
                        this.chunkOff = 0
                    }
                    resultN = n
                    break
                }
                if (this.remoteDone || this.closed) {
                    if (this.errMsg != "") {
                        return (0, Some(Exception(this.errMsg)))
                    }
                    return (0, Some(io.EOFException()))
                }
                if (this.readDeadline > 0 && ymNowMs() >= this.readDeadline) {
                    return (0, Some(Exception("i/o timeout")))
                }
                var waitMs: Int64 = 1000
                if (this.readDeadline > 0) {
                    let left = this.readDeadline - ymNowMs()
                    if (left <= 0) {
                        return (0, Some(Exception("i/o timeout")))
                    }
                    if (left < waitMs) {
                        waitMs = left
                    }
                }
                this.sess.mon.wait(this.sess.cid, timeout: Duration.millisecond * waitMs)
            }
        } finally {
            this.sess.mon.unlock()
        }
        if (notify > 0) {
            let _ = this.sess.send(ymWindowUpdate, 0, this.sid, UInt32(notify))
        }
        return (resultN, None)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        var sent: Int64 = 0
        while (sent < length) {
            var allow: Int64 = 0
            this.sess.mon.lock()
            while (true) {
                if (this.closed || this.sentFin || this.errMsg != "") {
                    let msg = if (this.errMsg != "") { this.errMsg } else { "use of closed network connection" }
                    this.sess.mon.unlock()
                    return (sent, Some(Exception(msg)))
                }
                if (this.sendWindow > 0) {
                    var n = length - sent
                    if (n > ymMaxChunk) {
                        n = ymMaxChunk
                    }
                    if (n > this.sendWindow) {
                        n = this.sendWindow
                    }
                    this.sendWindow -= n
                    allow = n
                    this.sess.mon.unlock()
                    break
                }
                if (this.writeDeadline > 0 && ymNowMs() >= this.writeDeadline) {
                    this.sess.mon.unlock()
                    return (sent, Some(Exception("i/o timeout")))
                }
                var waitMs: Int64 = 1000
                if (this.writeDeadline > 0) {
                    let left = this.writeDeadline - ymNowMs()
                    if (left <= 0) {
                        this.sess.mon.unlock()
                        return (sent, Some(Exception("i/o timeout")))
                    }
                    if (left < waitMs) {
                        waitMs = left
                    }
                }
                this.sess.mon.wait(this.sess.cid, timeout: Duration.millisecond * waitMs)
            }
            let chunk = Array<Byte>(allow, repeat: 0)
            for (i in 0..allow) {
                chunk[i] = b[offset + sent + i]
            }
            let e = this.sess.sendData(this.sid, chunk)
            if (e.isSome()) {
                this.failLocked("yamux: ${e.getOrThrow().message}")
                return (sent, e)
            }
            sent += allow
        }
        return (sent, None)
    }

    public func Close(): Unit {
        this.sess.mon.lock()
        if (this.closed) {
            this.sess.mon.unlock()
            return
        }
        this.closed = true
        let sendFin = !this.sentFin
        this.sentFin = true
        this.sess.mon.notifyAll(this.sess.cid)
        this.sess.mon.unlock()
        if (sendFin) {
            let _ = this.sess.send(ymWindowUpdate, ymFlagFIN, this.sid, 0)
        }
        this.sess.streamClosed(this.sid)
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
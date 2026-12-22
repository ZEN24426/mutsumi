package mutsumi_proto.transport.smux

// xtaci/smux v1 子集（sing-mux protocol=0；Version1、KeepAlive 禁用）。
// 帧：[ver 1][cmd 1][len LE16][sid LE32][payload]
//   SYN 建流 / PSH 数据 / FIN 关闭 / UPD [consumed LE32][window LE32] 窗口 / NOP 忽略。
// 流控：peerWindow 初始 256KB；接收端每消费 ≥32KB（或首次）回 UPD，
//   window = MaxStreamBuffer(64KB)；发送端按 win=window-(written-consumed) 阻塞。
// 差异：无 session 级 token bucket（流级窗口已足够）；keepalive 默认**不发**
//   （上游 DefaultConfig 是发的），由 startKeepAlive() 按需打开——gost 的
//   ws/wss/mws/mwss 监听器会主动发 NOP，非 WS 的 relay 分支必须发，
//   gost-plugin 分支按上游 MuxKeepAliveDisabled=true 不发。

import std.collection.{ArrayList, HashMap}
import std.sync.{AtomicBool, ConditionID, MultiConditionMonitor, Mutex}
import std.time.DateTime

import mutsumi_base.common.io
import mutsumi_base.common.net

func smuxNowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

let cmdSYN: Byte = 0
let cmdFIN: Byte = 1
let cmdPSH: Byte = 2
let cmdNOP: Byte = 3
let cmdUPD: Byte = 4
let smuxVersion: Byte = 1
let smuxInitialWindow: Int64 = 262144
let smuxMaxFrame: Int64 = 32768
let smuxStreamWindow: Int64 = 65536
let smuxUpdateThreshold: Int64 = 32768
let keepAliveIntervalSec: Int64 = 10
let keepAliveTimeoutSec: Int64 = 30

func writeSmuxFrame(conn: net.Conn, wmux: Mutex, cmd: Byte, sid: UInt32,
    payload: Array<Byte>): Option<Exception> {
    let out = Array<Byte>(8 + payload.size, repeat: 0)
    out[0] = smuxVersion
    out[1] = cmd
    out[2] = UInt8(UInt32(payload.size) & 0xff)
    out[3] = UInt8((UInt32(payload.size) >> 8) & 0xff)
    out[4] = UInt8(sid & 0xff)
    out[5] = UInt8((sid >> 8) & 0xff)
    out[6] = UInt8((sid >> 16) & 0xff)
    out[7] = UInt8((sid >> 24) & 0xff)
    for (i in 0..payload.size) {
        out[8 + i] = payload[i]
    }
    wmux.lock()
    try {
        return writeAll(conn, out)
    } finally {
        wmux.unlock()
    }
}

func readSmuxFrame(conn: net.Conn): (Byte, UInt32, Array<Byte>, Option<Exception>) {
    let head = Array<Byte>(8, repeat: 0)
    let (_, he) = io.ReadFull(conn, head, 0, 8)
    if (he.isSome()) {
        return (0, 0, Array<Byte>(0, repeat: 0), he)
    }
    let ver = head[0]
    if (ver < 1 || ver > 2) {
        return (0, 0, Array<Byte>(0, repeat: 0), Some(Exception("smux: bad version ${ver}")))
    }
    let cmd = head[1]
    let n = Int64(UInt32(head[2]) | UInt32(head[3]) << 8)
    let sid = UInt32(head[4]) | UInt32(head[5]) << 8 | UInt32(head[6]) << 16 |
        UInt32(head[7]) << 24
    var payload: Array<Byte> = Array<Byte>(0, repeat: 0)
    if (n > 0) {
        payload = Array<Byte>(n, repeat: 0)
        let (_, pe) = io.ReadFull(conn, payload, 0, n)
        if (pe.isSome()) {
            return (cmd, sid, payload, pe)
        }
    }
    return (cmd, sid, payload, None)
}

public class XSmuxSession {
    let conn: net.Conn
    let writeMux: Mutex
    let mon: MultiConditionMonitor
    let cid: ConditionID
    let streams: HashMap<UInt32, XSmuxStream> = HashMap<UInt32, XSmuxStream>()
    let acceptQueue: ArrayList<XSmuxStream> = ArrayList<XSmuxStream>()
    let isServer: Bool
    var closed = false
    var nextSid: UInt32
    // 上游 sessionIsActive：收到任何帧就置位，keepalive 的超时检查消费后清零。
    let active: AtomicBool = AtomicBool(false)

    init(conn: net.Conn, isServer: Bool) {
        this.conn = conn
        this.isServer = isServer
        // 上游 metacubex/smux：客户端 nextStreamID 起于 1、服务端起于 0，
        // 且 OpenStream 先 +=2 再取用 → 客户端首条流 sid=3（恒奇）、服务端 sid=2（恒偶）。
        this.nextSid = if (isServer) { UInt32(0) } else { UInt32(1) }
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

    func sendControl(cmd: Byte, sid: UInt32, payload: Array<Byte>): Option<Exception> {
        return writeSmuxFrame(this.conn, this.writeMux, cmd, sid, payload)
    }

    func sendUpdate(st: XSmuxStream, consumed: Int64): Option<Exception> {
        let buf = Array<Byte>(8, repeat: 0)
        let c = UInt32(consumed)
        let w = UInt32(smuxStreamWindow)
        buf[0] = UInt8(c & 0xff)
        buf[1] = UInt8((c >> 8) & 0xff)
        buf[2] = UInt8((c >> 16) & 0xff)
        buf[3] = UInt8((c >> 24) & 0xff)
        buf[4] = UInt8(w & 0xff)
        buf[5] = UInt8((w >> 8) & 0xff)
        buf[6] = UInt8((w >> 16) & 0xff)
        buf[7] = UInt8((w >> 24) & 0xff)
        return this.sendControl(cmdUPD, st.sid, buf)
    }

    func recvLoop(): Unit {
        try {
            while (true) {
                let (cmd, sid, payload, fe) = readSmuxFrame(this.conn)
                if (fe.isSome()) {
                    break
                }
                this.active.store(true)
                if (cmd == cmdSYN) {
                    this.mon.lock()
                    if (!this.streams.contains(sid)) {
                        let st = XSmuxStream(this, sid)
                        this.streams.add(sid, st)
                        if (this.isServer) {
                            this.acceptQueue.add(st)
                        }
                        this.mon.notifyAll(this.cid)
                    }
                    this.mon.unlock()
                } else if (cmd == cmdPSH) {
                    this.mon.lock()
                    if (let Some(st) <- this.streams.get(sid)) {
                        st.pushInLocked(payload)
                    }
                    this.mon.unlock()
                } else if (cmd == cmdFIN) {
                    this.mon.lock()
                    if (let Some(st) <- this.streams.get(sid)) {
                        st.markRemoteDoneLocked()
                    }
                    this.mon.unlock()
                } else if (cmd == cmdUPD) {
                    if (payload.size >= 8) {
                        let consumed = Int64(UInt32(payload[0]) | UInt32(payload[1]) << 8 |
                            UInt32(payload[2]) << 16 | UInt32(payload[3]) << 24)
                        let window = Int64(UInt32(payload[4]) | UInt32(payload[5]) << 8 |
                            UInt32(payload[6]) << 16 | UInt32(payload[7]) << 24)
                        this.mon.lock()
                        if (let Some(st) <- this.streams.get(sid)) {
                            st.updateLocked(consumed, window)
                        }
                        this.mon.unlock()
                    }
                } else if (cmd == cmdNOP) {
                    // 忽略
                } else {
                    break
                }
            }
        } catch (_: Exception) {
            ()
        }
        this.mon.lock()
        this.closed = true
        for (sid in this.streams.keys()) {
            this.streams.get(sid).getOrThrow().failLocked("smux: session closed")
        }
        this.streams.clear()
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        try {
            this.conn.Close()
        } catch (_: Exception) {
        }
    }

    // OpenStream：客户端/服务端均可开流（SYN）。
    public func OpenStream(): (Option<XSmuxStream>, Option<Exception>) {
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return (None, Some(Exception("smux: session closed")))
        }
        if (this.nextSid > 0xfffffffd) {
            // sid 空间耗尽（上游在此置 goAway 并拒绝再开流）。
            this.mon.unlock()
            return (None, Some(Exception("smux: stream id exhausted")))
        }
        this.nextSid += 2
        let sid = this.nextSid
        let st = XSmuxStream(this, sid)
        this.streams.add(sid, st)
        this.mon.unlock()
        let se = this.sendControl(cmdSYN, sid, Array<Byte>(0, repeat: 0))
        if (se.isSome()) {
            this.mon.lock()
            this.streams.remove(sid)
            this.mon.unlock()
            return (None, se)
        }
        return (Some(st), None)
    }

    // Accept：服务端接受对端 SYN 流。
    public func Accept(): (Option<XSmuxStream>, Option<Exception>) {
        this.mon.lock()
        while (true) {
            if (this.acceptQueue.size > 0) {
                let st = this.acceptQueue.remove(at: 0)
                this.mon.unlock()
                return (Some(st), None)
            }
            if (this.closed) {
                this.mon.unlock()
                return (None, Some(Exception("smux: session closed")))
            }
            this.mon.wait(this.cid, timeout: Duration.second)
        }
        this.mon.unlock()
        return (None, Some(Exception("smux: unreachable")))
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
            this.streams.get(sid).getOrThrow().failLocked("smux: session closed")
        }
        this.streams.clear()
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        try {
            this.conn.Close()
        } catch (_: Exception) {
        }
    }

    // startKeepAlive：上游 config.KeepAliveDisabled == false 时 spawn s.keepalive()。
    // 每 KeepAliveInterval(10s) 发一个 NOP(sid=0, len=0)；每 KeepAliveTimeout(30s)
    // 检查一次"这段时间内是否收到过任何帧"（上游是 sessionIsActive 的 CAS 1→0），
    // 没收到就关掉会话。只在调用方显式打开时运行——默认不发，保持既有行为。
    public func startKeepAlive(): Unit {
        spawn {
            var ticks: Int64 = 0
            while (true) {
                sleep(Duration.second * keepAliveIntervalSec)
                this.mon.lock()
                let dead = this.closed
                this.mon.unlock()
                if (dead) {
                    return
                }
                let e = this.sendControl(cmdNOP, UInt32(0), Array<Byte>(0, repeat: 0))
                if (e.isSome()) {
                    this.Close()
                    return
                }
                ticks = ticks + 1
                if (ticks % (keepAliveTimeoutSec / keepAliveIntervalSec) == 0) {
                    if (!this.active.load()) {
                        this.Close()
                        return
                    }
                    this.active.store(false)
                }
            }
        }
    }
}

// NewXSmuxClient：上游 smux.Client(conn, cfg)。注意 metacubex/smux 的 Client 不写任何
// 握手字节（会话即 conn），故此处只是构造 + 起 recvLoop。
public func NewXSmuxClient(conn: net.Conn): XSmuxSession {
    return XSmuxSession(conn, false)
}

// NewXSmuxClientKeepAlive：上游 smux.Client(conn, smux.DefaultConfig())——
// DefaultConfig 并不关 keepalive，gost 的非 WS relay 分支与 WS 分支都走这条。
public func NewXSmuxClientKeepAlive(conn: net.Conn): XSmuxSession {
    let s = XSmuxSession(conn, false)
    s.startKeepAlive()
    return s
}

// NewXSmuxServer：上游 smux.Server(conn, cfg)，同样无握手。
public func NewXSmuxServer(conn: net.Conn): XSmuxSession {
    return XSmuxSession(conn, true)
}

public class XSmuxStream <: net.Conn {
    let sess: XSmuxSession
    let sid: UInt32
    private var chunks = ArrayList<Array<Byte>>()
    private var chunkOff: Int64 = 0
    private var remoteDone = false
    private var closed = false
    private var errMsg = ""
    private var sentFin = false
    // 发送窗口：window - (written - consumed)
    private var peerWindow: Int64 = smuxInitialWindow
    private var written: Int64 = 0
    private var consumedByPeer: Int64 = 0
    // 接收窗口回补
    private var numRead: Int64 = 0
    private var incr: Int64 = 0
    private var readDeadline: Int64 = 0
    private var writeDeadline: Int64 = 0

    init(sess: XSmuxSession, sid: UInt32) {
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

    func updateLocked(consumed: Int64, window: Int64): Unit {
        this.consumedByPeer = consumed
        this.peerWindow = window
        this.sess.mon.notifyAll(this.sess.cid)
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        this.sess.mon.lock()
        var notify: Int64 = 0
        var resultN: Int64 = 0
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
                    this.numRead += n
                    this.incr += n
                    if (this.incr >= smuxUpdateThreshold) {
                        notify = this.numRead
                        this.incr = 0
                    }
                    if (this.chunkOff == head.size) {
                        this.chunks.remove(at: 0)
                        this.chunkOff = 0
                    }
                    resultN = n
                    if (!this.sess.isServer) {
                    }
                    break
                }
                if (this.remoteDone || this.closed) {
                    if (this.errMsg != "") {
                        return (0, Some(Exception(this.errMsg)))
                    }
                    return (0, Some(io.EOFException()))
                }
                if (this.readDeadline > 0 && smuxNowMs() >= this.readDeadline) {
                    return (0, Some(Exception("i/o timeout")))
                }
                var waitMs: Int64 = 1000
                if (this.readDeadline > 0) {
                    let left = this.readDeadline - smuxNowMs()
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
            let _ = this.sess.sendUpdate(this, notify)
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
                // xtaci v1 对端不回 UPD（v2 才回）：不做窗口门控，
                // 依赖 TCP 背压与对端会话 token bucket（v1 语义）。
                var n = length - sent
                if (n > smuxMaxFrame) {
                    n = smuxMaxFrame
                }
                this.written += n
                allow = n
                this.sess.mon.unlock()
                break
                if (this.writeDeadline > 0 && smuxNowMs() >= this.writeDeadline) {
                    this.sess.mon.unlock()
                    return (sent, Some(Exception("i/o timeout")))
                }
                var waitMs: Int64 = 1000
                if (this.writeDeadline > 0) {
                    let left = this.writeDeadline - smuxNowMs()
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
            let e = this.sess.sendControl(cmdPSH, this.sid, chunk)
            if (this.sess.isServer) {
            }
            if (e.isSome()) {
                this.failLocked("smux: ${e.getOrThrow().message}")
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
            let _ = this.sess.sendControl(cmdFIN, this.sid, Array<Byte>(0, repeat: 0))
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
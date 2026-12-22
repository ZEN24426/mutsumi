package mutsumi_core.component.http2

// 最小 HTTP/2 客户端（DoH GET 用；RFC 7540/7541 子集）。
// 覆盖：连接前言、SETTINGS(ACK)、HEADERS+CONTINUATION（hpack.Decoder）、
//   DATA（连接/流 Window-Update 回补）、PING(ACK)、RST/GOAWAY 错误；
// HPACK 请求侧用「无索引字面量」编码（合法、无动态表状态）。
// 差异：每请求独立连接（无多路复用/连接复用 [-]）、无优先级/推送、无发送窗口阻塞。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.sync.{ConditionID, MultiConditionMonitor, Mutex}
import std.time.DateTime

import mutsumi_base.common.hpack
import mutsumi_base.common.io
import mutsumi_base.common.net

let h2FrameData: Int64 = 0x0
let h2FrameHeaders: Int64 = 0x1
let h2FrameRstStream: Int64 = 0x3
let h2FrameSettings: Int64 = 0x4
let h2FramePing: Int64 = 0x6
let h2FrameGoAway: Int64 = 0x7
let h2FrameWindowUpdate: Int64 = 0x8
let h2FrameContinuation: Int64 = 0x9
let h2FlagEndStream: Int64 = 0x1
let h2FlagAck: Int64 = 0x1
let h2FlagEndHeaders: Int64 = 0x4

func writeAll2(conn: net.Conn, b: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < b.size) {
        let (n, e) = conn.Write(b, off, b.size - off)
        if (e.isSome()) {
            return e
        }
        if (n <= 0) {
            return Some(Exception("h2: short write"))
        }
        off += n
    }
    return None
}

func writeFrame(conn: net.Conn, typ: Int64, flags: Int64, streamId: Int64,
    payload: Array<Byte>): Option<Exception> {
    let head = Array<Byte>(9, repeat: 0)
    let len = payload.size
    head[0] = UInt8((UInt32(len) >> 16) & 0xff)
    head[1] = UInt8((UInt32(len) >> 8) & 0xff)
    head[2] = UInt8(UInt32(len) & 0xff)
    head[3] = UInt8(typ & 0xff)
    head[4] = UInt8(flags & 0xff)
    head[5] = UInt8((UInt32(streamId) >> 24) & 0x7f)
    head[6] = UInt8((UInt32(streamId) >> 16) & 0xff)
    head[7] = UInt8((UInt32(streamId) >> 8) & 0xff)
    head[8] = UInt8(UInt32(streamId) & 0xff)
    let out = Array<Byte>(9 + len, repeat: 0)
    out[0..9] = head[0..9]
    out[9..out.size] = payload[0..len]
    return writeAll2(conn, out)
}

class H2Frame {
    var typ: Int64 = 0
    var flags: Int64 = 0
    var streamId: Int64 = 0
    var payload: Array<Byte> = Array<Byte>(0, repeat: 0)
}

func readFrame(conn: net.Conn): (Option<H2Frame>, Option<Exception>) {
    let head = Array<Byte>(9, repeat: 0)
    let (_, he) = io.ReadFull(conn, head, 0, 9)
    if (he.isSome()) {
        return (None, he)
    }
    let len = Int64(head[0]) << 16 | Int64(head[1]) << 8 | Int64(head[2])
    if (len > (1 << 20)) {
        return (None, Some(Exception("h2: frame too large ${len}")))
    }
    let f = H2Frame()
    f.typ = Int64(head[3])
    f.flags = Int64(head[4])
    f.streamId = (Int64(head[5]) & 0x7f) << 24 | Int64(head[6]) << 16 |
        Int64(head[7]) << 8 | Int64(head[8])
    let payload = Array<Byte>(len, repeat: 0)
    if (len > 0) {
        let (_, pe) = io.ReadFull(conn, payload, 0, len)
        if (pe.isSome()) {
            return (None, pe)
        }
    }
    f.payload = payload
    return (Some(f), None)
}

class H2StatusCapture {
    var status: Option<Int64> = None
}

// ===== HPACK 编码（无索引字面量，无 Huffman） =====

func hpackPutInt(out: ArrayList<Byte>, value: Int64, prefixBits: Int64,
    prefixMask: Int64): Unit {
    let maxPrefix = (1 << prefixBits) - 1
    if (value < maxPrefix) {
        out.add(UInt8((prefixMask | value) & 0xff))
        return
    }
    out.add(UInt8((prefixMask | maxPrefix) & 0xff))
    var v = value - maxPrefix
    while (v >= 128) {
        out.add(UInt8((v & 0x7f) | 0x80))
        v = v >> 7
    }
    out.add(UInt8(v & 0x7f))
}

func hpackPutString(out: ArrayList<Byte>, s: String): Unit {
    let b = s.toArray()
    hpackPutInt(out, b.size, 7, 0)
    for (x in b) {
        out.add(x)
    }
}

public func EncodeLiteralForTest(headers: Array<(String, String)>): Array<Byte> {
    return hpackEncode(headers)
}

func hpackEncode(headers: Array<(String, String)>): Array<Byte> {
    let out = ArrayList<Byte>()
    for ((name, value) in headers) {
        // 0x00：literal without indexing, new name
        out.add(0x00)
        hpackPutString(out, name)
        hpackPutString(out, value)
    }
    return out.toArray()
}

// ===== 连接复用会话（多流） =====

class H2Stream {
    var status: Option<Int64> = None
    var headersDone: Bool = false
    var body: ArrayList<Byte> = ArrayList<Byte>()
    var done: Bool = false
    var err: Option<Exception> = None
    let mon: MultiConditionMonitor = MultiConditionMonitor()
    let cid: ConditionID

    init() {
        mon.lock()
        cid = mon.newCondition()
        mon.unlock()
    }

    func finish(): Unit {
        mon.lock()
        done = true
        mon.notifyAll(cid)
        mon.unlock()
    }

    func fail(e: Exception): Unit {
        mon.lock()
        if (err.isNone()) {
            err = Some(e)
        }
        done = true
        mon.notifyAll(cid)
        mon.unlock()
    }

    func wait(timeoutMs: Int64): (Option<Int64>, Array<Byte>, Option<Exception>) {
        let end = nowMs() + timeoutMs
        mon.lock()
        try {
            while (!done) {
                let left = end - nowMs()
                if (left <= 0) {
                    return (None, Array<Byte>(0, repeat: 0),
                        Some(Exception("h2: stream timeout")))
                }
                let waitMs = if (left < 100) { left } else { 100 }
                mon.wait(cid, timeout: Duration.millisecond * waitMs)
            }
            if (err.isSome()) {
                return (None, Array<Byte>(0, repeat: 0), err)
            }
            return (status, body.toArray(), None)
        } finally {
            mon.unlock()
        }
    }
}

// H2Client：单连接多路复用（DoH 连接复用）。
public class H2Client {
    private let conn: net.Conn
    private let writeMux: Mutex
    private let stateMux: Mutex
    private let streams: HashMap<Int64, H2Stream> = HashMap<Int64, H2Stream>()
    private let headers: HashMap<Int64, ArrayList<Byte>> = HashMap<Int64, ArrayList<Byte>>()
    // 连接级 HPACK 解码器：响应头动态表跨请求共享（Go h2 server 会增量索引）
    private let decoder: hpack.Decoder
    private var nextId: Int64 = 1
    private var closed: Bool = false

    public init(conn: net.Conn) {
        this.conn = conn
        this.writeMux = Mutex()
        this.stateMux = Mutex()
        this.decoder = hpack.Decoder(4096, { hf =>
            let _ = hf
        })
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
        if (pe.isNone()) {
            let _ = sendFrame(h2FrameSettings, 0, 0, Array<Byte>(0, repeat: 0))
        }
        spawn {
            recvLoop()
        }
    }

    public func IsClosed(): Bool {
        stateMux.lock()
        let c = closed
        stateMux.unlock()
        return c
    }

    func sendFrame(typ: Int64, flags: Int64, sid: Int64, payload: Array<Byte>): Option<Exception> {
        writeMux.lock()
        try {
            return writeFrame(conn, typ, flags, sid, payload)
        } finally {
            writeMux.unlock()
        }
    }

    public func Close(): Unit {
        stateMux.lock()
        if (closed) {
            stateMux.unlock()
            return
        }
        closed = true
        let all = ArrayList<H2Stream>()
        for (sid in streams.keys()) {
            all.add(streams.get(sid).getOrThrow())
        }
        streams.clear()
        headers.clear()
        stateMux.unlock()
        for (s in all) {
            s.fail(Exception("h2: session closed"))
        }
        try {
            conn.Close()
        } catch (_: Exception) {
            ()
        }
    }

    func getStream(sid: Int64): Option<H2Stream> {
        stateMux.lock()
        let s = streams.get(sid)
        stateMux.unlock()
        return s
    }

    // Request：在共享连接上发 GET 并等待该 stream 完成。
    public func Request(authority: String, path: String,
        timeoutMs: Int64): (Option<Int64>, Array<Byte>, Option<Exception>) {
        if (IsClosed()) {
            return (None, Array<Byte>(0, repeat: 0), Some(Exception("h2: session closed")))
        }
        stateMux.lock()
        let sid = nextId
        nextId += 2
        let st = H2Stream()
        streams.add(sid, st)
        stateMux.unlock()
        let headers = hpackEncode([
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", authority),
            (":path", path),
            ("accept", "application/dns-message"),
            ("user-agent", "MiaoMeng/1.0"),
            ("accept-encoding", "identity")])
        let he = sendFrame(h2FrameHeaders, h2FlagEndHeaders + h2FlagEndStream, sid, headers)
        if (he.isSome()) {
            stateMux.lock()
            streams.remove(sid)
            stateMux.unlock()
            return (None, Array<Byte>(0, repeat: 0), he)
        }
        let res = st.wait(timeoutMs)
        stateMux.lock()
        streams.remove(sid)
        stateMux.unlock()
        return res
    }

    func recvLoop(): Unit {
        try {
            while (!IsClosed()) {
                let (fOpt, fe) = readFrame(conn)
                if (fe.isSome()) {
                    break
                }
                let f = fOpt.getOrThrow()
                if (f.typ == h2FrameSettings) {
                    if ((f.flags & h2FlagAck) == 0) {
                        let _ = sendFrame(h2FrameSettings, h2FlagAck, 0, Array<Byte>(0, repeat: 0))
                    }
                } else if (f.typ == h2FramePing) {
                    if ((f.flags & h2FlagAck) == 0) {
                        let _ = sendFrame(h2FramePing, h2FlagAck, 0, f.payload)
                    }
                } else if (f.typ == h2FrameHeaders || f.typ == h2FrameContinuation) {
                    stateMux.lock()
                    var blk: ArrayList<Byte>
                    if (f.typ == h2FrameHeaders || !headers.contains(f.streamId)) {
                        blk = ArrayList<Byte>()
                    } else {
                        blk = headers.get(f.streamId).getOrThrow()
                    }
                    for (b in f.payload) {
                        blk.add(b)
                    }
                    headers.add(f.streamId, blk)
                    stateMux.unlock()
                    if ((f.flags & h2FlagEndHeaders) != 0) {
                        var block: ArrayList<Byte> = ArrayList<Byte>()
                        stateMux.lock()
                        if (let Some(bb) <- headers.get(f.streamId)) {
                            block = bb
                            headers.remove(f.streamId)
                        }
                        stateMux.unlock()
                        let cap = H2StatusCapture()
                        this.decoder.SetEmitFunc({ hf =>
                            if (hf.name == ":status") {
                                let v = try {
                                    Int64.parse(hf.value)
                                } catch (_: Exception) {
                                    -1
                                }
                                cap.status = Some(v)
                            }
                        })
                        let de = this.decoder.Write(block.toArray())
                        if (if (let Some(st) <- getStream(f.streamId)) {
                            st.status = cap.status
                            st.headersDone = true
                            if (de.isSome()) {
                                st.fail(de.getOrThrow())
                            }
                            true
                        } else {
                            false
                        }) {
                            if ((f.flags & h2FlagEndStream) != 0) {
                                if (let Some(st) <- getStream(f.streamId)) {
                                    st.finish()
                                }
                            }
                        }
                    } else if ((f.flags & h2FlagEndStream) != 0) {
                        if (let Some(st) <- getStream(f.streamId)) {
                            st.finish()
                        }
                    }
                } else if (f.typ == h2FrameData) {
                    if (let Some(st) <- getStream(f.streamId)) {
                        stateMux.lock()
                        for (b in f.payload) {
                            st.body.add(b)
                        }
                        stateMux.unlock()
                    }
                    if (f.payload.size > 0) {
                        let inc = Array<Byte>(4, repeat: 0)
                        let n = UInt32(f.payload.size)
                        inc[0] = UInt8((n >> 24) & 0x7f)
                        inc[1] = UInt8((n >> 16) & 0xff)
                        inc[2] = UInt8((n >> 8) & 0xff)
                        inc[3] = UInt8(n & 0xff)
                        let _ = sendFrame(h2FrameWindowUpdate, 0, 0, inc)
                        let _ = sendFrame(h2FrameWindowUpdate, 0, f.streamId, inc)
                    }
                    if ((f.flags & h2FlagEndStream) != 0) {
                        if (let Some(st) <- getStream(f.streamId)) {
                            st.finish()
                        }
                    }
                } else if (f.typ == h2FrameRstStream) {
                    if (let Some(st) <- getStream(f.streamId)) {
                        st.fail(Exception("h2: stream reset by peer"))
                    }
                } else if (f.typ == h2FrameGoAway) {
                    break
                }
            }
        } catch (_: Exception) {
            ()
        }
        Close()
    }
}

// ===== 请求 =====

// Get：在已协商 h2 的连接上执行一次 GET；返回 (status, body)。
public func Get(conn: net.Conn, authority: String, path: String,
    timeoutMs: Int64): (Option<Int64>, Array<Byte>, Option<Exception>) {
    if (timeoutMs > 0) {
        conn.SetReadDeadline(nowMs() + timeoutMs)
    }
    let preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toArray()
    let pe = writeAll2(conn, preface)
    if (pe.isSome()) {
        return (None, Array<Byte>(0, repeat: 0), pe)
    }
    let se = writeFrame(conn, h2FrameSettings, 0, 0, Array<Byte>(0, repeat: 0))
    if (se.isSome()) {
        return (None, Array<Byte>(0, repeat: 0), se)
    }
    let headers = hpackEncode([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", authority),
        (":path", path),
        ("accept", "application/dns-message"),
        ("user-agent", "MiaoMeng/1.0"),
        ("accept-encoding", "identity")])
    let streamId: Int64 = 1
    let he = writeFrame(conn, h2FrameHeaders, h2FlagEndHeaders + h2FlagEndStream,
        streamId, headers)
    if (he.isSome()) {
        return (None, Array<Byte>(0, repeat: 0), he)
    }

    var status: Option<Int64> = None
    let body = ArrayList<Byte>()
    var headerBlock = ArrayList<Byte>()
    var inHeaders = false
    var headerStream: Int64 = 0
    var done = false
    while (!done) {
        let (fOpt, fe) = readFrame(conn)
        if (fe.isSome()) {
            return (None, Array<Byte>(0, repeat: 0), fe)
        }
        let f = fOpt.getOrThrow()
        if (f.typ == h2FrameSettings) {
            if ((f.flags & h2FlagAck) == 0) {
                let ae = writeFrame(conn, h2FrameSettings, h2FlagAck, 0,
                    Array<Byte>(0, repeat: 0))
                if (ae.isSome()) {
                    return (None, Array<Byte>(0, repeat: 0), ae)
                }
            }
        } else if (f.typ == h2FramePing) {
            if ((f.flags & h2FlagAck) == 0) {
                let ae = writeFrame(conn, h2FramePing, h2FlagAck, 0, f.payload)
                if (ae.isSome()) {
                    return (None, Array<Byte>(0, repeat: 0), ae)
                }
            }
        } else if (f.typ == h2FrameHeaders || f.typ == h2FrameContinuation) {
            if (f.typ == h2FrameHeaders) {
                headerBlock = ArrayList<Byte>()
                inHeaders = true
                headerStream = f.streamId
            } else if (!inHeaders || f.streamId != headerStream) {
                return (None, Array<Byte>(0, repeat: 0),
                    Some(Exception("h2: unexpected continuation")))
            }
            for (b in f.payload) {
                headerBlock.add(b)
            }
            if ((f.flags & h2FlagEndHeaders) != 0) {
                inHeaders = false
                let cap = H2StatusCapture()
                let dec = hpack.Decoder(4096, { hf =>
                    if (hf.name == ":status") {
                        let v = try {
                            Int64.parse(hf.value)
                        } catch (_: Exception) {
                            -1
                        }
                        cap.status = Some(v)
                    }
                })
                let de = dec.Write(headerBlock.toArray())
                dec.Close()
                if (de.isSome()) {
                    return (None, Array<Byte>(0, repeat: 0), de)
                }
                status = cap.status
                if ((f.flags & h2FlagEndStream) != 0) {
                    done = true
                }
            }
        } else if (f.typ == h2FrameData) {
            for (b in f.payload) {
                body.add(b)
            }
            if (f.payload.size > 0) {
                // 回补连接与流窗口，避免超过 65535 的服务端响应停滞
                let inc = Array<Byte>(4, repeat: 0)
                let n = UInt32(f.payload.size)
                inc[0] = UInt8((n >> 24) & 0x7f)
                inc[1] = UInt8((n >> 16) & 0xff)
                inc[2] = UInt8((n >> 8) & 0xff)
                inc[3] = UInt8(n & 0xff)
                let w1 = writeFrame(conn, h2FrameWindowUpdate, 0, 0, inc)
                if (w1.isSome()) {
                    return (None, Array<Byte>(0, repeat: 0), w1)
                }
                let w2 = writeFrame(conn, h2FrameWindowUpdate, 0, f.streamId, inc)
                if (w2.isSome()) {
                    return (None, Array<Byte>(0, repeat: 0), w2)
                }
            }
            if ((f.flags & h2FlagEndStream) != 0) {
                done = true
            }
        } else if (f.typ == h2FrameRstStream) {
            return (None, Array<Byte>(0, repeat: 0),
                Some(Exception("h2: stream reset by peer")))
        } else if (f.typ == h2FrameGoAway) {
            return (None, Array<Byte>(0, repeat: 0),
                Some(Exception("h2: connection closed by GOAWAY")))
        } else {
            // WINDOW_UPDATE / PUSH_PROMISE / PRIORITY 等：忽略
        }
    }
    if (status.isNone()) {
        return (None, Array<Byte>(0, repeat: 0), Some(Exception("h2: missing :status")))
    }
    return (status, body.toArray(), None)
}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}
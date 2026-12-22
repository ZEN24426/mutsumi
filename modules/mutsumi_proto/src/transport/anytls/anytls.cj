package mutsumi_proto.transport.anytls

// 对照 mihomo transport/anytls（session/frame.go、session.go、stream.go、
// padding/padding.go、client.go、session/client.go）。
// 帧：7B 头 [cmd 1][sid BE32][len BE16] + data；cmd 0..10（SYN/PSH/FIN/
//   Settings/Alert/UpdatePadding/SYNACK/HeartRequest/HeartResponse/ServerSettings）。
// 客户端首帧 Settings(v=2,padding-md5)，随后 SYN/PSH/FIN；padding 按默认
//   方案在 writeConn 中把流按方案尺寸切分/补 Waste 帧（Stop 后停用）。
// 差异：[-] 会话复用/skiplist 池与 idle 清理（每连接独立 session）；
//   [-] SYNACK 3s 看门狗、Heart 主动探测未实现；deadline 为 1s 轮询近似。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.sync.{ConditionID, MultiConditionMonitor, Mutex}
import std.time.DateTime

import mutsumi_base.common.atomic.{NewPointer, Pointer}
import mutsumi_base.common.crypto.{SHA256, cryptoRand}
import mutsumi_base.common.io
import mutsumi_base.common.md5.MD5
import mutsumi_base.common.net

let cmdWaste: Byte = 0
let cmdSYN: Byte = 1
let cmdPSH: Byte = 2
let cmdFIN: Byte = 3
let cmdSettings: Byte = 4
let cmdAlert: Byte = 5
let cmdUpdatePaddingScheme: Byte = 6
let cmdSYNACK: Byte = 7
let cmdHeartRequest: Byte = 8
let cmdHeartResponse: Byte = 9
let cmdServerSettings: Byte = 10
let anytlsHeaderSize: Int64 = 7
let anytlsMaxFrameData: Int64 = 0xFFFF

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// ===== StringMap =====

func stringMapToBytes(m: HashMap<String, String>): Array<Byte> {
    var out = Array<Byte>(0, repeat: 0)
    for (k in m.keys()) {
        let line = "${k}=${m.get(k).getOrThrow()}\n".toArray()
        let merged = Array<Byte>(out.size + line.size, repeat: 0)
        merged[0..out.size] = out[0..out.size]
        merged[out.size..merged.size] = line[0..line.size]
        out = merged
    }
    return out
}

func stringMapFromBytes(b: Array<Byte>): HashMap<String, String> {
    let m = HashMap<String, String>()
    let text = String.fromUtf8(b)
    for (line in text.split("\n")) {
        let idx = line.indexOf("=")
        if (let Some(i) <- idx) {
            m.add(line[0..i], line[(i + 1)..line.size])
        }
    }
    return m
}

// ===== Padding =====

let anytlsDefaultPaddingScheme = "stop=8\n" +
    "0=30-30\n" +
    "1=100-400\n" +
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n" +
    "3=9-9,500-1000\n" +
    "4=500-1000\n" +
    "5=500-1000\n" +
    "6=500-1000\n" +
    "7=500-1000"

public class PaddingFactory {
    let raw: Array<Byte>
    let md5Hex: String
    let stop: Int64
    let scheme: HashMap<String, String>

    init(raw: Array<Byte>) {
        this.raw = raw
        let md = MD5()
        md.write(raw)
        this.md5Hex = hexLower(md.finish())
        this.scheme = stringMapFromBytes(raw)
        if (let Some(s) <- this.scheme.get("stop")) {
            this.stop = try {
                Int64.parse(s)
            } catch (_: Exception) {
                0
            }
        } else {
            this.stop = 0
        }
    }

    // Generate：pkt 序号 → 各段尺寸（-1 = CheckMark，表示此处可截断）。
    public func Generate(pkt: UInt32): Array<Int64> {
        let out = ArrayList<Int64>()
        let key = pkt.toString()
        if (let Some(v) <- scheme.get(key)) {
            for (seg in v.split(",")) {
                if (seg == "c") {
                    out.add(-1)
                } else {
                    let parts = seg.split("-")
                    if (parts.size == 2) {
                        let mn = try {
                            Int64.parse(parts[0])
                        } catch (_: Exception) {
                            -1
                        }
                        let mx = try {
                            Int64.parse(parts[1])
                        } catch (_: Exception) {
                            -1
                        }
                        if (mn <= 0 || mx <= 0) {
                            continue
                        }
                        let lo = if (mn < mx) { mn } else { mx }
                        let hi = if (mn < mx) { mx } else { mn }
                        if (lo == hi) {
                            out.add(lo)
                        } else {
                            out.add(lo + randBelow(hi - lo))
                        }
                    }
                }
            }
        }
        return out.toArray()
    }
}

public func NewPaddingFactory(raw: String): PaddingFactory {
    return PaddingFactory(raw.toArray())
}

public func DefaultPaddingScheme(): String {
    return anytlsDefaultPaddingScheme
}

func hexLower(b: Array<Byte>): String {
    let out = Array<Byte>(b.size * 2, repeat: 0)
    for (i in 0..b.size) {
        let hi = (UInt32(b[i]) >> 4) & 0xf
        let lo = UInt32(b[i]) & 0xf
        out[i * 2] = UInt8(if (hi < 10) { hi + 48 } else { hi + 87 })
        out[i * 2 + 1] = UInt8(if (lo < 10) { lo + 48 } else { lo + 87 })
    }
    return String.fromUtf8(out)
}


func randBelow(n: Int64): Int64 {
    if (n <= 0) {
        return 0
    }
    let b = cryptoRand(8)
    var v: UInt64 = 0
    for (i in 0..8) {
        v = (v << 8) | UInt64(b[i])
    }
    return Int64(v % UInt64(n))
}

// ===== 流管道 =====

class StreamPipe {
    private let mon = MultiConditionMonitor()
    private let cid: ConditionID
    private var chunks = ArrayList<Array<Byte>>()
    private var offset: Int64 = 0
    private var closed = false
    private var closeErr = ""
    private var readDeadline: Int64 = 0
    private var writeDeadline: Int64 = 0

    init() {
        mon.lock()
        cid = mon.newCondition()
        mon.unlock()
    }

    func push(data: Array<Byte>): Unit {
        if (data.size == 0) {
            return
        }
        mon.lock()
        if (!closed) {
            chunks.add(data)
            mon.notifyAll(cid)
        }
        mon.unlock()
    }

    func closeWith(err: String): Unit {
        mon.lock()
        closed = true
        closeErr = err
        mon.notifyAll(cid)
        mon.unlock()
    }

    func Read(b: Array<Byte>, off: Int64, length: Int64): (Int64, Option<Exception>) {
        mon.lock()
        while (true) {
            if (chunks.size > 0) {
                let head = chunks[0]
                if (offset >= head.size) {
                    chunks.remove(at: 0)
                    offset = 0
                    continue
                }
                let avail = head.size - offset
                let n = if (length < avail) { length } else { avail }
                b[off..(off + n)] = head[offset..(offset + n)]
                offset += n
                if (offset == head.size) {
                    chunks.remove(at: 0)
                    offset = 0
                }
                mon.unlock()
                return (n, None)
            }
            if (closed) {
                mon.unlock()
                if (closeErr == "") {
                    return (0, Some(io.EOFException()))
                }
                return (0, Some(Exception(closeErr)))
            }
            if (readDeadline > 0 && nowMs() >= readDeadline) {
                mon.unlock()
                return (0, Some(Exception("i/o timeout")))
            }
            mon.wait(cid, timeout: Duration.second)
        }
        return (0, Some(io.EOFException()))
    }

    func SetReadDeadline(t: Int64): Unit {
        mon.lock()
        readDeadline = t
        mon.unlock()
    }

    func SetWriteDeadline(t: Int64): Unit {
        mon.lock()
        writeDeadline = t
        mon.unlock()
    }

    func SetDeadline(t: Int64): Unit {
        SetReadDeadline(t)
        SetWriteDeadline(t)
    }

    func CheckWriteDeadline(): Bool {
        mon.lock()
        let expired = writeDeadline > 0 && nowMs() >= writeDeadline
        mon.unlock()
        return expired
    }
}

// ===== Session =====

public class Session {
    private let conn: net.Conn
    private let isClient: Bool
    private let writeMux: Mutex
    private let stateMux: Mutex
    private var streams: HashMap<UInt32, Stream> = HashMap<UInt32, Stream>()
    private var nextSid: UInt32 = 0
    private var closed: Bool = false
    private var peerVersion: Byte = 0
    private var buffering: Bool = false
    private var buffer: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var pktCounter: UInt32 = 0
    private var sendPadding: Bool = true
    // 上游 session.padding 是 *atomic.Pointer[padding.PaddingFactory]：recvLoop 换、writeConn 读。
    // 用本仓已有的 mutsumi_base.common.atomic.Pointer 等价承载（绝不 StoreNone，故 Load 恒为 Some）。
    private let paddingPtr: Pointer<PaddingFactory>
    private var synAckSid: UInt32 = 0
    private let clientMetadata: String
    private let onNewStream: Option<(Stream) -> Unit>

    init(conn: net.Conn, isClient: Bool, padding: PaddingFactory, clientMetadata: String,
        onNewStream: Option<(Stream) -> Unit>) {
        this.conn = conn
        this.isClient = isClient
        this.writeMux = Mutex()
        this.stateMux = Mutex()
        this.paddingPtr = NewPointer<PaddingFactory>(padding)
        this.clientMetadata = clientMetadata
        this.onNewStream = onNewStream
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func IsClosed(): Bool {
        stateMux.lock()
        let c = closed
        stateMux.unlock()
        return c
    }

    // Run：客户端发 Settings 并启动收包；服务端直接启动收包。
    public func Run(): Unit {
        if (isClient) {
            let settings = HashMap<String, String>()
            settings.add("v", "2")
            settings.add("client", clientMetadata)
            var padMd5 = ""
            if (let Some(pf) <- paddingPtr.Load()) {
                padMd5 = pf.md5Hex
            }
            settings.add("padding-md5", padMd5)
            writeMux.lock()
            buffering = true
            writeMux.unlock()
            writeControlFrame(cmdSettings, 0, stringMapToBytes(settings))
            spawn {
                recvLoop()
            }
            return
        }
        // 服务端：同步跑收包循环（对照上游 Run 语义，返回后由调用方 Close）
        recvLoop()
    }

    public func PeerVersion(): Byte {
        return peerVersion
    }

    public func Close(): Unit {
        stateMux.lock()
        if (closed) {
            stateMux.unlock()
            return
        }
        closed = true
        let all = ArrayList<Stream>()
        for (sid in streams.keys()) {
            all.add(streams.get(sid).getOrThrow())
        }
        streams.clear()
        stateMux.unlock()
        for (s in all) {
            s.closeLocally()
        }
        try {
            conn.Close()
        } catch (_: Exception) {
            ()
        }
    }

    @OverflowWrapping
    public func OpenStream(): (Option<Stream>, Option<Exception>) {
        if (IsClosed()) {
            return (None, Some(Exception("use of closed session")))
        }
        stateMux.lock()
        nextSid += 1
        let sid = nextSid
        stateMux.unlock()
        let s = Stream(sid, this)
        let err = writeControlFrame(cmdSYN, sid, Array<Byte>(0, repeat: 0))
        if (err.isSome()) {
            return (None, err)
        }
        writeMux.lock()
        buffering = false // 首数据写时冲刷 Settings+SYN 缓冲
        writeMux.unlock()
        stateMux.lock()
        streams.add(sid, s)
        stateMux.unlock()
        // SYNACK 看门狗：第 2 条起的流若 3s 内未确认则关闭会话（对照上游）
        if (sid >= 2 && peerVersion >= 2) {
            spawn {
                sleep(Duration.second * 3)
                stateMux.lock()
                let acked = synAckSid >= sid
                stateMux.unlock()
                if (!acked && !IsClosed()) {
                    Close()
                }
            }
        }
        return (Some(s), None)
    }

    func getStream(sid: UInt32): Option<Stream> {
        stateMux.lock()
        let s = streams.get(sid)
        stateMux.unlock()
        return s
    }

    func streamClosed(sid: UInt32): Unit {
        stateMux.lock()
        streams.remove(sid)
        stateMux.unlock()
        if (!IsClosed()) {
            let _ = writeControlFrame(cmdFIN, sid, Array<Byte>(0, repeat: 0))
        }
    }

    // recvLoop：帧分发（对照 Go session.recvLoop）。
    func recvLoop(): Unit {
        var receivedSettings = false
        try {
            while (!IsClosed()) {
                let hdr = Array<Byte>(anytlsHeaderSize, repeat: 0)
                let (_, he) = io.ReadFull(conn, hdr, 0, hdr.size)
                if (he.isSome()) {
                    break
                }
                let cmd = hdr[0]
                let sid = (UInt32(hdr[1]) << 24) | (UInt32(hdr[2]) << 16) |
                    (UInt32(hdr[3]) << 8) | UInt32(hdr[4])
                let plen = Int64(hdr[5]) << 8 | Int64(hdr[6])
                if (cmd == cmdPSH) {
                    if (plen > 0) {
                        let payload = Array<Byte>(plen, repeat: 0)
                        let (_, pe) = io.ReadFull(conn, payload, 0, plen)
                        if (pe.isSome()) {
                            break
                        }
                        if (let Some(s) <- getStream(sid)) {
                            s.pushIn(payload)
                        }
                    }
                } else if (cmd == cmdSYN) {
                    if (!isClient && !receivedSettings) {
                        let _ = writeControlFrame(cmdAlert, 0,
                            "client did not send its settings".toArray())
                        break
                    }
                    if (!isClient && getStream(sid).isNone()) {
                        let s = Stream(sid, this)
                        stateMux.lock()
                        streams.add(sid, s)
                        stateMux.unlock()
                        spawn {
                            match (onNewStream) {
                                case Some(f) => f(s)
                                case None => s.Close()
                            }
                        }
                    }
                } else if (cmd == cmdSYNACK) {
                    stateMux.lock()
                    if (sid > synAckSid) {
                        synAckSid = sid
                    }
                    stateMux.unlock()
                    if (plen > 0) {
                        let payload = Array<Byte>(plen, repeat: 0)
                        let (_, _) = io.ReadFull(conn, payload, 0, plen)
                        if (let Some(s) <- getStream(sid)) {
                            s.closeWith("remote: ${String.fromUtf8(payload)}")
                        }
                    }
                } else if (cmd == cmdFIN) {
                    stateMux.lock()
                    let sOpt = streams.get(sid)
                    streams.remove(sid)
                    stateMux.unlock()
                    if (let Some(s) <- sOpt) {
                        s.closeLocally()
                    }
                } else if (cmd == cmdWaste) {
                    if (plen > 0) {
                        let discard = Array<Byte>(plen, repeat: 0)
                        let (_, we) = io.ReadFull(conn, discard, 0, plen)
                        if (we.isSome()) {
                            break
                        }
                    }
                } else if (cmd == cmdSettings) {
                    if (plen > 0) {
                        let payload = Array<Byte>(plen, repeat: 0)
                        let (_, _) = io.ReadFull(conn, payload, 0, plen)
                        if (!isClient) {
                            receivedSettings = true
                            let m = stringMapFromBytes(payload)
                            let pad = paddingPtr.Load().getOrThrow()
                            var clientMd5 = ""
                            if (let Some(cm) <- m.get("padding-md5")) {
                                clientMd5 = cm
                            }
                            if (clientMd5 != pad.md5Hex) {
                                let _ = writeControlFrame(cmdUpdatePaddingScheme, 0, pad.raw)
                            }
                            if (let Some(vs) <- m.get("v")) {
                                let v = try {
                                    Int64.parse(vs)
                                } catch (_: Exception) {
                                    0
                                }
                                if (v >= 2) {
                                    peerVersion = UInt8(v & 0xff)
                                    let sm = HashMap<String, String>()
                                    sm.add("v", "2")
                                    let _ = writeControlFrame(cmdServerSettings, 0,
                                        stringMapToBytes(sm))
                                }
                            }
                        }
                    }
                } else if (cmd == cmdAlert) {
                    if (plen > 0) {
                        let payload = Array<Byte>(plen, repeat: 0)
                        let (_, _) = io.ReadFull(conn, payload, 0, plen)
                        if (isClient) {
                            // 服务端告警：直接关闭会话
                            break
                        }
                    }
                    break
                } else if (cmd == cmdUpdatePaddingScheme) {
                    if (plen > 0) {
                        let raw = Array<Byte>(plen, repeat: 0)
                        let (_, _) = io.ReadFull(conn, raw, 0, plen)
                        if (isClient) {
                            // 上游是 atomic.Pointer 的 Store：构造完再整体发布，
                            // 写线程不可能读到半构造对象（-O2 下曾表现为随机崩溃）。
                            paddingPtr.Store(PaddingFactory(raw))
                        }
                    }
                } else if (cmd == cmdHeartRequest) {
                    let _ = writeControlFrame(cmdHeartResponse, sid, Array<Byte>(0, repeat: 0))
                } else if (cmd == cmdHeartResponse) {
                    ()
                } else if (cmd == cmdServerSettings) {
                    if (plen > 0) {
                        let payload = Array<Byte>(plen, repeat: 0)
                        let (_, _) = io.ReadFull(conn, payload, 0, plen)
                        if (isClient) {
                            let m = stringMapFromBytes(payload)
                            if (let Some(vs) <- m.get("v")) {
                                let v = try {
                                    Int64.parse(vs)
                                } catch (_: Exception) {
                                    0
                                }
                                peerVersion = UInt8(v & 0xff)
                            }
                        }
                    }
                } else {
                    if (plen > 0) {
                        let discard = Array<Byte>(plen, repeat: 0)
                        let (_, _) = io.ReadFull(conn, discard, 0, plen)
                    }
                }
            }
        } catch (ex: Exception) {
        }
        Close()
    }

    func writeDataFrame(sid: UInt32, data: Array<Byte>, offset: Int64,
        length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        // 单次写内按 0xFFFF 切多帧（与上游一致，保持相对其他流连续）
        var count: Int64 = (length + anytlsMaxFrameData - 1) / anytlsMaxFrameData
        if (count < 1) {
            count = 1
        }
        let outLen = length + count * anytlsHeaderSize
        let out = Array<Byte>(outLen, repeat: 0)
        var written: Int64 = 0
        var o: Int64 = 0
        while (written < length) {
            var chunk = length - written
            if (chunk > anytlsMaxFrameData) {
                chunk = anytlsMaxFrameData
            }
            out[o] = cmdPSH
            out[(o + 1)] = UInt8((sid >> 24) & 0xff)
            out[(o + 2)] = UInt8((sid >> 16) & 0xff)
            out[(o + 3)] = UInt8((sid >> 8) & 0xff)
            out[(o + 4)] = UInt8(sid & 0xff)
            out[(o + 5)] = UInt8((UInt32(chunk) >> 8) & 0xff)
            out[(o + 6)] = UInt8(UInt32(chunk) & 0xff)
            out[(o + 7)..(o + 7 + chunk)] = data[(offset + written)..(offset + written + chunk)]
            o += 7 + chunk
            written += chunk
        }
        let err = writeConn(out)
        if (err.isSome()) {
            return (0, err)
        }
        return (length, None)
    }

    func writeControlFrame(cmd: Byte, sid: UInt32, data: Array<Byte>): Option<Exception> {
        let out = Array<Byte>(anytlsHeaderSize + data.size, repeat: 0)
        out[0] = cmd
        out[1] = UInt8((sid >> 24) & 0xff)
        out[2] = UInt8((sid >> 16) & 0xff)
        out[3] = UInt8((sid >> 8) & 0xff)
        out[4] = UInt8(sid & 0xff)
        out[5] = UInt8((UInt32(data.size) >> 8) & 0xff)
        out[6] = UInt8(UInt32(data.size) & 0xff)
        out[7..out.size] = data[0..data.size]
        let err = writeConn(out)
        if (err.isSome()) {
            Close()
        }
        return err
    }

    // writeConn：串行化 + 缓冲拼接 + padding 切分（对照上游 writeConn）。
    // 坑 428：本函数原先挂 @OverflowWrapping；cjpm 默认 -O2 下 writeConn 的
    // padding[6] 会抛出自相矛盾的 IndexOutOfBounds（报"数组长度 670、下标 6"，
    // 而 6 < 670 本不可能越界），-O0 一万次不复发。此处不用函数级 wrapping 属性：
    // 循环内全是非小有符号数运算，真正会绕回的只有 pktCounter（已显式掩码）。
    func writeConn(b: Array<Byte>): Option<Exception> {
        writeMux.lock()
        try {
            var payload = b
            if (buffering) {
                let merged = Array<Byte>(buffer.size + payload.size, repeat: 0)
                merged[0..buffer.size] = buffer[0..buffer.size]
                merged[buffer.size..merged.size] = payload[0..payload.size]
                buffer = merged
                return None
            }
            if (buffer.size > 0) {
                let merged = Array<Byte>(buffer.size + payload.size, repeat: 0)
                merged[0..buffer.size] = buffer[0..buffer.size]
                merged[buffer.size..merged.size] = payload[0..payload.size]
                payload = merged
                buffer = Array<Byte>(0, repeat: 0)
            }
            if (sendPadding) {
                // 显式 32 位绕回（对齐 Go atomic.Uint32.Add 的自然溢出），不依赖函数级 wrapping 属性。
                pktCounter = UInt32((UInt64(pktCounter) + UInt64(1)) & UInt64(0xffffffff))
                let pkt = pktCounter
                // Pointer 已无锁（底是 AtomicOptionReference），在 writeMux 内取不引入任何叶锁。
                let pad = paddingPtr.Load().getOrThrow()
                if (Int64(pkt) < pad.stop) {
                    let sizes = pad.Generate(pkt)
                    var bidx: Int64 = 0
                    for (l in sizes) {
                        if (l == -1) {
                            if (bidx >= payload.size) {
                                break
                            }
                            continue
                        }
                        let remain = payload.size - bidx
                        if (remain > l) {
                            let werr = writeAll(conn, payload, bidx, l)
                            if (werr.isSome()) {
                                return werr
                            }
                            bidx += l
                        } else if (remain > 0) {
                            let padLen = l - remain - anytlsHeaderSize
                            if (padLen > 0) {
                                let padding = anytlsWasteFrame(padLen)
                                let total = Array<Byte>(remain + padding.size, repeat: 0)
                                total[0..remain] = payload[bidx..payload.size]
                                total[remain..total.size] = padding[0..padding.size]
                                let werr = writeAll(conn, total, 0, total.size)
                                if (werr.isSome()) {
                                    return werr
                                }
                                bidx = payload.size
                            } else {
                                let werr = writeAll(conn, payload, bidx, remain)
                                if (werr.isSome()) {
                                    return werr
                                }
                                bidx = payload.size
                            }
                        } else {
                            let padding = anytlsWasteFrame(l)
                            let werr = writeAll(conn, padding, 0, padding.size)
                            if (werr.isSome()) {
                                return werr
                            }
                        }
                    }
                    if (bidx < payload.size) {
                        return writeAll(conn, payload, bidx, payload.size - bidx)
                    }
                    return None
                }
                sendPadding = false
            }
            return writeAll(conn, payload, 0, payload.size)
        } finally {
            writeMux.unlock()
        }
    }
}

// anytlsWasteFrame：cmdWaste 填充帧 = 7 字节头（长度字段大端）+ body 字节零填充。
// 单独成函数而非在 writeConn 主循环里就地展开：cjpm -O2 下 writeConn 内的
// Array<Byte>(anytlsHeaderSize + l) + padding[6] 会抛自相矛盾的 IndexOutOfBounds
// （报"数组长度 670、下标 6"，而 6 < 670 不可能越界），-O0 一万次不复发（坑 428）。
func anytlsWasteFrame(bodyIn: Int64): Array<Byte> {
    let body = if (bodyIn < 0) { Int64(0) } else { bodyIn }
    let f = Array<Byte>(anytlsHeaderSize + body, repeat: 0)
    f[0] = cmdWaste
    f[5] = UInt8((UInt32(body) >> 8) & 0xff)
    f[6] = UInt8(UInt32(body) & 0xff)
    return f
}

func writeAll(conn: net.Conn, b: Array<Byte>, offset: Int64, length: Int64): Option<Exception> {
    var off = offset
    let end = offset + length
    while (off < end) {
        let (n, e) = conn.Write(b, off, end - off)
        if (e.isSome()) {
            return e
        }
        if (n <= 0) {
            return Some(Exception("anytls: short write"))
        }
        off += n
    }
    return None
}

// ===== Stream =====

public class Stream <: net.Conn {
    private let sid: UInt32
    private let sess: Session
    private let pipe: StreamPipe
    private var dieErr = ""
    private var dieHook: Option<() -> Unit> = None
    private let closeMux = Mutex()
    private var closed = false

    init(sid: UInt32, sess: Session) {
        this.sid = sid
        this.sess = sess
        this.pipe = StreamPipe()
    }

    func pushIn(data: Array<Byte>): Unit {
        pipe.push(data)
    }

    public func SetDieHook(hook: () -> Unit): Unit {
        dieHook = hook
    }

    func closeLocally(): Unit {
        closeMux.lock()
        if (closed) {
            closeMux.unlock()
            return
        }
        closed = true
        dieErr = "anytls: stream closed"
        closeMux.unlock()
        pipe.closeWith("anytls: stream closed")
        match (dieHook) {
            case Some(h) =>
                dieHook = None
                h()
            case None =>
                ()
        }
    }

    func closeWith(err: String): Unit {
        closeMux.lock()
        if (closed) {
            closeMux.unlock()
            return
        }
        closed = true
        dieErr = err
        closeMux.unlock()
        pipe.closeWith(err)
        sess.streamClosed(sid)
        match (dieHook) {
            case Some(h) =>
                dieHook = None
                h()
            case None =>
                ()
        }
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return pipe.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (pipe.CheckWriteDeadline()) {
            return (0, Some(Exception("i/o timeout")))
        }
        closeMux.lock()
        let dead = closed
        let deadErr = dieErr
        closeMux.unlock()
        if (dead) {
            return (0, Some(Exception(if (deadErr == "") { "anytls: stream closed" } else { deadErr })))
        }
        return sess.writeDataFrame(sid, b, offset, length)
    }

    // HandshakeSuccess：服务端新流建立成功时回 SYNACK（peerVersion>=2）。
    public func HandshakeSuccess(): Option<Exception> {
        if (sess.PeerVersion() >= 2) {
            return sess.writeControlFrame(cmdSYNACK, sid, Array<Byte>(0, repeat: 0))
        }
        return None
    }

    public func Close(): Unit {
        closeWith("anytls: stream closed")
    }

    public func LocalAddr(): net.Addr {
        return sess.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return sess.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        pipe.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        pipe.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        pipe.SetWriteDeadline(t)
    }
}

// ===== Client（无会话复用池 [-]） =====

public class Client {
    private let passwordHash: Array<Byte>
    private let clientMetadata: String
    private let padding: PaddingFactory
    private let mux: Mutex
    private var idle: ArrayList<Session>
    private var idleAt: ArrayList<Int64>
    private let disableReuse: Bool
    private let idleTimeoutMs: Int64
    private let minIdle: Int64
    private var closed: Bool

    public init(password: String, clientMetadata: String,
        disableReuse!: Bool = false, idleTimeoutSec!: Int64 = 30,
        minIdle!: Int64 = 0, checkIntervalSec!: Int64 = 30) {
        let sha = mihomoSha256(password.toArray())
        this.passwordHash = sha
        this.clientMetadata = clientMetadata
        this.padding = PaddingFactory(anytlsDefaultPaddingScheme.toArray())
        this.mux = Mutex()
        this.idle = ArrayList<Session>()
        this.idleAt = ArrayList<Int64>()
        this.disableReuse = disableReuse
        this.idleTimeoutMs = (if (idleTimeoutSec > 5) { idleTimeoutSec } else { 30 }) * 1000
        this.minIdle = minIdle
        this.closed = false
        let interval = (if (checkIntervalSec > 5) { checkIntervalSec } else { 30 }) * 1000
        if (!disableReuse) {
            spawn {
                while (true) {
                    sleep(Duration.millisecond * interval)
                    mux.lock()
                    let isClosed = closed
                    mux.unlock()
                    if (isClosed) {
                        break
                    }
                    cleanupIdle()
                }
            }
        }
    }

    func cleanupIdle(): Unit {
        mux.lock()
        let now = nowMs()
        var toClose = ArrayList<Session>()
        var keep = 0
        var i = idle.size - 1
        while (i >= 0) {
            let s = idle[i]
            let at = idleAt[i]
            if (keep < minIdle) {
                keep += 1
                i -= 1
                continue
            }
            if (now - at > idleTimeoutMs || s.IsClosed()) {
                toClose.add(s)
                idle.remove(at: i)
                idleAt.remove(at: i)
            }
            i -= 1
        }
        mux.unlock()
        for (s in toClose) {
            s.Close()
        }
    }

    func returnSession(sess: Session): Unit {
        mux.lock()
        if (closed || disableReuse || sess.IsClosed()) {
            mux.unlock()
            sess.Close()
            return
        }
        idle.add(sess)
        idleAt.add(nowMs())
        mux.unlock()
    }

    func takeIdle(): Option<Session> {
        mux.lock()
        while (idle.size > 0) {
            let s = idle[idle.size - 1]
            idle.remove(at: idle.size - 1)
            idleAt.remove(at: idleAt.size - 1)
            if (!s.IsClosed()) {
                mux.unlock()
                return Some(s)
            }
        }
        mux.unlock()
        return None
    }

    public func Close(): Unit {
        mux.lock()
        closed = true
        let all = idle.toArray()
        idle.clear()
        idleAt.clear()
        mux.unlock()
        for (s in all) {
            s.Close()
        }
    }

    // Stream：优先复用 idle session；否则 dial + TLS 握手 + 建流。
    public func CreateStream(dial: () -> (Option<net.Conn>, Option<Exception>)): (Option<Stream>, Option<Exception>) {
        var sess: Option<Session> = takeIdle()
        if (sess.isNone()) {
            let (connOpt, derr) = dial()
            if (derr.isSome()) {
                return (None, derr)
            }
            let (sopt, he) = Handshake(connOpt.getOrThrow())
            if (he.isSome()) {
                return (None, he)
            }
            sess = sopt
        }
        let s = sess.getOrThrow()
        let (stOpt, se) = s.OpenStream()
        if (se.isSome()) {
            s.Close()
            return (None, se)
        }
        let st = stOpt.getOrThrow()
        st.SetDieHook({ => returnSession(s) })
        return (Some(st), None)
    }

    // CreateStream：TLS conn 已建立（含 password 头 + 初始 padding 由调用方写？）
    // 对照上游 Client.createOutboundTLSConnection：TLS 握手后先写
    // [passwordHash 32][paddingLen BE16][padding]。
    public func Handshake(conn: net.Conn): (Option<Session>, Option<Exception>) {
        let pad = padding.Generate(0)
        var padLen: Int64 = 0
        if (pad.size > 0) {
            padLen = pad[0]
        }
        let head = Array<Byte>(32 + 2 + padLen, repeat: 0)
        head[0..32] = passwordHash[0..32]
        head[32] = UInt8((UInt32(padLen) >> 8) & 0xff)
        head[33] = UInt8(UInt32(padLen) & 0xff)
        let werr = writeAll(conn, head, 0, head.size)
        if (werr.isSome()) {
            return (None, werr)
        }
        let sess = NewClientSession(conn, clientMetadata)
        sess.Run()
        return (Some(sess), None)
    }
}

// NewClientSession：默认 padding 方案的客户端会话（供 outbound/测试）。
public func NewClientSession(conn: net.Conn, clientMetadata: String): Session {
    return Session(conn, true, PaddingFactory(anytlsDefaultPaddingScheme.toArray()),
        clientMetadata, None)
}

// NewServerSession：默认 padding 方案的服务端会话（onNewStream 回调）。
public func NewServerSession(conn: net.Conn, onNewStream: (Stream) -> Unit): Session {
    return Session(conn, false, PaddingFactory(anytlsDefaultPaddingScheme.toArray()),
        "", Some(onNewStream))
}

// NewServerSessionRaw：自定义 padding 原始方案（服务端 Settings 更新用）。
public func NewServerSessionRaw(conn: net.Conn, paddingRaw: Array<Byte>,
    onNewStream: (Stream) -> Unit): Session {
    return Session(conn, false, PaddingFactory(paddingRaw), "", Some(onNewStream))
}

func mihomoSha256(data: Array<Byte>): Array<Byte> {
    let h = mihomoSha256New()
    h.write(data)
    return h.finish()
}

func mihomoSha256New(): SHA256 {
    return SHA256()
}
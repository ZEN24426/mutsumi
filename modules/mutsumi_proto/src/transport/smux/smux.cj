package mutsumi_proto.transport.smux

// sing-mux 客户端（h2mux/xtaci/yamux；对齐 metacubex/sing-mux v0.3.10）。
// 会话 = base 代理拨到 MagicDestination 的连接 → 握手 [version][protocol] →
// HTTP/2 多流（CONNECT）。每条 mux 流首包携带 StreamRequest：
//   [flags BE16][Socksaddr][payload]（Socksaddr：family 1/4/3 + addr + port BE16）
// 响应首字节 status（0 成功 / 1 错误 + uvarint 消息）。
// 差异（[-]）：brutal 未实现；UDP 仅固定目标（packet-addr 逐包地址 [-]）。
// padding（version1）为会话连接级：握手后整个 conn 包 PaddingConn。

import std.collection.ArrayList
import std.sync.Mutex

import mutsumi_base.common.context
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.http2

public let MagicHost: String = "sp.mux.sing-box.arpa"
public let MagicPort: UInt16 = 444
public let ProtocolH2Mux: Byte = 2
let flagUDP: UInt16 = 1
let flagAddr: UInt16 = 2
let statusSuccess: Byte = 0
let statusError: Byte = 1

// EncodeSocksAddr：sing Socksaddr 字节（family 1 IPv4 / 4 IPv6 / 3 Fqdn + addr
// + port BE16）。host 非空优先域名。
public func EncodeSocksAddr(host: String, ip: netip.Addr, port: UInt16): Array<Byte> {
    var out: Array<Byte>
    if (host != "") {
        let h = host.toArray()
        out = Array<Byte>(1 + 1 + h.size + 2, repeat: 0)
        out[0] = 3
        out[1] = UInt8(h.size)
        for (i in 0..h.size) {
            out[2 + i] = h[i]
        }
        let po = 2 + h.size
        out[po] = UInt8((UInt32(port) >> 8) & 0xff)
        out[po + 1] = UInt8(UInt32(port) & 0xff)
    } else if (ip.Is4()) {
        out = Array<Byte>(7, repeat: 0)
        out[0] = 1
        out[1..5] = ip.AsSlice()
        out[5] = UInt8((UInt32(port) >> 8) & 0xff)
        out[6] = UInt8(UInt32(port) & 0xff)
    } else {
        out = Array<Byte>(19, repeat: 0)
        out[0] = 4
        out[1..17] = ip.As16()
        out[17] = UInt8((UInt32(port) >> 8) & 0xff)
        out[18] = UInt8(UInt32(port) & 0xff)
    }
    return out
}

func writeAll(w: net.Conn, b: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < b.size) {
        let (n, e) = w.Write(b, off, b.size - off)
        if (e.isSome()) {
            return e
        }
        if (n <= 0) {
            return Some(Exception("smux: short write"))
        }
        off += n
    }
    return None
}

func readUvarint(r: net.Conn): (Int64, Option<Exception>) {
    var x: Int64 = 0
    var s: Int64 = 0
    let one = Array<Byte>(1, repeat: 0)
    while (true) {
        let (n, e) = r.Read(one, 0, 1)
        if (e.isSome()) {
            return (0, e)
        }
        if (n <= 0) {
            return (0, Some(io.EOFException()))
        }
        let v = Int64(one[0])
        if (v < 0x80) {
            return (x | (v << s), None)
        }
        x = x | ((v & 0x7f) << s)
        s += 7
        if (s >= 64) {
            return (0, Some(Exception("smux: varint overflow")))
        }
    }
    return (0, Some(io.EOFException()))
}

// readStreamResponse：status；错误时 [uvarint len][message]。
func readStreamResponse(r: net.Conn): Option<Exception> {
    let sb = Array<Byte>(1, repeat: 0)
    let (_, e) = io.ReadFull(r, sb, 0, 1)
    if (e.isSome()) {
        return e
    }
    if (sb[0] == statusError) {
        let (len, le) = readUvarint(r)
        if (le.isSome()) {
            return le
        }
        let msg = Array<Byte>(len, repeat: 0)
        let (_, me) = io.ReadFull(r, msg, 0, len)
        if (me.isSome()) {
            return me
        }
        return Some(Exception("smux: remote error: ${String.fromUtf8(msg)}"))
    }
    if (sb[0] != statusSuccess) {
        return Some(Exception("smux: unexpected status ${sb[0]}"))
    }
    return None
}

// RequestConn：TCP mux 流（首写前插 [flags][Socksaddr]；首读消费 status）。
public class RequestConn <: net.Conn {
    private let conn: net.Conn
    private let dest: Array<Byte>
    private let mux = Mutex()
    private var reqWritten = false
    private var respRead = false

    public init(conn: net.Conn, dest: Array<Byte>) {
        this.conn = conn
        this.dest = dest
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        this.mux.lock()
        if (!this.respRead) {
            let e = readStreamResponse(this.conn)
            if (e.isSome()) {
                this.mux.unlock()
                return (0, e)
            }
            this.respRead = true
        }
        this.mux.unlock()
        return this.conn.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        // 仅首包（StreamRequest）需要互斥；数据写直通，避免阻塞写与读握手互锁
        this.mux.lock()
        let first = !this.reqWritten
        if (first) {
            this.reqWritten = true
            let out = Array<Byte>(2 + this.dest.size + length, repeat: 0)
            out[0] = 0
            out[1] = 0
            out[2..(2 + this.dest.size)] = this.dest[0..this.dest.size]
            for (i in 0..length) {
                out[2 + this.dest.size + i] = b[offset + i]
            }
            this.mux.unlock()
            let e = writeAll(this.conn, out)
            if (e.isSome()) {
                return (0, e)
            }
            return (length, None)
        }
        this.mux.unlock()
        return this.conn.Write(b, offset, length)
    }

    public func Close(): Unit {
        this.conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return this.conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.conn.SetWriteDeadline(t)
    }
}

// UdpConn：mux 流上的固定目标 UDP（[flags UDP][Socksaddr] 首包；
// 包帧 [len BE16][payload]；回包首写前服务端回 status）。
public class UdpConn <: net.PacketConn {
    private let conn: net.Conn
    private let dest: Array<Byte>
    private let rAddr: net.UDPAddr
    private let mux = Mutex()
    private var reqWritten = false
    private var respRead = false

    public init(conn: net.Conn, dest: Array<Byte>, rAddr: net.UDPAddr) {
        this.conn = conn
        this.dest = dest
        this.rAddr = rAddr
    }

    public func WriteTo(b: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        let _ = addr
        this.mux.lock()
        let first = !this.reqWritten
        if (first) {
            this.reqWritten = true
            let out = Array<Byte>(2 + this.dest.size + 2 + length, repeat: 0)
            out[0] = 0
            out[1] = UInt8(flagUDP & 0xff)
            out[2..(2 + this.dest.size)] = this.dest[0..this.dest.size]
            let lo = 2 + this.dest.size
            out[lo] = UInt8((UInt32(length) >> 8) & 0xff)
            out[lo + 1] = UInt8(UInt32(length) & 0xff)
            for (i in 0..length) {
                out[lo + 2 + i] = b[offset + i]
            }
            this.mux.unlock()
            let e = writeAll(this.conn, out)
            if (e.isSome()) {
                return (0, e)
            }
            return (length, None)
        }
        this.mux.unlock()
        let out = Array<Byte>(2 + length, repeat: 0)
        out[0] = UInt8((UInt32(length) >> 8) & 0xff)
        out[1] = UInt8(UInt32(length) & 0xff)
        for (i in 0..length) {
            out[2 + i] = b[offset + i]
        }
        let e = writeAll(this.conn, out)
        if (e.isSome()) {
            return (0, e)
        }
        return (length, None)
    }

    public func ReadFrom(b: Array<Byte>, offset: Int64,
        length: Int64): (Int64, net.Addr, Option<Exception>) {
        this.mux.lock()
        if (!this.respRead) {
            let e = readStreamResponse(this.conn)
            if (e.isSome()) {
                this.mux.unlock()
                return (0, this.rAddr, e)
            }
            this.respRead = true
        }
        this.mux.unlock()
        let lb = Array<Byte>(2, repeat: 0)
        let (_, le) = io.ReadFull(this.conn, lb, 0, 2)
        if (le.isSome()) {
            return (0, this.rAddr, le)
        }
        let n = Int64(lb[0]) << 8 | Int64(lb[1])
        if (n > length) {
            return (0, this.rAddr, Some(Exception("smux: short buffer")))
        }
        let (_, de) = io.ReadFull(this.conn, b, offset, n)
        return (n, this.rAddr, de)
    }

    public func LocalAddr(): net.Addr {
        return this.conn.LocalAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.conn.SetWriteDeadline(t)
    }

    public func Close(): Unit {
        this.conn.Close()
    }
}

// ===== 会话与连接池 =====

interface SessionBase {
    func take(): (Option<net.Conn>, Option<Exception>)
    func release(): Unit
    func count(): Int64
    func isClosed(): Bool
    func closeSession(): Unit
}

class H2MuxSession <: SessionBase {
    let h2: http2.H2Session
    let mux = Mutex()
    var numStreams: Int64 = 0

    init(h2: http2.H2Session) {
        this.h2 = h2
    }

    public func isClosed(): Bool {
        return this.h2.IsClosed()
    }

    public func closeSession(): Unit {
        this.h2.Close()
    }

    public func take(): (Option<net.Conn>, Option<Exception>) {
        let (sOpt, e) = this.h2.OpenStream("localhost", "/", "CONNECT", "", "")
        if (e.isSome()) {
            return (None, e)
        }
        let st = sOpt.getOrThrow()
        this.mux.lock()
        this.numStreams += 1
        this.mux.unlock()
        return (Some(CountedConn(st, this)), None)
    }

    public func release(): Unit {
        this.mux.lock()
        if (this.numStreams > 0) {
            this.numStreams -= 1
        }
        this.mux.unlock()
    }

    public func count(): Int64 {
        this.mux.lock()
        let n = this.numStreams
        this.mux.unlock()
        return n
    }
}

class CountedConn <: net.Conn {
    private let inner: net.Conn
    private let sess: SessionBase
    private var closed = false
    private let mux = Mutex()

    init(inner: net.Conn, sess: SessionBase) {
        this.inner = inner
        this.sess = sess
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.inner.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.inner.Write(b, offset, length)
    }

    public func Close(): Unit {
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return
        }
        this.closed = true
        this.mux.unlock()
        this.inner.Close()
        this.sess.release()
    }

    public func LocalAddr(): net.Addr {
        return this.inner.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.inner.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.inner.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.inner.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.inner.SetWriteDeadline(t)
    }
}

// XClientSession：xtaci/smux 会话的池适配（OpenStream/计数）。
class XClientSession <: SessionBase {
    let xs: XSmuxSession
    let mux = Mutex()
    var numStreams: Int64 = 0

    init(xs: XSmuxSession) {
        this.xs = xs
    }

    public func isClosed(): Bool {
        return this.xs.IsClosed()
    }

    public func closeSession(): Unit {
        this.xs.Close()
    }

    public func take(): (Option<net.Conn>, Option<Exception>) {
        let (sOpt, e) = this.xs.OpenStream()
        if (e.isSome()) {
            return (None, e)
        }
        this.mux.lock()
        this.numStreams += 1
        this.mux.unlock()
        return (Some(CountedConn(sOpt.getOrThrow(), this)), None)
    }

    public func release(): Unit {
        this.mux.lock()
        if (this.numStreams > 0) {
            this.numStreams -= 1
        }
        this.mux.unlock()
    }

    public func count(): Int64 {
        this.mux.lock()
        let n = this.numStreams
        this.mux.unlock()
        return n
    }
}

// YClientSession：yamux 会话的池适配。
class YClientSession <: SessionBase {
    let ys: YamuxSession
    let mux = Mutex()
    var numStreams: Int64 = 0

    init(ys: YamuxSession) {
        this.ys = ys
    }

    public func isClosed(): Bool {
        return this.ys.IsClosed()
    }

    public func closeSession(): Unit {
        this.ys.Close()
    }

    public func take(): (Option<net.Conn>, Option<Exception>) {
        let (sOpt, e) = this.ys.OpenStream()
        if (e.isSome()) {
            return (None, e)
        }
        this.mux.lock()
        this.numStreams += 1
        this.mux.unlock()
        return (Some(CountedConn(sOpt.getOrThrow(), this)), None)
    }

    public func release(): Unit {
        this.mux.lock()
        if (this.numStreams > 0) {
            this.numStreams -= 1
        }
        this.mux.unlock()
    }

    public func count(): Int64 {
        this.mux.lock()
        let n = this.numStreams
        this.mux.unlock()
        return n
    }
}

// Client：smux 会话池客户端（sing-mux 选择语义；三参数全 0 时 minStreams=8）。
public class Client {
    private let dialFn: (context.Context) -> (Option<net.Conn>, Option<Exception>)
    private let maxConnections: Int64
    private let minStreams: Int64
    private let maxStreams: Int64
    private let protocol: Byte
    private let padding: Bool
    private let mux = Mutex()
    private let sessions = ArrayList<SessionBase>()
    private var closed = false

    public init(dialFn!: (context.Context) -> (Option<net.Conn>, Option<Exception>),
        protocol!: Byte = 2, padding!: Bool = false, maxConnections!: Int64,
        minStreams!: Int64, maxStreams!: Int64) {
        this.dialFn = dialFn
        this.protocol = protocol
        this.padding = padding
        this.maxConnections = maxConnections
        if (maxStreams == 0 && maxConnections == 0) {
            this.minStreams = 8
        } else {
            this.minStreams = minStreams
        }
        this.maxStreams = maxStreams
    }

    func newSession(): (Option<SessionBase>, Option<Exception>) {
        let (cOpt, ce) = this.dialFn(context.Background())
        if (ce.isSome()) {
            return (None, ce)
        }
        let c = cOpt.getOrThrow()
        let hsList = ArrayList<Byte>()
        if (this.padding) {
            hsList.add(1) // Version1（padding）
        } else {
            hsList.add(0)
        }
        hsList.add(this.protocol)
        if (this.padding) {
            // v1 握手：[version][protocol][paddingFlag=1][padLen BE16][padding]
            hsList.add(1)
            let padLen = randPaddingLen()
            hsList.add(UInt8((UInt32(padLen) >> 8) & 0xff))
            hsList.add(UInt8(UInt32(padLen) & 0xff))
            for (i in 0..padLen) {
                hsList.add(0)
            }
        }
        let he = writeAll(c, hsList.toArray())
        if (he.isSome()) {
            try {
                c.Close()
            } catch (_: Exception) {
            }
            return (None, he)
        }
        // padding 为会话连接级（sing-mux：握手后包整个 conn）
        let sc: net.Conn = if (this.padding) { PaddingConn(c) } else { c }
        if (this.protocol == 0) {
            return (Some(XClientSession(XSmuxSession(sc, false))), None)
        }
        if (this.protocol == 1) {
            return (Some(YClientSession(YamuxSession(sc, false))), None)
        }
        let (sOpt, se) = http2.OpenSession(sc)
        if (se.isSome()) {
            try {
                c.Close()
            } catch (_: Exception) {
            }
            return (None, se)
        }
        return (Some(H2MuxSession(sOpt.getOrThrow())), None)
    }

    func offer(): (Option<SessionBase>, Option<Exception>) {
        var pickIdx: Int64 = -1
        var minCount: Int64 = 0
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return (None, Some(Exception("smux: client closed")))
        }
        // 清理已关闭会话
        var i: Int64 = 0
        while (i < this.sessions.size) {
            if (this.sessions[i].isClosed()) {
                this.sessions.remove(at: i)
            } else {
                i += 1
            }
        }
        for (j in 0..this.sessions.size) {
            let c = this.sessions[j].count()
            if (pickIdx < 0 || c < minCount) {
                pickIdx = j
                minCount = c
            }
        }
        var use: Option<SessionBase> = None
        var needNew = false
        if (pickIdx < 0) {
            needNew = true
        } else {
            let s = this.sessions[pickIdx]
            if (minCount == 0) {
                use = Some(s)
            } else if (this.maxConnections > 0) {
                if (this.sessions.size >= this.maxConnections || minCount < this.minStreams) {
                    use = Some(s)
                } else {
                    needNew = true
                }
            } else {
                if (this.maxStreams > 0 && minCount < this.maxStreams) {
                    use = Some(s)
                } else {
                    needNew = true
                }
            }
        }
        this.mux.unlock()
        if (needNew) {
            let (nOpt, ne) = this.newSession()
            if (ne.isSome()) {
                return (None, ne)
            }
            let ns = nOpt.getOrThrow()
            this.mux.lock()
            if (this.closed) {
                this.mux.unlock()
                ns.closeSession()
                return (None, Some(Exception("smux: client closed")))
            }
            this.sessions.add(ns)
            this.mux.unlock()
            use = Some(ns)
        }
        return (use, None)
    }

    func openRaw(): (Option<net.Conn>, Option<Exception>) {
        var attempts = 0
        var lastErr: Option<Exception> = None
        while (attempts < 2) {
            attempts += 1
            let (sOpt, oe) = this.offer()
            if (oe.isSome()) {
                lastErr = oe
                continue
            }
            let s = sOpt.getOrThrow()
            let (stOpt, se) = s.take()
            if (se.isSome()) {
                lastErr = se
                continue
            }
            let raw = stOpt.getOrThrow()
            return (Some(raw), None)
        }
        return (None, lastErr)
    }

    // DialTCP：开 mux 流并返回 TCP 请求包装。
    public func DialTCP(ctx: context.Context, dest: Array<Byte>): (Option<net.Conn>, Option<Exception>) {
        let _ = ctx
        let (stOpt, se) = this.openRaw()
        if (se.isSome()) {
            return (None, se)
        }
        return (Some(RequestConn(stOpt.getOrThrow(), dest)), None)
    }

    // DialUDP：开 mux 流并返回固定目标 UDP 包装。
    public func DialUDP(ctx: context.Context, dest: Array<Byte>,
        rAddr: net.UDPAddr): (Option<net.PacketConn>, Option<Exception>) {
        let _ = ctx
        let (stOpt, se) = this.openRaw()
        if (se.isSome()) {
            return (None, se)
        }
        return (Some(UdpConn(stOpt.getOrThrow(), dest, rAddr)), None)
    }

    public func Close(): Unit {
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return
        }
        this.closed = true
        let all = ArrayList<SessionBase>()
        for (s in this.sessions) {
            all.add(s)
        }
        this.sessions.clear()
        this.mux.unlock()
        for (s in all) {
            s.closeSession()
        }
    }
}
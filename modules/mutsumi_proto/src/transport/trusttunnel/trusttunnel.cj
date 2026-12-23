package mutsumi_proto.transport.trusttunnel

// TrustTunnel 客户端（HTTP/2 CONNECT 双向流；对齐 mihomo transport/trusttunnel）。
// 每个 CONNECT 流 = 一条 TCP 隧道：请求体为上行、响应体为下行；
// Host(:authority) = 目标地址，Proxy-Authorization = Basic username:password。
// TCP：CONNECT host:port；UDP：CONNECT `_udp2` 后按包隧道（批 111）。
// 差异（[-]）：ICMP/QUIC/health-check 未实现。

import std.collection.ArrayList
import std.sync.Mutex

import mutsumi_base.common.base64
import mutsumi_base.common.context
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.http2
import mutsumi_contract.constant
import mutsumi_core.component.tls

let ttUserAgent = "linux MiaoMeng/${constant.Version}"

func buildAuth(username: String, password: String): String {
    let raw = "${username}:${password}".toArray()
    return "Basic " + base64.StdEncoding.encode(raw)
}

// TTSession：一条已建立 h2 的会话 + 活跃流计数。
class TTSession {
    let h2: http2.H2Session
    private let mux = Mutex()
    private var active: Int64 = 0

    init(h2: http2.H2Session) {
        this.h2 = h2
    }

    func acquire(): Unit {
        this.mux.lock()
        this.active += 1
        this.mux.unlock()
    }

    func release(): Unit {
        this.mux.lock()
        if (this.active > 0) {
            this.active -= 1
        }
        this.mux.unlock()
    }

    func count(): Int64 {
        this.mux.lock()
        let n = this.active
        this.mux.unlock()
        return n
    }

    func isClosed(): Bool {
        return this.h2.IsClosed()
    }
}

// TTSessionStream：CONNECT 流包装，Close 时释放会话计数。
class TTSessionStream <: net.Conn {
    private let inner: http2.ClientStream
    private let sess: TTSession
    private var released: Bool = false

    init(inner: http2.ClientStream, sess: TTSession) {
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
        this.inner.Close()
        if (!this.released) {
            this.released = true
            this.sess.release()
        }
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

// Client：TrustTunnel 会话池（默认 maxConnections=8/minStreams=5，对齐上游）。
public class Client {
    private let dialFn: (context.Context) -> (Option<net.Conn>, Option<Exception>)
    private let tlsConfig: tls.TLSConfig
    private let auth: String
    private let maxConnections: Int64
    private let minStreams: Int64
    private let maxStreams: Int64
    private let mux = Mutex()
    private let sessions = ArrayList<TTSession>()
    private var closed = false

    public init(dialFn!: (context.Context) -> (Option<net.Conn>, Option<Exception>),
        tlsConfig!: tls.TLSConfig, username!: String, password!: String,
        maxConnections!: Int64, minStreams!: Int64, maxStreams!: Int64) {
        this.dialFn = dialFn
        this.tlsConfig = tlsConfig
        this.auth = buildAuth(username, password)
        if (maxConnections == 0 && minStreams == 0 && maxStreams == 0) {
            this.maxConnections = 8
            this.minStreams = 5
        } else {
            this.maxConnections = maxConnections
            this.minStreams = minStreams
        }
        this.maxStreams = maxStreams
    }

    func newSession(ctx: context.Context): (Option<TTSession>, Option<Exception>) {
        let (cOpt, de) = this.dialFn(ctx)
        if (de.isSome()) {
            return (None, de)
        }
        let c = cOpt.getOrThrow()
        let (tcOpt, te) = tls.Client(c, this.tlsConfig)
        if (te.isSome()) {
            try {
                c.Close()
            } catch (_: Exception) {
            }
            return (None, te)
        }
        // 上游依赖 h2 prior-knowledge（服务端可不回 ALPN），不做协商结果强校验
        let tc = tcOpt.getOrThrow()
        let (sOpt, se) = http2.OpenSession(tc)
        if (se.isSome()) {
            try {
                tc.Close()
            } catch (_: Exception) {
            }
            return (None, se)
        }
        return (Some(TTSession(sOpt.getOrThrow())), None)
    }

    func offer(ctx: context.Context): (Option<TTSession>, Option<Exception>) {
        var pick: Option<TTSession> = None
        var minCount: Int64 = 0
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return (None, Some(Exception("trusttunnel: client closed")))
        }
        var i: Int64 = 0
        while (i < this.sessions.size) {
            if (this.sessions[i].isClosed()) {
                this.sessions.remove(at: i)
            } else {
                i += 1
            }
        }
        for (j in 0..this.sessions.size) {
            let s = this.sessions[j]
            let c = s.count()
            if (pick.isNone() || c < minCount) {
                pick = Some(s)
                minCount = c
            }
        }
        var reuse = false
        if (let Some(s) <- pick) {
            if (minCount == 0) {
                reuse = true
            } else if (this.maxConnections > 0) {
                reuse = this.sessions.size >= this.maxConnections || minCount < this.minStreams
            } else if (this.maxStreams > 0) {
                reuse = minCount < this.maxStreams
            }
        }
        this.mux.unlock()
        if (reuse) {
            return (pick, None)
        }
        let (nsOpt, ne) = this.newSession(ctx)
        if (ne.isSome()) {
            return (None, ne)
        }
        let ns = nsOpt.getOrThrow()
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            ns.h2.Close()
            return (None, Some(Exception("trusttunnel: client closed")))
        }
        this.sessions.add(ns)
        this.mux.unlock()
        return (Some(ns), None)
    }

    // Dial：CONNECT 到 host（host:port），返回双向隧道。
    public func Dial(ctx: context.Context, host: String): (Option<net.Conn>, Option<Exception>) {
        let (sOpt, se) = this.offer(ctx)
        if (se.isSome()) {
            return (None, se)
        }
        let sess = sOpt.getOrThrow()
        let extra = ArrayList<(String, String)>()
        extra.add(("user-agent", ttUserAgent))
        extra.add(("proxy-authorization", this.auth))
        let (stOpt, oe) = sess.h2.OpenStreamExtra(host, "", "CONNECT", "", ttUserAgent, extra)
        if (oe.isSome()) {
            return (None, oe)
        }
        let st = stOpt.getOrThrow()
        let status = st.WaitStatus(5000)
        if (status.isNone()) {
            st.Close()
            return (None, Some(Exception("trusttunnel: no response from server")))
        }
        let sc = status.getOrThrow()
        if (sc != 200) {
            st.Close()
            return (None, Some(Exception("trusttunnel: unexpected status code: ${sc}")))
        }
        sess.acquire()
        return (Some(TTSessionStream(st, sess)), None)
    }

    // ListenPacket：CONNECT `_udp2`，按包封装的 UDP 隧道（TrustTunnel UDP 协议）。
    public func ListenPacket(ctx: context.Context): (Option<net.PacketConn>, Option<Exception>) {
        let (sOpt, se) = this.offer(ctx)
        if (se.isSome()) {
            return (None, se)
        }
        let sess = sOpt.getOrThrow()
        let extra = ArrayList<(String, String)>()
        extra.add(("user-agent", "linux _udp2"))
        extra.add(("proxy-authorization", this.auth))
        let (stOpt, oe) = sess.h2.OpenStreamExtra("_udp2", "", "CONNECT", "", "linux _udp2", extra)
        if (oe.isSome()) {
            return (None, oe)
        }
        let st = stOpt.getOrThrow()
        let status = st.WaitStatus(5000)
        if (status.isNone() || status.getOrThrow() != 200) {
            st.Close()
            return (None, Some(Exception("trusttunnel: udp session rejected")))
        }
        sess.acquire()
        
        return (Some(TTPacketConn(st, sess)), None)
    }

    public func Close(): Unit {
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return
        }
        this.closed = true
        let all = ArrayList<TTSession>()
        for (s in this.sessions) {
            all.add(s)
        }
        this.sessions.clear()
        this.mux.unlock()
        for (s in all) {
            s.h2.Close()
        }
    }
}

const ttAppName = "mihomo"
const ttUdpAddrBlock = 36 // 16 src + 2 srcPort + 16 dst + 2 dstPort（length 字段不含自身 4 字节）

func writeAllConn(c: net.Conn, b: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < b.size) {
        let (n, e) = c.Write(b, off, b.size - off)
        if (e.isSome()) {
            return e
        }
        if (n <= 0) {
            return Some(Exception("trusttunnel: short write"))
        }
        off += n
    }
    return None
}

func ip16(ip: netip.Addr, out: Array<Byte>, off: Int64): Unit {
    if (ip.Is4()) {
        let b = ip.AsSlice()
        for (i in 0..4) {
            out[off + 12 + i] = b[i]
        }
    } else {
        let b = ip.As16()
        for (i in 0..16) {
            out[off + i] = b[i]
        }
    }
}

func ipFrom16(b: Array<Byte>, off: Int64): netip.Addr {
    var zero = true
    for (i in 0..12) {
        if (b[off + i] != 0) {
            zero = false
        }
    }
    if (zero) {
        var isV4 = true
        for (i in 12..16) {
            if (b[off + i] != 0) {
                isV4 = false
            }
        }
        // ::1 不视为 IPv4
        if (!isV4) {
            let v4 = Array<Byte>(4, repeat: 0)
            for (i in 0..4) {
                v4[i] = b[off + 12 + i]
            }
            return netip.AddrFrom4(v4)
        }
    }
    let v6 = Array<Byte>(16, repeat: 0)
    for (i in 0..16) {
        v6[i] = b[off + i]
    }
    return netip.AddrFrom16(v6)
}

// TTPacketConn：TrustTunnel UDP 包隧道（客户端方向）。
class TTPacketConn <: net.PacketConn {
    private let stream: http2.ClientStream
    private let sess: TTSession
    private let wmux = Mutex()
    private var released: Bool = false

    init(stream: http2.ClientStream, sess: TTSession) {
        this.stream = stream
        this.sess = sess
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        if (length <= 0) {
            return (0, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("0.0.0.0:0")), None)
        }
        let hdr = Array<Byte>(40, repeat: 0)
        let (_, he) = io.ReadFull(this.stream, hdr, 0, 40)
        if (he.isSome()) {
            return (0, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("0.0.0.0:0")), he)
        }
        let total = Int64((UInt32(hdr[0]) << 24) | (UInt32(hdr[1]) << 16) |
            (UInt32(hdr[2]) << 8) | UInt32(hdr[3]))
        let payloadLen = total - ttUdpAddrBlock
        if (payloadLen < 0) {
            return (0, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("0.0.0.0:0")),
                Some(Exception("trusttunnel: invalid udp length ${total}")))
        }
        let payload = Array<Byte>(payloadLen, repeat: 0)
        if (payloadLen > 0) {
            let (_, pe) = io.ReadFull(this.stream, payload, 0, payloadLen)
            if (pe.isSome()) {
                return (0, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("0.0.0.0:0")), pe)
            }
        }
        let ip = ipFrom16(hdr, 4)
        let port = UInt16((UInt16(hdr[20]) << 8) | UInt16(hdr[21]))
        let src = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port))
        let n = if (payloadLen < length) { payloadLen } else { length }
        for (i in 0..n) {
            buffer[offset + i] = payload[i]
        }
        return (n, src, None)
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        let ua = match (addr) {
            case a: net.UDPAddr => a
            case _ => return (0, Some(Exception("trusttunnel: only support IP udp address")))
        }
        if (!ua.IP.IsValid()) {
            return (0, Some(Exception("trusttunnel: invalid udp address")))
        }
        let app = ttAppName.toArray()
        // 线上总长 = 4(len) + 36(地址块) + 1(appLen) + app + payload；
        // length 字段不含自身：36 + 1 + app + payload
        let total = 4 + ttUdpAddrBlock + 1 + app.size + length
        let lengthField = total - 4
        let out = Array<Byte>(total, repeat: 0)
        out[0] = UInt8((UInt32(lengthField) >> 24) & 0xff)
        out[1] = UInt8((UInt32(lengthField) >> 16) & 0xff)
        out[2] = UInt8((UInt32(lengthField) >> 8) & 0xff)
        out[3] = UInt8(UInt32(lengthField) & 0xff)
        // 4..20 源地址零；20..22 源端口零
        ip16(ua.IP, out, 22)
        out[38] = UInt8((UInt32(ua.Port) >> 8) & 0xff)
        out[39] = UInt8(UInt32(ua.Port) & 0xff)
        out[40] = UInt8(app.size)
        for (i in 0..app.size) {
            out[41 + i] = app[i]
        }
        for (i in 0..length) {
            out[41 + app.size + i] = buffer[offset + i]
        }
        this.wmux.lock()
        let e = writeAllConn(this.stream, out)
        this.wmux.unlock()
        if (e.isSome()) {
            return (0, e)
        }
        return (length, None)
    }

    public func LocalAddr(): net.Addr {
        return this.stream.LocalAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.stream.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.stream.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.stream.SetWriteDeadline(t)
    }

    public func Close(): Unit {
        this.stream.Close()
        if (!this.released) {
            this.released = true
            this.sess.release()
        }
    }
}
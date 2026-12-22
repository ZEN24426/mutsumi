package mutsumi_proto.transport.smux

// sing-mux 服务端（h2mux/xtaci/yamux；供 MiaoMeng vmess/vless/trojan 入站识别
// MagicDestination 后承载多流会话）。对齐 metacubex/sing-mux server 端：
//   握手 [version][protocol] → HTTP/2 服务端（H2Server）→ 每流 StreamRequest
//   [flags BE16][Socksaddr] → TCP: 首写回 status 0 后直通；
//   UDP: 包帧 [len BE16][payload]，首写前回 status 0。
// 版本：v0 无 padding；v1 握手 [version][protocol][paddingFlag][len BE16][pad]，
//   padding 为会话连接级（握手后包整个 conn），对齐 sing-mux server。
// 差异（[-]）：brutal 未实现。

import std.sync.Mutex

import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_core.component.http2
import mutsumi_proto.transport.socks5

// ServerResponseConn：TCP mux 流 → 首写前缀 status(0)。
class ServerResponseConn <: net.Conn {
    private let inner: net.Conn
    private let mux = Mutex()
    private var written = false

    init(inner: net.Conn) {
        this.inner = inner
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.inner.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        this.mux.lock()
        try {
            if (!this.written) {
                let out = Array<Byte>(1 + length, repeat: 0)
                out[0] = statusSuccess
                for (i in 0..length) {
                    out[1 + i] = b[offset + i]
                }
                let e = writeAll(this.inner, out)
                if (e.isSome()) {
                    return (0, e)
                }
                this.written = true
                return (length, None)
            }
            return this.inner.Write(b, offset, length)
        } finally {
            this.mux.unlock()
        }
    }

    public func Close(): Unit {
        this.inner.Close()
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

// UdpServerPacket：mux UDP 回包（首包前 status 0；[len][payload]）。
class UdpServerPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let conn: net.Conn
    private let mux: Mutex
    private let sent: ServerStatus
    private let rAddr: net.Addr
    private let inAddr: net.Addr
    private let payload: Array<Byte>
    private let packetAddr: Bool
    private let dstSing: Array<Byte>

    init(conn: net.Conn, mux: Mutex, sent: ServerStatus, rAddr: net.Addr,
        inAddr: net.Addr, payload: Array<Byte>, packetAddr!: Bool = false,
        dstSing!: Array<Byte> = Array<Byte>(0, repeat: 0)) {
        this.conn = conn
        this.mux = mux
        this.sent = sent
        this.rAddr = rAddr
        this.inAddr = inAddr
        this.payload = payload
        this.packetAddr = packetAddr
        this.dstSing = dstSing
    }

    public func Data(): Array<Byte> {
        return payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        this.mux.lock()
        try {
            var ap: Array<Byte> = Array<Byte>(0, repeat: 0)
            if (this.packetAddr) {
                ap = SocksAddrToSing(addr, this.dstSing)
            }
            let extra: Int64 = if (this.sent.v) { 0 } else { 1 }
            let out = Array<Byte>(extra + ap.size + 2 + b.size, repeat: 0)
            var off: Int64 = 0
            if (!this.sent.v) {
                out[0] = statusSuccess
                off = 1
                this.sent.v = true
            }
            for (i in 0..ap.size) {
                out[off + i] = ap[i]
            }
            off += ap.size
            out[off] = UInt8((UInt32(b.size) >> 8) & 0xff)
            out[off + 1] = UInt8(UInt32(b.size) & 0xff)
            for (i in 0..b.size) {
                out[off + 2 + i] = b[i]
            }
            let e = writeAll(this.conn, out)
            if (e.isSome()) {
                return (0, e)
            }
            return (b.size, None)
        } finally {
            this.mux.unlock()
        }
    }

    public func LocalAddr(): net.Addr {
        return rAddr
    }

    public func InAddr(): net.Addr {
        return inAddr
    }

    public func Drop(): Unit {
    }
}

class ServerStatus {
    var v: Bool = false
}

// smuxReadSocksAddr：sing Socksaddr → socks5 addrport 字节（atyp 1/4/3）。
func smuxReadSocksAddr(st: net.Conn): (Array<Byte>, Option<Exception>) {
    let fb = Array<Byte>(1, repeat: 0)
    let (_, fe) = io.ReadFull(st, fb, 0, 1)
    if (fe.isSome()) {
        return (Array<Byte>(0, repeat: 0), fe)
    }
    let fam = fb[0]
    var alen: Int64 = 0
    var head: Array<Byte>
    if (fam == 1) {
        alen = 4
        head = Array<Byte>(1, repeat: 0)
        head[0] = 1
    } else if (fam == 4) {
        alen = 16
        head = Array<Byte>(1, repeat: 0)
        head[0] = 4
    } else if (fam == 3) {
        let lb = Array<Byte>(1, repeat: 0)
        let (_, le) = io.ReadFull(st, lb, 0, 1)
        if (le.isSome()) {
            return (Array<Byte>(0, repeat: 0), le)
        }
        alen = Int64(lb[0])
        head = Array<Byte>(2, repeat: 0)
        head[0] = 3
        head[1] = lb[0]
    } else {
        return (Array<Byte>(0, repeat: 0), Some(Exception("smux: bad family ${fam}")))
    }
    let rest = Array<Byte>(alen + 2, repeat: 0)
    let (_, re) = io.ReadFull(st, rest, 0, alen + 2)
    if (re.isSome()) {
        return (Array<Byte>(0, repeat: 0), re)
    }
    let out = Array<Byte>(head.size + alen + 2, repeat: 0)
    out[0..head.size] = head[0..head.size]
    out[head.size..out.size] = rest[0..(alen + 2)]
    return (out, None)
}

// SocksAddrToSing：net.Addr → sing Socksaddr 字节（UDPAddr 优先，否则回退）。
func SocksAddrToSing(addr: net.Addr, fallback: Array<Byte>): Array<Byte> {
    if (let Some(ua) <- (addr as net.UDPAddr)) {
        if (ua.IP.IsValid() && ua.IP.Is4()) {
            let out = Array<Byte>(7, repeat: 0)
            out[0] = 1
            out[1..5] = ua.IP.AsSlice()
            out[5] = UInt8((UInt32(ua.Port) >> 8) & 0xff)
            out[6] = UInt8(UInt32(ua.Port) & 0xff)
            return out
        }
        if (ua.IP.IsValid()) {
            let out = Array<Byte>(19, repeat: 0)
            out[0] = 4
            out[1..17] = ua.IP.As16()
            out[17] = UInt8((UInt32(ua.Port) >> 8) & 0xff)
            out[18] = UInt8(UInt32(ua.Port) & 0xff)
            return out
        }
    }
    return fallback
}

func serveStream(st: net.Conn, tunnel: constant.Tunnel, tp: constant.Type,
    additions: Array<socks5.Addition>): Unit {
    let fb = Array<Byte>(2, repeat: 0)
    let (_, fe) = io.ReadFull(st, fb, 0, 2)
    if (fe.isSome()) {
        st.Close()
        return
    }
    let flags = Int64(fb[0]) << 8 | Int64(fb[1])
    let (target, te) = smuxReadSocksAddr(st)
    if (te.isSome()) {
        st.Close()
        return
    }
    if ((flags & 1) == 0) {
        let conn = ServerResponseConn(st)
        let (c, metadata) = socks5.NewSocket(socks5.Addr(target), conn, tp, additions)
        tunnel.HandleTCPConn(c, metadata)
        return
    }
    // UDP：包循环（fixed / packet-addr 两模式）
    let wmux = Mutex()
    let sent = ServerStatus()
    let rAddr = net.NewCustomAddr(tp.toString(), "", st.RemoteAddr())
    let inAddr = st.LocalAddr()
    let packetAddr = (flags & 2) != 0
    while (true) {
        var dst = target
        if (packetAddr) {
            let (d, de) = smuxReadSocksAddr(st)
            if (de.isSome()) {
                break
            }
            dst = d
        }
        let lb = Array<Byte>(2, repeat: 0)
        let (_, le) = io.ReadFull(st, lb, 0, 2)
        if (le.isSome()) {
            break
        }
        let n = Int64(lb[0]) << 8 | Int64(lb[1])
        let payload = Array<Byte>(n, repeat: 0)
        let (_, pe) = io.ReadFull(st, payload, 0, n)
        if (pe.isSome()) {
            break
        }
        let pkt = UdpServerPacket(st, wmux, sent, rAddr, inAddr, payload,
            packetAddr: packetAddr, dstSing: dst)
        let (_, metadata) = socks5.NewPacket(socks5.Addr(dst), pkt, tp, additions)
        tunnel.HandleUDPPacket(pkt, metadata)
    }
    st.Close()
}

// IsMagicAddr：目标是否为 smux MagicDestination（域名）。
public func IsMagicAddr(target: socks5.Addr): Bool {
    let b = target.B
    if (b.size < 2 || b[0] != 3) {
        return false
    }
    let n = Int64(b[1])
    if (b.size < 2 + n) {
        return false
    }
    return String.fromUtf8(b[2..(2 + n)]) == MagicHost
}

// ServeConn：在已解密的代理连接上承载 sing-mux 会话（MagicDestination 路由）。
public func ServeConn(conn: net.Conn, tunnel: constant.Tunnel, tp: constant.Type,
    additions: Array<socks5.Addition>): Unit {
    let hs = Array<Byte>(2, repeat: 0)
    let (_, he) = io.ReadFull(conn, hs, 0, 2)
    if (he.isSome()) {
        conn.Close()
        return
    }
    if (hs[0] > 1) {
        conn.Close()
        return
    }
    var padding = false
    if (hs[0] == 1) {
        let pf = Array<Byte>(1, repeat: 0)
        let (_, pfe) = io.ReadFull(conn, pf, 0, 1)
        if (pfe.isSome()) {
            conn.Close()
            return
        }
        if (pf[0] != 0) {
            padding = true
            let lb = Array<Byte>(2, repeat: 0)
            let (_, lbe) = io.ReadFull(conn, lb, 0, 2)
            if (lbe.isSome()) {
                conn.Close()
                return
            }
            let n = Int64(lb[0]) << 8 | Int64(lb[1])
            let pad = Array<Byte>(n, repeat: 0)
            let (_, pe) = io.ReadFull(conn, pad, 0, n)
            if (pe.isSome()) {
                conn.Close()
                return
            }
        }
    }
    let padFinal = padding
    let mconn: net.Conn = if (padFinal) { PaddingConn(conn) } else { conn }
    if (hs[1] == 0) {
        // xtaci/smux：Accept 循环承载流
        let xs = XSmuxSession(mconn, true)
        while (true) {
            let (stOpt, ae) = xs.Accept()
            if (ae.isSome()) {
                break
            }
            let st = stOpt.getOrThrow()
            spawn {
                serveStream(st, tunnel, tp, additions)
            }
        }
        return
    }
    if (hs[1] == 1) {
        // yamux：Accept 循环承载流
        let ys = YamuxSession(mconn, true)
        while (true) {
            let (stOpt, ae) = ys.Accept()
            if (ae.isSome()) {
                break
            }
            let st = stOpt.getOrThrow()
            spawn {
                serveStream(st, tunnel, tp, additions)
            }
        }
        return
    }
    if (hs[1] != ProtocolH2Mux) {
        conn.Close()
        return
    }
    let (sOpt, se) = http2.NewH2Server(mconn, { p: String, st: net.Conn =>
        let _ = p
        serveStream(st, tunnel, tp, additions)
    })
    if (se.isSome()) {
        try {
            conn.Close()
        } catch (_: Exception) {
        }
    }
}
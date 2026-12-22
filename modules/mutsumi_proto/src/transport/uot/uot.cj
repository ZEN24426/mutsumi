package mutsumi_proto.transport.uot

// 对照 metacubex/sing common/uot（Version 2，connect 模式）：
// 流目标 = MagicAddress("sp.v2.udp-over-tcp.arpa")；首个请求
//   [isConnect 1][socksaddr destination]；随后每包 [len BE16][payload]，
//   双向同构。connect 模式下包内不再携带地址。
// 差异：仅 connect 模式实现（非 connect 的 per-packet 地址 [-]）。

import std.sync.Mutex

import mutsumi_base.common.io
import mutsumi_base.common.net

public let UOTMagicV2: String = "sp.v2.udp-over-tcp.arpa"
public let UOTMagicV1: String = "sp.udp-over-tcp.arpa"

// MagicAddrBytes：magic 域名的 socks5 addrport 字节（atyp 3 + len + host + port 0）。
public func MagicAddrBytes(): Array<Byte> {
    let host = UOTMagicV2.toArray()
    let out = Array<Byte>(1 + 1 + host.size + 2, repeat: 0)
    out[0] = 3
    out[1] = UInt8(host.size)
    out[2..(2 + host.size)] = host[0..host.size]
    return out
}

// IsMagicAddr：判断 socks5 addrport 字节是否为 UOT magic 域名。
public func IsMagicAddr(addr: Array<Byte>): Bool {
    if (addr.size < 2 || addr[0] != 3) {
        return false
    }
    let len = Int64(addr[1])
    if (addr.size < 2 + len) {
        return false
    }
    let host = String.fromUtf8(addr[2..(2 + len)])
    return host == UOTMagicV2 || host == UOTMagicV1
}

// EncodeAddrPortFromSocks：socks5 addrport 字节（atyp 1/3/4）→ UOT AddrParser
// 格式（family 0x00 IPv4 / 0x01 IPv6 / 0x02 Fqdn + addr + port BE16）。
public func EncodeAddrPortFromSocks(socks: Array<Byte>): Array<Byte> {
    if (socks.size < 7) {
        return Array<Byte>(0, repeat: 0)
    }
    let atyp = socks[0]
    if (atyp == 1) {
        let out = Array<Byte>(7, repeat: 0)
        out[0] = 0x00
        out[1..5] = socks[1..5]
        out[5] = socks[5]
        out[6] = socks[6]
        return out
    }
    if (atyp == 4) {
        let out = Array<Byte>(19, repeat: 0)
        out[0] = 0x01
        out[1..17] = socks[1..17]
        out[17] = socks[17]
        out[18] = socks[18]
        return out
    }
    if (atyp == 3) {
        let n = Int64(socks[1])
        let out = Array<Byte>(2 + n + 2, repeat: 0)
        out[0] = 0x02
        out[1..(1 + n)] = socks[2..(2 + n)]
        out[1 + n] = socks[2 + n]
        out[2 + n] = socks[3 + n]
        return out
    }
    return Array<Byte>(0, repeat: 0)
}

// ReadUotAddrPortBytes：逐包地址（非 connect）UOT AddrParser（0x00/0x01/0x02），
// 返回 socks5 addrport 字节（atyp 1/4/3）。
public func ReadUotAddrPortBytes(r: net.Conn): (Array<Byte>, Option<Exception>) {
    let fb = Array<Byte>(1, repeat: 0)
    let (_, f0) = io.ReadFull(r, fb, 0, 1)
    if (f0.isSome()) {
        return (Array<Byte>(0, repeat: 0), f0)
    }
    let fam = fb[0]
    if (fam == 0x00) {
        let rest = Array<Byte>(6, repeat: 0)
        let (_, e) = io.ReadFull(r, rest, 0, 6)
        if (e.isSome()) {
            return (Array<Byte>(0, repeat: 0), e)
        }
        let out = Array<Byte>(7, repeat: 0)
        out[0] = 1
        out[1..7] = rest[0..6]
        return (out, None)
    }
    if (fam == 0x01) {
        let rest = Array<Byte>(18, repeat: 0)
        let (_, e) = io.ReadFull(r, rest, 0, 18)
        if (e.isSome()) {
            return (Array<Byte>(0, repeat: 0), e)
        }
        let out = Array<Byte>(19, repeat: 0)
        out[0] = 4
        out[1..19] = rest[0..18]
        return (out, None)
    }
    if (fam == 0x02) {
        let lb = Array<Byte>(1, repeat: 0)
        let (_, le) = io.ReadFull(r, lb, 0, 1)
        if (le.isSome()) {
            return (Array<Byte>(0, repeat: 0), le)
        }
        let n = Int64(lb[0])
        let rest = Array<Byte>(n + 2, repeat: 0)
        let (_, re) = io.ReadFull(r, rest, 0, n + 2)
        if (re.isSome()) {
            return (Array<Byte>(0, repeat: 0), re)
        }
        let out = Array<Byte>(2 + n + 2, repeat: 0)
        out[0] = 3
        out[1] = lb[0]
        out[2..out.size] = rest[0..(n + 2)]
        return (out, None)
    }
    return (Array<Byte>(0, repeat: 0), Some(Exception("uot: bad family ${fam}")))
}

// ReadAddrPortBytes：请求头 destination（sing SocksaddrSerializer：atyp 1/3/4）。
public func ReadAddrPortBytes(r: net.Conn): (Array<Byte>, Option<Exception>) {
    let atyp = Array<Byte>(1, repeat: 0)
    let (_, e0) = io.ReadFull(r, atyp, 0, 1)
    if (e0.isSome()) {
        return (Array<Byte>(0, repeat: 0), e0)
    }
    if (atyp[0] == 1) {
        let rest = Array<Byte>(6, repeat: 0)
        let (_, e) = io.ReadFull(r, rest, 0, 6)
        if (e.isSome()) {
            return (Array<Byte>(0, repeat: 0), e)
        }
        let out = Array<Byte>(7, repeat: 0)
        out[0] = 1
        out[1..7] = rest[0..6]
        return (out, None)
    }
    if (atyp[0] == 4) {
        let rest = Array<Byte>(18, repeat: 0)
        let (_, e) = io.ReadFull(r, rest, 0, 18)
        if (e.isSome()) {
            return (Array<Byte>(0, repeat: 0), e)
        }
        let out = Array<Byte>(19, repeat: 0)
        out[0] = 4
        out[1..19] = rest[0..18]
        return (out, None)
    }
    if (atyp[0] == 3) {
        let lb = Array<Byte>(1, repeat: 0)
        let (_, le) = io.ReadFull(r, lb, 0, 1)
        if (le.isSome()) {
            return (Array<Byte>(0, repeat: 0), le)
        }
        let n = Int64(lb[0])
        let rest = Array<Byte>(n + 2, repeat: 0)
        let (_, re) = io.ReadFull(r, rest, 0, n + 2)
        if (re.isSome()) {
            return (Array<Byte>(0, repeat: 0), re)
        }
        let out = Array<Byte>(2 + n + 2, repeat: 0)
        out[0] = 3
        out[1] = lb[0]
        out[2..out.size] = rest[0..(n + 2)]
        return (out, None)
    }
    return (Array<Byte>(0, repeat: 0), Some(Exception("uot: bad atyp ${atyp[0]}")))
}

// ReadRequest：读 [isConnect][socksaddr]。
public func ReadRequest(r: net.Conn): (Bool, Array<Byte>, Option<Exception>) {
    let b = Array<Byte>(1, repeat: 0)
    let (_, e) = io.ReadFull(r, b, 0, 1)
    if (e.isSome()) {
        return (false, Array<Byte>(0, repeat: 0), e)
    }
    let (target, te) = ReadAddrPortBytes(r)
    return (b[0] != 0, target, te)
}

// ReadPacket：读 [len BE16][payload]。
public func ReadPacket(r: net.Conn): (Array<Byte>, Option<Exception>) {
    let lb = Array<Byte>(2, repeat: 0)
    let (_, le) = io.ReadFull(r, lb, 0, 2)
    if (le.isSome()) {
        return (Array<Byte>(0, repeat: 0), le)
    }
    let n = Int64(lb[0]) << 8 | Int64(lb[1])
    let payload = Array<Byte>(n, repeat: 0)
    let (_, pe) = io.ReadFull(r, payload, 0, n)
    return (payload, pe)
}

// WritePacket：向流写 [len BE16][payload]（调用方负责并发串行化）。
public func WritePacket(w: net.Conn, payload: Array<Byte>): Option<Exception> {
    let out = Array<Byte>(2 + payload.size, repeat: 0)
    out[0] = UInt8((UInt32(payload.size) >> 8) & 0xff)
    out[1] = UInt8(UInt32(payload.size) & 0xff)
    out[2..out.size] = payload[0..payload.size]
    var off: Int64 = 0
    while (off < out.size) {
        let (n, e) = w.Write(out, off, out.size - off)
        if (e.isSome()) {
            return e
        }
        if (n <= 0) {
            return Some(Exception("uot: short write"))
        }
        off += n
    }
    return None
}

// ReadPacketAddr：非 connect 帧 [addrport][len BE16][payload] → (payload, socks5 addr)。
public func ReadPacketAddr(r: net.Conn): (Array<Byte>, Array<Byte>, Option<Exception>) {
    let (addr, ae) = ReadUotAddrPortBytes(r)
    if (ae.isSome()) {
        return (Array<Byte>(0, repeat: 0), Array<Byte>(0, repeat: 0), ae)
    }
    let (payload, pe) = ReadPacket(r)
    return (payload, addr, pe)
}

// WritePacketAddr：非 connect 回包 [addrport][len BE16][payload]。
public func WritePacketAddr(w: net.Conn, socksAddr: Array<Byte>, payload: Array<Byte>): Option<Exception> {
    let ap = EncodeAddrPortFromSocks(socksAddr)
    let out = Array<Byte>(ap.size + 2 + payload.size, repeat: 0)
    out[0..ap.size] = ap[0..ap.size]
    out[ap.size] = UInt8((UInt32(payload.size) >> 8) & 0xff)
    out[ap.size + 1] = UInt8(UInt32(payload.size) & 0xff)
    out[(ap.size + 2)..out.size] = payload[0..payload.size]
    return uotWriteAll(w, out)
}

// UOTPacketConn：anytls/其他流上的 UOT connect 模式 PacketConn。
public class UOTPacketConn <: net.PacketConn {
    private let stream: net.Conn
    private let connectTarget: Array<Byte>
    private let returnAddr: net.Addr
    private let mux: Mutex
    private var sentRequest: Bool

    public init(stream: net.Conn, connectTarget: Array<Byte>, returnAddr: net.Addr) {
        this.stream = stream
        this.connectTarget = connectTarget
        this.returnAddr = returnAddr
        this.mux = Mutex()
        this.sentRequest = false
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        let _ = addr
        mux.lock()
        try {
            if (!sentRequest) {
                let req = Array<Byte>(1 + connectTarget.size, repeat: 0)
                req[0] = 1
                req[1..req.size] = connectTarget[0..connectTarget.size]
                let werr = uotWriteAll(stream, req)
                if (werr.isSome()) {
                    return (0, werr)
                }
                sentRequest = true
            }
            let payload = Array<Byte>(length, repeat: 0)
            payload[0..length] = buffer[offset..(offset + length)]
            let we = WritePacket(stream, payload)
            if (we.isSome()) {
                return (0, we)
            }
            return (length, None)
        } finally {
            mux.unlock()
        }
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64,
        length: Int64): (Int64, net.Addr, Option<Exception>) {
        let (payload, e) = ReadPacket(stream)
        if (e.isSome()) {
            return (0, returnAddr, e)
        }
        if (payload.size > length) {
            return (0, returnAddr, Some(Exception("uot: short buffer")))
        }
        buffer[offset..(offset + payload.size)] = payload[0..payload.size]
        return (payload.size, returnAddr, None)
    }

    public func LocalAddr(): net.Addr {
        return stream.LocalAddr()
    }

    public func Close(): Unit {
        stream.Close()
    }

    public func SetDeadline(t: Int64): Unit {
        stream.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        stream.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        stream.SetWriteDeadline(t)
    }
}

func uotWriteAll(w: net.Conn, b: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < b.size) {
        let (n, e) = w.Write(b, off, b.size - off)
        if (e.isSome()) {
            return e
        }
        if (n <= 0) {
            return Some(Exception("uot: short write"))
        }
        off += n
    }
    return None
}
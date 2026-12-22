package mutsumi_core.component.tun

// TUN 包解析/构造第一阶段（纯仓颉）：IPv4/IPv6、UDP、TCP 头。
// 不实现 TCP 状态机/路由/DNS 劫持；为后续 TUN 引擎与鸿蒙 VPN fd 提供基础。

public let ProtoTCP: Int64 = 6
public let ProtoUDP: Int64 = 17

public class UdpDatagram {
    public let Version: Int64
    public let SrcIP: Array<Byte>
    public let DstIP: Array<Byte>
    public let SrcPort: Int64
    public let DstPort: Int64
    public let Payload: Array<Byte>

    public init(version: Int64, srcIP: Array<Byte>, dstIP: Array<Byte>,
        srcPort: Int64, dstPort: Int64, payload: Array<Byte>) {
        this.Version = version
        this.SrcIP = srcIP
        this.DstIP = dstIP
        this.SrcPort = srcPort
        this.DstPort = dstPort
        this.Payload = payload
    }
}

public class TcpSegment {
    public let Version: Int64
    public let SrcIP: Array<Byte>
    public let DstIP: Array<Byte>
    public let SrcPort: Int64
    public let DstPort: Int64
    public let Seq: Int64
    public let Ack: Int64
    public let Flags: Int64
    public let HeaderLen: Int64
    public let PayloadLen: Int64
    public let Payload: Array<Byte>

    public init(version: Int64, srcIP: Array<Byte>, dstIP: Array<Byte>,
        srcPort: Int64, dstPort: Int64, seq: Int64, ack: Int64, flags: Int64,
        headerLen: Int64, payloadLen: Int64, payload!: Array<Byte> = Array<Byte>(0, repeat: 0)) {
        this.Version = version
        this.SrcIP = srcIP
        this.DstIP = dstIP
        this.SrcPort = srcPort
        this.DstPort = dstPort
        this.Seq = seq
        this.Ack = ack
        this.Flags = flags
        this.HeaderLen = headerLen
        this.PayloadLen = payloadLen
        this.Payload = payload
    }
}

public class ParsedPacket {
    public let Version: Int64
    public let Udp: Option<UdpDatagram>
    public let Tcp: Option<TcpSegment>

    public init(version: Int64, udp: Option<UdpDatagram>, tcp: Option<TcpSegment>) {
        this.Version = version
        this.Udp = udp
        this.Tcp = tcp
    }
}

func be16(b: Array<Byte>, off: Int64): Int64 {
    return (Int64(UInt32(b[off])) << 8) | Int64(UInt32(b[off + 1]))
}

func putBe16(b: Array<Byte>, off: Int64, v: Int64): Unit {
    b[off] = UInt8((v >> 8) & 0xff)
    b[off + 1] = UInt8(v & 0xff)
}

func putBe32(b: Array<Byte>, off: Int64, v: Int64): Unit {
    b[off] = UInt8((v >> 24) & 0xff)
    b[off + 1] = UInt8((v >> 16) & 0xff)
    b[off + 2] = UInt8((v >> 8) & 0xff)
    b[off + 3] = UInt8(v & 0xff)
}

func getBe32(b: Array<Byte>, off: Int64): Int64 {
    return (Int64(UInt32(b[off])) << 24) | (Int64(UInt32(b[off + 1])) << 16) |
        (Int64(UInt32(b[off + 2])) << 8) | Int64(UInt32(b[off + 3]))
}

func sliceOf(b: Array<Byte>, start: Int64, end: Int64): Array<Byte> {
    let n = end - start
    let out = Array<Byte>(n, repeat: 0)
    for (i in 0..n) {
        out[i] = b[start + i]
    }
    return out
}

func bytesEqual(a: Array<Byte>, b: Array<Byte>): Bool {
    if (a.size != b.size) {
        return false
    }
    for (i in 0..a.size) {
        if (a[i] != b[i]) {
            return false
        }
    }
    return true
}

// sum16：按大端 16 位累加 data[start..end)。
func sum16(data: Array<Byte>, start: Int64, end: Int64): Int64 {
    var sum: Int64 = 0
    var i = start
    while (i + 1 < end) {
        sum += be16(data, i)
        i += 2
    }
    if (i < end) {
        sum += Int64(UInt32(data[i])) << 8
    }
    return sum
}

func foldChecksum(sum0: Int64): Int64 {
    var sum = sum0
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffff) + (sum >> 16)
    }
    return sum & 0xffff
}

func checksum16(data: Array<Byte>, start: Int64, end: Int64): Int64 {
    let c = foldChecksum(sum16(data, start, end))
    return (c ^ 0xffff) & 0xffff
}

// ParseIPPacket：解析 IPv4/IPv6 包；UDP/TCP 头识别，未知协议返回两者 None。
public func ParseIPPacket(pkt: Array<Byte>): (Option<ParsedPacket>, Option<Exception>) {
    if (pkt.size < 1) {
        return (None, Some(Exception("tun: empty packet")))
    }
    let ver = Int64(UInt32(pkt[0])) >> 4
    if (ver == 4) {
        if (pkt.size < 20) {
            return (None, Some(Exception("tun: ipv4 too short")))
        }
        let ihl = Int64(UInt32(pkt[0]) & 0x0f) * 4
        if (ihl < 20 || ihl > pkt.size) {
            return (None, Some(Exception("tun: invalid ipv4 ihl")))
        }
        let total = be16(pkt, 2)
        if (total < ihl || total > pkt.size) {
            return (None, Some(Exception("tun: invalid ipv4 total length")))
        }
        let proto = Int64(UInt32(pkt[9]))
        let src = sliceOf(pkt, 12, 16)
        let dst = sliceOf(pkt, 16, 20)
        return parseL4(4, pkt, ihl, total, proto, src, dst)
    }
    if (ver == 6) {
        if (pkt.size < 40) {
            return (None, Some(Exception("tun: ipv6 too short")))
        }
        let payloadLen = be16(pkt, 4)
        let total = 40 + payloadLen
        if (total > pkt.size) {
            return (None, Some(Exception("tun: invalid ipv6 payload length")))
        }
        let next = Int64(UInt32(pkt[6]))
        let src = sliceOf(pkt, 8, 24)
        let dst = sliceOf(pkt, 24, 40)
        return parseL4(6, pkt, 40, total, next, src, dst)
    }
    return (None, Some(Exception("tun: unsupported ip version ${ver}")))
}

func parseL4(version: Int64, pkt: Array<Byte>, l4Off: Int64, total: Int64,
    proto: Int64, src: Array<Byte>, dst: Array<Byte>): (Option<ParsedPacket>, Option<Exception>) {
    if (proto == ProtoUDP) {
        if (l4Off + 8 > total) {
            return (None, Some(Exception("tun: udp too short")))
        }
        let udpLen = be16(pkt, l4Off + 4)
        if (udpLen < 8 || l4Off + udpLen > total) {
            return (None, Some(Exception("tun: invalid udp length")))
        }
        let sp = be16(pkt, l4Off)
        let dp = be16(pkt, l4Off + 2)
        let payload = sliceOf(pkt, l4Off + 8, l4Off + udpLen)
        return (Some(ParsedPacket(version, Some(UdpDatagram(version, src, dst, sp, dp, payload)), None)), None)
    }
    if (proto == ProtoTCP) {
        if (l4Off + 20 > total) {
            return (None, Some(Exception("tun: tcp too short")))
        }
        let hlen = (Int64(UInt32(pkt[l4Off + 12]) >> 4)) * 4
        if (hlen < 20 || l4Off + hlen > total) {
            return (None, Some(Exception("tun: invalid tcp data offset")))
        }
        let sp = be16(pkt, l4Off)
        let dp = be16(pkt, l4Off + 2)
        let seq = getBe32(pkt, l4Off + 4)
        let ack = getBe32(pkt, l4Off + 8)
        let flags = Int64(UInt32(pkt[l4Off + 13]))
        let tcpPayload = sliceOf(pkt, l4Off + hlen, total)
        let seg = TcpSegment(version, src, dst, sp, dp, seq, ack, flags, hlen,
            total - l4Off - hlen, payload: tcpPayload)
        return (Some(ParsedPacket(version, None, Some(seg))), None)
    }
    return (Some(ParsedPacket(version, None, None)), None)
}

// BuildIPv4Udp：构造 IPv4 + UDP 包（含 IPv4/UDP 校验和）。
public func BuildIPv4Udp(srcIP: Array<Byte>, dstIP: Array<Byte>,
    srcPort: Int64, dstPort: Int64, payload: Array<Byte>): Array<Byte> {
    let total = 20 + 8 + payload.size
    let out = Array<Byte>(total, repeat: 0)
    out[0] = 0x45
    putBe16(out, 2, total)
    putBe16(out, 4, 0)
    putBe16(out, 6, 0x4000) // DF
    out[8] = 64
    out[9] = UInt8(ProtoUDP)
    out[12..16] = srcIP[0..4]
    out[16..20] = dstIP[0..4]
    let hc = checksum16(out, 0, 20)
    putBe16(out, 10, hc)
    putBe16(out, 20, srcPort)
    putBe16(out, 22, dstPort)
    putBe16(out, 24, 8 + payload.size)
    putBe16(out, 26, 0)
    for (i in 0..payload.size) {
        out[28 + i] = payload[i]
    }
    var pseudo: Int64 = 0
    pseudo += sum16(srcIP, 0, 4)
    pseudo += sum16(dstIP, 0, 4)
    pseudo += ProtoUDP
    pseudo += 8 + payload.size
    let uc = foldChecksum(pseudo + sum16(out, 20, total))
    var c = (uc ^ 0xffff) & 0xffff
    if (c == 0) {
        c = 0xffff
    }
    putBe16(out, 26, c)
    return out
}

// BuildIPv6Udp：构造 IPv6 + UDP 包（仅基础 40 字节头，无扩展头）。
public func BuildIPv6Udp(srcIP: Array<Byte>, dstIP: Array<Byte>,
    srcPort: Int64, dstPort: Int64, payload: Array<Byte>): Array<Byte> {
    let total = 40 + 8 + payload.size
    let out = Array<Byte>(total, repeat: 0)
    out[0] = 0x60
    putBe16(out, 4, 8 + payload.size)
    out[6] = UInt8(ProtoUDP)
    out[7] = 64
    out[8..24] = srcIP[0..16]
    out[24..40] = dstIP[0..16]
    putBe16(out, 40, srcPort)
    putBe16(out, 42, dstPort)
    putBe16(out, 44, 8 + payload.size)
    putBe16(out, 46, 0)
    for (i in 0..payload.size) {
        out[48 + i] = payload[i]
    }
    var pseudo: Int64 = 0
    pseudo += sum16(srcIP, 0, 16)
    pseudo += sum16(dstIP, 0, 16)
    pseudo += ProtoUDP
    pseudo += 8 + payload.size
    let uc = foldChecksum(pseudo + sum16(out, 40, total))
    var c = (uc ^ 0xffff) & 0xffff
    if (c == 0) {
        c = 0xffff
    }
    putBe16(out, 46, c)
    return out
}

// BuildUdpResponse：按请求交换源/目的构造响应（IPv4/IPv6）。
public func BuildUdpResponse(req: UdpDatagram, payload: Array<Byte>): Array<Byte> {
    if (req.Version == 4) {
        return BuildIPv4Udp(req.DstIP, req.SrcIP, req.DstPort, req.SrcPort, payload)
    }
    return BuildIPv6Udp(req.DstIP, req.SrcIP, req.DstPort, req.SrcPort, payload)
}
// ===== TCP 构造 / 校验（第二阶段 M2a）=====

public let TcpFlagFIN: Int64 = 0x01
public let TcpFlagSYN: Int64 = 0x02
public let TcpFlagRST: Int64 = 0x04
public let TcpFlagPSH: Int64 = 0x08
public let TcpFlagACK: Int64 = 0x10

// BuildIPv4Tcp：构造 IPv4 + TCP 包（20 字节 TCP 头，无选项）。
public func BuildIPv4Tcp(srcIP: Array<Byte>, dstIP: Array<Byte>,
    srcPort: Int64, dstPort: Int64, seq: Int64, ack: Int64,
    flags: Int64, window: Int64, payload: Array<Byte>): Array<Byte> {
    let total = 20 + 20 + payload.size
    let out = Array<Byte>(total, repeat: 0)
    out[0] = 0x45
    putBe16(out, 2, total)
    putBe16(out, 4, 0)
    putBe16(out, 6, 0x4000)
    out[8] = 64
    out[9] = UInt8(ProtoTCP)
    out[12..16] = srcIP[0..4]
    out[16..20] = dstIP[0..4]
    putBe16(out, 10, checksum16(out, 0, 20))
    putBe16(out, 20, srcPort)
    putBe16(out, 22, dstPort)
    putBe32(out, 24, seq)
    putBe32(out, 28, ack)
    out[32] = 0x50
    out[33] = UInt8(flags & 0xff)
    putBe16(out, 34, window)
    putBe16(out, 36, 0)
    putBe16(out, 38, 0)
    for (i in 0..payload.size) {
        out[40 + i] = payload[i]
    }
    var pseudo: Int64 = 0
    pseudo += sum16(srcIP, 0, 4)
    pseudo += sum16(dstIP, 0, 4)
    pseudo += ProtoTCP
    pseudo += 20 + payload.size
    let uc = foldChecksum(pseudo + sum16(out, 20, total))
    var c = (uc ^ 0xffff) & 0xffff
    if (c == 0) {
        c = 0xffff
    }
    putBe16(out, 36, c)
    return out
}

// BuildIPv6Tcp：构造 IPv6 + TCP 包（基础 40 字节头）。
public func BuildIPv6Tcp(srcIP: Array<Byte>, dstIP: Array<Byte>,
    srcPort: Int64, dstPort: Int64, seq: Int64, ack: Int64,
    flags: Int64, window: Int64, payload: Array<Byte>): Array<Byte> {
    let total = 40 + 20 + payload.size
    let out = Array<Byte>(total, repeat: 0)
    out[0] = 0x60
    putBe16(out, 4, 20 + payload.size)
    out[6] = UInt8(ProtoTCP)
    out[7] = 64
    out[8..24] = srcIP[0..16]
    out[24..40] = dstIP[0..16]
    putBe16(out, 40, srcPort)
    putBe16(out, 42, dstPort)
    putBe32(out, 44, seq)
    putBe32(out, 48, ack)
    out[52] = 0x50
    out[53] = UInt8(flags & 0xff)
    putBe16(out, 54, window)
    putBe16(out, 56, 0)
    putBe16(out, 58, 0)
    for (i in 0..payload.size) {
        out[60 + i] = payload[i]
    }
    var pseudo: Int64 = 0
    pseudo += sum16(srcIP, 0, 16)
    pseudo += sum16(dstIP, 0, 16)
    pseudo += ProtoTCP
    pseudo += 20 + payload.size
    let uc = foldChecksum(pseudo + sum16(out, 40, total))
    var c = (uc ^ 0xffff) & 0xffff
    if (c == 0) {
        c = 0xffff
    }
    putBe16(out, 56, c)
    return out
}

// BuildTcpResponse：按请求交换源/目的构造 TCP 响应。
public func BuildTcpResponse(req: TcpSegment, seq: Int64, ack: Int64,
    flags: Int64, window: Int64, payload: Array<Byte>): Array<Byte> {
    if (req.Version == 4) {
        return BuildIPv4Tcp(req.DstIP, req.SrcIP, req.DstPort, req.SrcPort,
            seq, ack, flags, window, payload)
    }
    return BuildIPv6Tcp(req.DstIP, req.SrcIP, req.DstPort, req.SrcPort,
        seq, ack, flags, window, payload)
}

// VerifyIPPacketChecksums：校验 IPv4 头与 UDP/TCP 校验和（IPv4 UDP 校验和为 0 视为合法）。
public func VerifyIPPacketChecksums(pkt: Array<Byte>): Bool {
    if (pkt.size < 20) {
        return false
    }
    let ver = Int64(UInt32(pkt[0])) >> 4
    if (ver == 4) {
        let ihl = Int64(UInt32(pkt[0]) & 0x0f) * 4
        if (ihl < 20 || ihl > pkt.size) {
            return false
        }
        if (foldChecksum(sum16(pkt, 0, ihl)) != 0xffff) {
            return false
        }
        let total = be16(pkt, 2)
        if (total > pkt.size || total < ihl) {
            return false
        }
        let proto = Int64(UInt32(pkt[9]))
        return verifyL4Checksum(4, pkt, ihl, total, proto)
    }
    if (ver == 6) {
        if (pkt.size < 40) {
            return false
        }
        let total = 40 + be16(pkt, 4)
        if (total > pkt.size) {
            return false
        }
        let proto = Int64(UInt32(pkt[6]))
        return verifyL4Checksum(6, pkt, 40, total, proto)
    }
    return false
}

func verifyL4Checksum(version: Int64, pkt: Array<Byte>, l4: Int64, total: Int64, proto: Int64): Bool {
    if (proto == ProtoUDP) {
        if (l4 + 8 > total) {
            return false
        }
        let cs = be16(pkt, l4 + 6)
        if (version == 4 && cs == 0) {
            return true
        }
        var pseudo: Int64 = 0
        if (version == 4) {
            pseudo += sum16(pkt, 12, 16) + sum16(pkt, 16, 20)
        } else {
            pseudo += sum16(pkt, 8, 24) + sum16(pkt, 24, 40)
        }
        pseudo += ProtoUDP + (total - l4)
        return foldChecksum(pseudo + sum16(pkt, l4, total)) == 0xffff
    }
    if (proto == ProtoTCP) {
        if (l4 + 20 > total) {
            return false
        }
        var pseudo: Int64 = 0
        if (version == 4) {
            pseudo += sum16(pkt, 12, 16) + sum16(pkt, 16, 20)
        } else {
            pseudo += sum16(pkt, 8, 24) + sum16(pkt, 24, 40)
        }
        pseudo += ProtoTCP + (total - l4)
        return foldChecksum(pseudo + sum16(pkt, l4, total)) == 0xffff
    }
    return true
}

// TcpSynAcker：M2a 最小握手助手——SYN（不带 ACK）回 SYN+ACK。
public class TcpSynAcker {
    public var ServerIsn: Int64

    public init(serverIsn!: Int64 = 0x13572468) {
        this.ServerIsn = serverIsn
    }

    public func Respond(req: TcpSegment): Option<Array<Byte>> {
        if ((req.Flags & TcpFlagSYN) == 0 || (req.Flags & TcpFlagACK) != 0) {
            return None
        }
        return Some(BuildTcpResponse(req, this.ServerIsn, req.Seq + 1,
            TcpFlagSYN | TcpFlagACK, 65535, Array<Byte>(0, repeat: 0)))
    }
}

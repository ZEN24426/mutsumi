package mutsumi_proto.transport.vless

// 对照 metacubex/sing-vmess v0.2.5 packetaddr/{packetaddr.go,conn.go}
// （mihomo vless packet-encoding=packetaddr 路径）。
// packetaddr：UDP over vless 的"顺序包"协议——vless 请求头指向
// SeqPacketMagicAddress:443，每个 UDP 包内容前缀
// [atyp 0x01=IPv4/0x02=IPv6][IP][port BE16]（地址先行，port 后置——
// packetaddr serializer 未启 PortThenAddress，异 XUDP 的端口先行）。
// 差异：
//   - 上游 packetaddr.PacketConn 泛化包装 N.NetPacketConn（UDP socket 或
//     bind conn）；MiaoMeng vless 出站组合固定为内层 vlessPacketConn，
//     本类按该组合实现（inner WriteTo 忽略 addr，帧承载
//     [atyp][IP][port][payload]）；
//   - [-] FQDN（上游 serializer 未注册 Fqdn family 同语义拒绝）。

import std.collection.ArrayList

import mutsumi_base.common.net
import mutsumi_base.common.netip

// SeqPacketMagicAddress 对照上游 packetaddr.SeqPacketMagicAddress。
public let SeqPacketMagicAddress: String = "sp.packet-addr.v2fly.arpa"

// packetaddr atyp（注意：IPv6=2，异 vless 主协议的 3）
public const PACKETADDR_ATYP_IPV4: Byte = 0x01
public const PACKETADDR_ATYP_IPV6: Byte = 0x02

// SerializePacket：[atyp][IP][port BE16][payload]
// （对照 packetaddr.AddressSerializer.WriteAddrPort + payload 拼接；
// FQDN 报错）。
public func SerializePacket(addr: net.UDPAddr, payload: Array<Byte>,
    offset: Int64, length: Int64): (Array<Byte>, Option<Exception>) {
    let ip = addr.IP
    var atyp: Byte = PACKETADDR_ATYP_IPV4
    var addrBytes: Array<Byte>
    if (ip.Is4()) {
        atyp = PACKETADDR_ATYP_IPV4
        addrBytes = ip.AsSlice()
    } else if (ip.Is6()) {
        // sing 严格 Is4 家族选择：4-in-6 走 IPv6 家族（16B，不 unmap）
        atyp = PACKETADDR_ATYP_IPV6
        addrBytes = ip.As16()
    } else {
        return (Array<Byte>(0, repeat: 0),
            Some(Exception("packetaddr: fqdn unsupported")))
    }
    // [atyp][IP][port BE16][payload] 一次性组装
    let total = 1 + addrBytes.size + 2 + length
    let out = Array<Byte>(total, repeat: 0)
    out[0] = atyp
    out[1..(1 + addrBytes.size)] = addrBytes[0..addrBytes.size]
    let poff = 1 + addrBytes.size
    out[poff] = UInt8((UInt32(addr.Port) >> 8) & 0xff)
    out[poff + 1] = UInt8(UInt32(addr.Port) & 0xff)
    out[(poff + 2)..total] = payload[offset..(offset + length)]
    return (out, None)
}

// DeserializePacket：解析 [atyp][IP][port BE16] 前缀，
// 返回 (addr, payload 起 offset, 错误)。
public func DeserializePacket(data: Array<Byte>,
    offset: Int64): (net.UDPAddr, Int64, Option<Exception>) {
    if (offset >= data.size) {
        return (net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)), 0),
            offset, Some(Exception("packetaddr: short packet")))
    }
    let atyp = data[offset]
    if (atyp == PACKETADDR_ATYP_IPV4) {
        if (offset + 7 > data.size) {
            return (net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)), 0),
                offset, Some(Exception("packetaddr: short packet")))
        }
        let ip = netip.AddrFrom4(Array<Byte>(4, { i => data[offset + 1 + i] }))
        let port = UInt16(Int64(data[offset + 5]) << 8 | Int64(data[offset + 6]))
        return (net.UDPAddr(ip, port), offset + 7, None)
    }
    if (atyp == PACKETADDR_ATYP_IPV6) {
        if (offset + 19 > data.size) {
            return (net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)), 0),
                offset, Some(Exception("packetaddr: short packet")))
        }
        // Unwrap：4-in-6 解包为 v4（对照上游 destination.Unwrap()）
        let ip = netip.AddrFrom16(Array<Byte>(16, { i => data[offset + 1 + i] })).Unmap()
        let port = UInt16(Int64(data[offset + 17]) << 8 | Int64(data[offset + 18]))
        return (net.UDPAddr(ip, port), offset + 19, None)
    }
    return (net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)), 0),
        offset, Some(Exception("packetaddr: invalid atyp")))
}

// PacketAddrConn：packetaddr 包装（内层 vlessPacketConn）。
public class PacketAddrConn <: net.PacketConn {
    private let pc: net.PacketConn // 内层：vlessPacketConn（帧承载全部内容）
    private let bindAddr: net.UDPAddr // 结构对齐保留；内层 WriteTo 忽略 addr

    public init(pc: net.PacketConn, bindAddr: net.UDPAddr) {
        this.pc = pc
        this.bindAddr = bindAddr
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        // addr → (ip, port)（仅 UDPAddr；其余报错）
        let (uaddr, aerr) = addrToUDPAddr(addr)
        if (aerr.isSome()) {
            return (0, aerr)
        }
        let (pkt, serr) = SerializePacket(uaddr, buffer, offset, length)
        if (serr.isSome()) {
            return (0, serr)
        }
        return pc.WriteTo(pkt, 0, pkt.size, bindAddr)
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64,
        length: Int64): (Int64, net.Addr, Option<Exception>) {
        let (n, _, err) = pc.ReadFrom(buffer, offset, length)
        if (err.isSome()) {
            return (n, bindAddr, err)
        }
        let (uaddr, poff, derr) = DeserializePacket(buffer, offset)
        if (derr.isSome()) {
            return (0, bindAddr, derr)
        }
        // payload 就地前移（[atyp][IP][port] 头剥除）
        let payloadLen = n - (poff - offset)
        var i: Int64 = 0
        while (i < payloadLen) {
            buffer[offset + i] = buffer[poff + i]
            i += 1
        }
        return (payloadLen, uaddr, None)
    }

    public func LocalAddr(): net.Addr {
        return pc.LocalAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        pc.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        pc.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        pc.SetWriteDeadline(t)
    }

    public func Close(): Unit {
        pc.Close()
    }
}

// addrToUDPAddr：net.Addr → net.UDPAddr（仅 UDPAddr；其余报错）。
func addrToUDPAddr(addr: net.Addr): (net.UDPAddr, Option<Exception>) {
    if (let Some(ua) <- (addr as net.UDPAddr)) {
        return (ua, None)
    }
    return (net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)), 0),
        Some(Exception("packetaddr: invalid addr type")))
}

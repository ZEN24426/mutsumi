package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/util.go。
// 差异：
//   - serializesSocksAddr 的 socks5.Atyp* 常量（1/3/4）与 C.Atyp* 同值，
//     此处直接使用字面量并注明；
//   - resolveUDPAddr 错误返回 (零值 UDPAddr, Some(err))（Go 返回 nil, err）。

import std.collection.ArrayList
import std.convert.*

import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.resolver
import mutsumi_contract.constant

// serializesSocksAddr：按 SOCKS5 地址格式序列化 metadata 目标地址。
// atyp：1=IPv4、3=DomainName、4=IPv6（socks5.Atyp* 与 C.Atyp* 同值）。
func serializesSocksAddr(metadata: constant.Metadata): Array<Byte> {
    let out = ArrayList<Byte>()
    let addrType = metadata.ToAddrType()
    let p = Int64(metadata.DstPort)
    match (addrType) {
        case constant.AddrType.AtypDomainName =>
            out.add(UInt8(3)) // socks5.AtypDomainName
            let host = metadata.Host.toArray()
            out.add(UInt8(host.size))
            for (b in host) {
                out.add(b)
            }
        case constant.AddrType.AtypIPv4 =>
            out.add(UInt8(1)) // socks5.AtypIPv4
            for (b in metadata.DstIP.AsSlice()) {
                out.add(b)
            }
        case constant.AddrType.AtypIPv6 =>
            out.add(UInt8(4)) // socks5.AtypIPv6
            for (b in metadata.DstIP.AsSlice()) {
                out.add(b)
            }
    }
    out.add(UInt8((p >> 8) & 0xff))
    out.add(UInt8(p & 0xff))
    return out.toArray()
}

// resolveIPWithResolver：按 DNSPrefer 分派解析。
public func resolveIPWithResolver(ctx: context.Context, host: String, prefer: constant.DNSPrefer,
        r: Option<resolver.Resolver>): (netip.Addr, Option<Exception>) {
    match (prefer) {
        case constant.DNSPrefer.IPv4Only =>
            return resolver.ResolveIPv4WithResolver(ctx, host, r)
        case constant.DNSPrefer.IPv6Only =>
            return resolver.ResolveIPv6WithResolver(ctx, host, r)
        case constant.DNSPrefer.IPv6Prefer =>
            return resolver.ResolveIPPrefer6WithResolver(ctx, host, r)
        case _ =>
            return resolver.ResolveIPWithResolver(ctx, host, r)
    }
}

// resolveUDPAddr：解析 UDP 地址（socks5/http 等出站拨号用）。
public func resolveUDPAddr(ctx: context.Context, network: String, address: String,
        prefer: constant.DNSPrefer): (net.UDPAddr, Option<Exception>) {
    let hp = net.SplitHostPort(address)
    let (ip0, rerr) = resolveIPWithResolver(ctx, hp.Host, prefer, resolver.ProxyServerHostResolver)
    if (rerr.isSome()) {
        return (net.UDPAddr(netip.Addr(), 0), rerr)
    }
    // 我们的 resolver 返回前总是 unmap，此处无需再 unmap（对照 Go 注释：
    // 4in6 地址会让 sing 系代码出现怪异行为）
    let (ip, portStr) = resolver.LookupIP4P(ip0, hp.Port)
    let portOpt = UInt16.tryParse(portStr)
    match (portOpt) {
        case Some(port) =>
            return (net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port)), None)
        case None =>
            return (net.UDPAddr(netip.Addr(), 0), Some(Exception("invalid port: ${portStr}")))
    }
}

// safeConnClose：出错时关闭连接。
public func safeConnClose(c: net.Conn, err: Option<Exception>): Unit {
    if (err.isSome()) {
        c.Close()
    }
}

package mutsumi_core.tunnel

// 对照 mihomo tunnel/dns_dialer.go。
// WARNING: all function in this file should only be using in dns module
// （dns/client.cj 经 tunnel.NewDNSDialer 使用）。
// 差异：
//   - Go 闭包局部可变（proxyAdapter/rule/opts）→ 显式 var 局部；
//   - ProxyAdapter.DialContext/ListenPacketContext 直接抛异常 → try-catch
//     转 (Option, Option<Exception>) 契约；
//   - RULES 路径接本包 ResolveMetadata（十四批精简版返回 not supported，
//     本批消除该差异）；
//   - metadata.UDPAddr() 返回 Option（Go *net.UDPAddr 可为 nil）：BindPacketConn
//     包装前 None 守卫报错（UDP 路径前置 Resolved 守卫，正常不可达）。

import std.collection.ArrayList

import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_core.component.resolver
import mutsumi_contract.constant
import mutsumi_core.tunnel.statistic

public const DnsRespectRules: String = "RULES"

// DNSDialer DNS 模块专用拨号器（本文件函数仅限 dns 模块使用）
public class DNSDialer {
    let r: Option<resolver.Resolver>
    let proxyAdapter: Option<constant.ProxyAdapter>
    let proxyName: String

    public init(r!: Option<resolver.Resolver>, proxyAdapter!: Option<constant.ProxyAdapter>, proxyName!: String) {
        this.r = r
        this.proxyAdapter = proxyAdapter
        this.proxyName = proxyName
    }

    public func DialContext(ctx: context.Context, network: String, addr: String): (Option<net.Conn>, Option<Exception>) {
        let r0 = r
        var paOpt: Option<constant.ProxyAdapter> = proxyAdapter
        let proxyName0 = proxyName
        let opts = ArrayList<dialer.DialOption>()
        var rule: Option<constant.Rule> = None
        let metadata = constant.Metadata()
        metadata.NetWork = constant.NetWork.TCP
        metadata.Type = constant.Type.INNER
        metadata.SetRemoteAddress(addr) // tcp can resolve host by remote

        if (!network.contains("tcp")) {
            metadata.NetWork = constant.NetWork.UDP
            if (!metadata.Resolved()) {
                // udp must resolve host first
                let (dstIP, rerr) = resolver.ResolveIPWithResolver(ctx, metadata.Host, r0)
                if (rerr.isSome()) {
                    return (None, rerr)
                }
                metadata.DstIP = dstIP
            }
        }

        if (paOpt.isNone() && proxyName0.size != 0) {
            if (proxyName0 == DnsRespectRules) {
                if (!metadata.Resolved()) {
                    // resolve here before resolveMetadata to avoid its inner resolver.ResolveIP
                    let (dstIP, rerr) = resolver.ResolveIPWithResolver(ctx, metadata.Host, r0)
                    if (rerr.isSome()) {
                        return (None, rerr)
                    }
                    metadata.DstIP = dstIP
                }
                let (pOpt, ruleOpt, rerr) = ResolveMetadata(metadata)
                if (rerr.isSome()) {
                    return (None, rerr)
                }
                if (pOpt.isNone()) {
                    return (None, Some(Exception("proxy not found")))
                }
                paOpt = Some(pOpt.getOrThrow())
                rule = ruleOpt
            } else {
                let proxies = Proxies()
                match (proxies.get(proxyName0)) {
                    case Some(p) =>
                        paOpt = Some(p)
                        metadata.SpecialProxy = proxyName0 // just for log
                    case None =>
                        opts.add(dialer.WithInterface(proxyName0))
                }
            }
        }

        if (metadata.NetWork == constant.NetWork.TCP) {
            match (paOpt) {
                case None =>
                    match (r0) {
                        case Some(rr) =>
                            opts.add(dialer.WithResolver(rr))
                        case None =>
                            ()
                    }
                    return dialer.DialContext(ctx, network, addr, opts.toArray())
                case Some(pa) =>
                    if (pa.IsL3Protocol(metadata)) { // L3 proxy should resolve domain before to avoid loopback
                        if (!metadata.Resolved()) {
                            let (dstIP, rerr) = resolver.ResolveIPWithResolver(ctx, metadata.Host, r0)
                            if (rerr.isSome()) {
                                return (None, rerr)
                            }
                            metadata.DstIP = dstIP
                        }
                        metadata.Host = "" // clear host to avoid double resolve in proxy
                    }

                    let conn: constant.Conn
                    try {
                        conn = pa.DialContext(ctx, metadata)
                    } catch (e: Exception) {
                        logMetadataErr(metadata, rule, pa, e)
                        return (None, Some(e))
                    }
                    logMetadata(metadata, rule, conn)

                    let tracked = statistic.NewTCPTracker(conn, statistic.DefaultManager, metadata, rule, 0, 0, false)

                    return (Some(tracked), None)
            }
        } else {
            match (paOpt) {
                case None =>
                    return dialer.DialContext(ctx, network, metadata.AddrPort().toString(), opts.toArray())
                case Some(pa) =>
                    if (!pa.SupportUDP()) {
                        return (None, Some(Exception("proxy adapter [${pa.Name()}] UDP is not supported")))
                    }

                    let packetConn: constant.PacketConn
                    try {
                        packetConn = pa.ListenPacketContext(ctx, metadata)
                    } catch (e: Exception) {
                        logMetadataErr(metadata, rule, pa, e)
                        return (None, Some(e))
                    }
                    logMetadata(metadata, rule, packetConn)

                    let tracked = statistic.NewUDPTracker(packetConn, statistic.DefaultManager, metadata, rule, 0, 0, false)

                    match (metadata.UDPAddr()) {
                        case Some(ua) =>
                            return (Some(net.NewBindPacketConn(tracked, ua)), None)
                        case None =>
                            return (None, Some(Exception("dns dialer: metadata udp addr invalid")))
                    }
            }
        }
        return (None, None) // 不可达
    }

    public func ListenPacket(ctx: context.Context, network: String, addr: String): (Option<net.PacketConn>, Option<Exception>) {
        let r0 = r
        var paOpt: Option<constant.ProxyAdapter> = proxyAdapter
        let proxyName0 = proxyName
        let opts = ArrayList<dialer.DialOption>()
        let metadata = constant.Metadata()
        metadata.NetWork = constant.NetWork.UDP
        metadata.Type = constant.Type.INNER
        metadata.SetRemoteAddress(addr)

        if (!metadata.Resolved()) {
            // udp must resolve host first
            let (dstIP, rerr) = resolver.ResolveIPWithResolver(ctx, metadata.Host, r0)
            if (rerr.isSome()) {
                return (None, rerr)
            }
            metadata.DstIP = dstIP
        }

        var rule: Option<constant.Rule> = None
        if (paOpt.isNone()) {
            if (proxyName0 == DnsRespectRules) {
                let (pOpt, ruleOpt, rerr) = ResolveMetadata(metadata)
                if (rerr.isSome()) {
                    return (None, rerr)
                }
                if (pOpt.isNone()) {
                    return (None, Some(Exception("proxy not found")))
                }
                paOpt = Some(pOpt.getOrThrow())
                rule = ruleOpt
            } else {
                let proxies = Proxies()
                match (proxies.get(proxyName0)) {
                    case Some(p) =>
                        paOpt = Some(p)
                        metadata.SpecialProxy = proxyName0 // just for log
                    case None =>
                        opts.add(dialer.WithInterface(proxyName0))
                }
            }
        }

        match (paOpt) {
            case None =>
                return dialer.NewDialer(opts.toArray()).ListenPacket(ctx, network, "", metadata.AddrPort())
            case Some(pa) =>
                if (!pa.SupportUDP()) {
                    return (None, Some(Exception("proxy adapter [${pa.Name()}] UDP is not supported")))
                }

                let packetConn: constant.PacketConn
                try {
                    packetConn = pa.ListenPacketContext(ctx, metadata)
                } catch (e: Exception) {
                    logMetadataErr(metadata, rule, pa, e)
                    return (None, Some(e))
                }
                logMetadata(metadata, rule, packetConn)

                let tracked = statistic.NewUDPTracker(packetConn, statistic.DefaultManager, metadata, rule, 0, 0, false)

                return (Some(tracked), None)
        }
    }
}

// NewDNSDialer 对照 Go NewDNSDialer
public func NewDNSDialer(
    r: Option<resolver.Resolver>,
    proxyAdapter: Option<constant.ProxyAdapter>,
    proxyName: String,
): DNSDialer {
    return DNSDialer(r: r, proxyAdapter: proxyAdapter, proxyName: proxyName)
}

package mutsumi_core.component.resolver

// SystemResolverImpl：SystemResolver 的 std.net 实现。
// mihomo 中 SystemResolver 在 dns 模块初始化（包装系统解析器）；
// Cangjie 无 net.DefaultResolver 对应物，这里直接用 std.net
// IPAddress.resolve 充当系统解析（Cangjie 特有实现，第十四批 dns
// 模块移植后可按需替换）。

import std.collection.ArrayList
import std.net.IPAddress

import mutsumi_base.common.context.Context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.netip

public class SystemResolverImpl <: Resolver {
    public init() {
    }

    // lookupIP 按网络类型过滤系统解析结果；kind: "ip"/"ip4"/"ip6"
    private func lookupIP(host: String, kind: String): (Array<netip.Addr>, Option<Exception>) {
        let out = ArrayList<netip.Addr>()
        try {
            for (a in IPAddress.resolve(host)) {
                match (netip.ParseAddr(a.toString())) {
                    case Some(ip) =>
                        let u = ip.Unmap()
                        if (kind == "ip4" && !u.Is4()) {
                            continue
                        }
                        if (kind == "ip6" && !u.Is6()) {
                            continue
                        }
                        out.add(u)
                    case None =>
                        ()
                }
            }
        } catch (e: Exception) {
            return (Array<netip.Addr>(), Some(e))
        }
        if (out.size == 0) {
            return (Array<netip.Addr>(), Some(ErrIPNotFound(host)))
        }
        return (out.toArray(), None)
    }

    public func LookupIP(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>) {
        return lookupIP(host, "ip")
    }

    public func LookupIPv4(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>) {
        return lookupIP(host, "ip4")
    }

    public func LookupIPv6(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>) {
        return lookupIP(host, "ip6")
    }

    public func ResolveECH(ctx: Context, host: String): (Array<UInt8>, Option<Exception>) {
        // std.net 无 ECH 能力
        return (Array<UInt8>(), Some(Exception("ResolveECH: not supported by system resolver")))
    }

    public func ExchangeContext(ctx: Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        return (None, Some(Exception("ExchangeContext: not supported by system resolver")))
    }

    public func Invalid(): Bool {
        return true
    }

    public func ClearCache(): Unit {
    }

    public func ResetConnection(): Unit {
    }
}

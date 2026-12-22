package mutsumi_core.component.resolver

// 对照 mihomo component/resolver/resolver.go。
// 差异：
//   - Go 包级变量 DefaultResolver/ProxyServerHostResolver/DirectHostResolver/
//     SystemResolver 为接口零值 nil，dns 模块初始化时赋值；Cangjie 用
//     Option<Resolver> 表达，未初始化时走 SystemResolver 兜底分支
//     （默认预置 SystemResolverImpl，见 systemresolver.cj）。
//   - Go 错误哨兵（ErrIPNotFound 等）经 errors.Is 判别；Cangjie 用异常
//     子类承载同一身份，包装场景（"%w: %s"）经带参构造保留类别。
//   - randv2.IntN → 本包 randIntN（std.random）。

import std.collection.ArrayList
import std.random.Random

import mutsumi_base.common.context.Context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.netip
import mutsumi_base.common.utils
import mutsumi_core.component.trie

// DefaultResolver 目标是解析 IP
public var DefaultResolver: Option<Resolver> = None

// ProxyServerHostResolver 为代理服务器主机名解析 IP；仅当 DefaultResolver
// 为 nil 时为 nil
public var ProxyServerHostResolver: Option<Resolver> = None

// DirectHostResolver 为直连出站主机名解析 IP；仅当 DefaultResolver 为
// nil 时为 nil
public var DirectHostResolver: Option<Resolver> = None

// DirectHostResolverSameAsDefault：DirectHostResolver 与 DefaultResolver 是否
// 同一实例。Go 在 outbound/direct.go 用指针比较（!=），Cangjie 无引用相等
// 操作符，由赋值方（executor，对照 executor.go:298 DirectHostResolver =
// r.Resolver 同对象分支）置 true；双 nil 情形由 Differs 函数兜底。
public var DirectHostResolverSameAsDefault: Bool = false

// DirectHostResolverDiffersDefault：对齐 Go `DirectHostResolver != DefaultResolver`。
public func DirectHostResolverDiffersDefault(): Bool {
    if (DefaultResolver.isNone() && DirectHostResolver.isNone()) {
        return false // 双 nil：Go nil != nil 为 false
    }
    return !DirectHostResolverSameAsDefault
}

// SystemResolver 恒用系统 DNS，由 dns 模块初始化（此处预置 std.net 实现）
public var SystemResolver: Option<Resolver> = Some(SystemResolverImpl())

// DisableIPv6 表示不解析 IPv6 主机（默认 true）
public var DisableIPv6: Bool = true

// DefaultHosts 目标是解析 hosts
public var DefaultHosts: Hosts = NewHosts(trie.DomainTrie<HostValue>())

// DefaultDNSTimeout 默认 DNS 请求超时（毫秒，对照 Go 5s）
public let DefaultDNSTimeout: Int64 = 5000

// 错误哨兵（对照 Go ErrIPNotFound/ErrIPVersion/ErrIPv6Disabled）
public class ErrIPNotFound <: Exception {
    public init() {
        super("couldn't find ip")
    }

    // 对照 Go fmt.Errorf("%w: %s", ErrIPNotFound, host)：保留类别并附主机名
    public init(host: String) {
        super("couldn't find ip: ${host}")
    }
}

public class ErrIPVersion <: Exception {
    public init() {
        super("ip version error")
    }
}

public class ErrIPv6Disabled <: Exception {
    public init() {
        super("ipv6 disabled")
    }
}

// Resolver 完整解析接口（对照 Go resolver.Resolver）
public interface Resolver {
    func LookupIP(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>)
    func LookupIPv4(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>)
    func LookupIPv6(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>)
    func ResolveECH(ctx: Context, host: String): (Array<UInt8>, Option<Exception>)
    func ExchangeContext(ctx: Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>)
    func Invalid(): Bool
    func ClearCache(): Unit
    func ResetConnection(): Unit
}

// randIntN 返回 [0, n) 均匀随机数（对照 randv2.IntN）
func randIntN(n: Int64): Int64 {
    if (n <= 0) {
        return 0
    }
    return Int64(Random().nextUInt64() % UInt64(n))
}

// LookupIPv4WithResolver 同 LookupIPv4，但指定解析器
public func LookupIPv4WithResolver(ctx: Context, host: String, r: Option<Resolver>): (Array<netip.Addr>, Option<Exception>) {
    match (DefaultHosts.Search(host, false)) {
        case (Some(node), true) =>
            let addrs = utils.Filter(node.IPs, { ip: netip.Addr =>
                ip.Is4()
            })
            if (addrs.size > 0) {
                return (addrs, None)
            }
        case _ =>
            ()
    }

    match (netip.ParseAddr(host)) {
        case Some(p) =>
            let ip = p.Unmap()
            if (ip.Is4()) {
                return ([ip], None)
            }
            return (Array<netip.Addr>(), Some(ErrIPVersion()))
        case None =>
            ()
    }

    match (r) {
        case Some(rr) =>
            if (rr.Invalid()) {
                return rr.LookupIPv4(ctx, host)
            }
        case None =>
            ()
    }

    match (SystemResolver) {
        case Some(sr) =>
            return sr.LookupIPv4(ctx, host)
        case None =>
            return (Array<netip.Addr>(), Some(ErrIPNotFound()))
    }
}

// LookupIPv4 按主机名返回 IPv4 列表
public func LookupIPv4(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>) {
    return LookupIPv4WithResolver(ctx, host, DefaultResolver)
}

// ResolveIPv4WithResolver 同 ResolveIPv4，但指定解析器
public func ResolveIPv4WithResolver(ctx: Context, host: String, r: Option<Resolver>): (netip.Addr, Option<Exception>) {
    let (ips, err) = LookupIPv4WithResolver(ctx, host, r)
    if (err.isSome()) {
        return (netip.Addr(), err)
    }
    if (ips.size == 0) {
        return (netip.Addr(), Some(ErrIPNotFound(host)))
    }
    return (ips[randIntN(ips.size)], None)
}

// ResolveIPv4 按主机名返回单个 IPv4
public func ResolveIPv4(ctx: Context, host: String): (netip.Addr, Option<Exception>) {
    return ResolveIPv4WithResolver(ctx, host, DefaultResolver)
}

// LookupIPv6WithResolver 同 LookupIPv6，但指定解析器
public func LookupIPv6WithResolver(ctx: Context, host: String, r: Option<Resolver>): (Array<netip.Addr>, Option<Exception>) {
    if (DisableIPv6) {
        return (Array<netip.Addr>(), Some(ErrIPv6Disabled()))
    }

    match (DefaultHosts.Search(host, false)) {
        case (Some(node), true) =>
            let addrs = utils.Filter(node.IPs, { ip: netip.Addr =>
                ip.Is6()
            })
            if (addrs.size > 0) {
                return (addrs, None)
            }
        case _ =>
            ()
    }

    match (netip.ParseAddr(host)) {
        case Some(p) =>
            let ip = p.Unmap()
            if (ip.Is6()) {
                return ([ip], None)
            }
            return (Array<netip.Addr>(), Some(ErrIPVersion()))
        case None =>
            ()
    }

    match (r) {
        case Some(rr) =>
            if (rr.Invalid()) {
                return rr.LookupIPv6(ctx, host)
            }
        case None =>
            ()
    }

    match (SystemResolver) {
        case Some(sr) =>
            return sr.LookupIPv6(ctx, host)
        case None =>
            return (Array<netip.Addr>(), Some(ErrIPNotFound()))
    }
}

// LookupIPv6 按主机名返回 IPv6 列表
public func LookupIPv6(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>) {
    return LookupIPv6WithResolver(ctx, host, DefaultResolver)
}

// ResolveIPv6WithResolver 同 ResolveIPv6，但指定解析器
public func ResolveIPv6WithResolver(ctx: Context, host: String, r: Option<Resolver>): (netip.Addr, Option<Exception>) {
    let (ips, err) = LookupIPv6WithResolver(ctx, host, r)
    if (err.isSome()) {
        return (netip.Addr(), err)
    }
    if (ips.size == 0) {
        return (netip.Addr(), Some(ErrIPNotFound(host)))
    }
    return (ips[randIntN(ips.size)], None)
}

// ResolveIPv6 按主机名返回单个 IPv6
public func ResolveIPv6(ctx: Context, host: String): (netip.Addr, Option<Exception>) {
    return ResolveIPv6WithResolver(ctx, host, DefaultResolver)
}

// LookupIPWithResolver 同 LookupIP，但指定解析器
public func LookupIPWithResolver(ctx: Context, host: String, r: Option<Resolver>): (Array<netip.Addr>, Option<Exception>) {
    match (DefaultHosts.Search(host, false)) {
        case (Some(node), true) =>
            return (node.IPs, None)
        case _ =>
            ()
    }

    match (r) {
        case Some(rr) =>
            if (rr.Invalid()) {
                if (DisableIPv6) {
                    return rr.LookupIPv4(ctx, host)
                }
                return rr.LookupIP(ctx, host)
            }
        case None =>
            ()
    }
    if (DisableIPv6) {
        return LookupIPv4WithResolver(ctx, host, r)
    }

    match (netip.ParseAddr(host)) {
        case Some(p) =>
            return ([p.Unmap()], None)
        case None =>
            ()
    }

    match (SystemResolver) {
        case Some(sr) =>
            return sr.LookupIP(ctx, host)
        case None =>
            return (Array<netip.Addr>(), Some(ErrIPNotFound()))
    }
}

// LookupIP 按主机名返回 IP 列表
public func LookupIP(ctx: Context, host: String): (Array<netip.Addr>, Option<Exception>) {
    return LookupIPWithResolver(ctx, host, DefaultResolver)
}

// ResolveIPWithResolver 同 ResolveIP，但指定解析器
public func ResolveIPWithResolver(ctx: Context, host: String, r: Option<Resolver>): (netip.Addr, Option<Exception>) {
    let (ips, err) = LookupIPWithResolver(ctx, host, r)
    if (err.isSome()) {
        return (netip.Addr(), err)
    }
    if (ips.size == 0) {
        return (netip.Addr(), Some(ErrIPNotFound(host)))
    }
    let (ipv4s, ipv6s) = SortationAddr(ips)
    if (ipv4s.size > 0) {
        return (ipv4s[randIntN(ipv4s.size)], None)
    }
    return (ipv6s[randIntN(ipv6s.size)], None)
}

// ResolveIP 按主机名返回 IP，优先 IPv4
public func ResolveIP(ctx: Context, host: String): (netip.Addr, Option<Exception>) {
    return ResolveIPWithResolver(ctx, host, DefaultResolver)
}

// ResolveIPPrefer6WithResolver 同 ResolveIPPrefer6，但指定解析器
public func ResolveIPPrefer6WithResolver(ctx: Context, host: String, r: Option<Resolver>): (netip.Addr, Option<Exception>) {
    let (ips, err) = LookupIPWithResolver(ctx, host, r)
    if (err.isSome()) {
        return (netip.Addr(), err)
    }
    if (ips.size == 0) {
        return (netip.Addr(), Some(ErrIPNotFound(host)))
    }
    let (ipv4s, ipv6s) = SortationAddr(ips)
    if (ipv6s.size > 0) {
        return (ipv6s[randIntN(ipv6s.size)], None)
    }
    return (ipv4s[randIntN(ipv4s.size)], None)
}

// ResolveIPPrefer6 按主机名返回 IP，优先 IPv6
public func ResolveIPPrefer6(ctx: Context, host: String): (netip.Addr, Option<Exception>) {
    return ResolveIPPrefer6WithResolver(ctx, host, DefaultResolver)
}

// ResolveECHWithResolver 同 ResolveECH，但指定解析器
public func ResolveECHWithResolver(ctx: Context, host: String, r: Option<Resolver>): (Array<UInt8>, Option<Exception>) {
    match (r) {
        case Some(rr) =>
            if (rr.Invalid()) {
                return rr.ResolveECH(ctx, host)
            }
        case None =>
            ()
    }
    match (SystemResolver) {
        case Some(sr) =>
            return sr.ResolveECH(ctx, host)
        case None =>
            return (Array<UInt8>(), Some(ErrIPNotFound()))
    }
}

// ResolveECH 按主机名解析 ECH 配置
public func ResolveECH(ctx: Context, host: String): (Array<UInt8>, Option<Exception>) {
    return ResolveECHWithResolver(ctx, host, DefaultResolver)
}

// ClearCache 清空解析缓存
public func ClearCache(): Unit {
    match (DefaultResolver) {
        case Some(r) =>
            spawn {
                r.ClearCache()
            }
        case None =>
            ()
    }
    match (SystemResolver) {
        case Some(sr) =>
            spawn {
                sr.ClearCache()
            }
        case None =>
            ()
    }
}

// ResetConnection 重置底层连接
public func ResetConnection(): Unit {
    match (DefaultResolver) {
        case Some(r) =>
            spawn {
                r.ResetConnection()
            }
        case None =>
            ()
    }
    match (SystemResolver) {
        case Some(sr) =>
            spawn {
                sr.ResetConnection()
            }
        case None =>
            ()
    }
}

// SortationAddr 把 IP 列表分为 (IPv4, IPv6) 两组
public func SortationAddr(ips: Array<netip.Addr>): (Array<netip.Addr>, Array<netip.Addr>) {
    let ipv4s = ArrayList<netip.Addr>()
    let ipv6s = ArrayList<netip.Addr>()
    for (v in ips) {
        if (v.Unmap().Is4()) {
            ipv4s.add(v)
        } else {
            ipv6s.add(v)
        }
    }
    return (ipv4s.toArray(), ipv6s.toArray())
}

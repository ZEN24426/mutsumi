// DNS Resolver 主实现（对照 mihomo dns/resolver.go）
package mutsumi_core.dns

import mutsumi_base.common.arc
import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.lru
import mutsumi_base.common.netip
import mutsumi_base.common.singleflight
import mutsumi_core.component.resolver
import mutsumi_core.component.trie
import mutsumi_contract.constant
import mutsumi_log.log
import std.collection.{ArrayList, HashMap}
import std.time.DateTime

// RetryCounter 对照 Go exchangeWithoutCache 闭包捕获 var retryNum：
// Cangjie lambda 不能捕获 var，用类容器持有可变计数
class RetryCounter {
    private var n: Int64 = 0

    public func next(): Int64 {
        let v = n
        n += 1
        return v
    }
}

// LruDnsCache 用 LruCache 适配 DnsCache 接口
public class LruDnsCache <: DnsCache {
    public let cache: lru.LruCache<String, dnsmsg.Msg>

    public init(cache: lru.LruCache<String, dnsmsg.Msg>) {
        this.cache = cache
    }

    public func GetWithExpire(key: String): (Option<dnsmsg.Msg>, Option<DateTime>) {
        return cache.GetWithExpire(key)
    }

    public func SetWithExpire(key: String, value: dnsmsg.Msg, expire: DateTime): Unit {
        cache.SetWithExpire(key, value, expire)
    }

    public func Clear(): Unit {
        cache.Clear()
    }
}

// ArcDnsCache 用 ARC 适配 DnsCache 接口
public class ArcDnsCache <: DnsCache {
    public let cache: arc.ARC<String, dnsmsg.Msg>

    public init(cache: arc.ARC<String, dnsmsg.Msg>) {
        this.cache = cache
    }

    public func GetWithExpire(key: String): (Option<dnsmsg.Msg>, Option<DateTime>) {
        return cache.GetWithExpire(key)
    }

    public func SetWithExpire(key: String, value: dnsmsg.Msg, expire: DateTime): Unit {
        cache.SetWithExpire(key, value, expire)
    }

    public func Clear(): Unit {
        cache.Clear()
    }
}

// Resolver DNS 解析器（对照 Go *Resolver，实现 resolver.Resolver 接口）
public class Resolver <: resolver.Resolver {
    let ipv6: Bool
    let ipv6TimeoutMs: Int64
    public let mainClients: Array<DnsClient>
    private var fallback: Option<Array<DnsClient>> = None
    private var fallbackDomainFilters: Array<constant.DomainMatcher> = Array<constant.DomainMatcher>()
    private var fallbackIPFilters: Array<constant.IpMatcher> = Array<constant.IpMatcher>()
    private var fallbackLazyQuery: Bool = false
    let group: singleflight.Group<Option<dnsmsg.Msg>> = singleflight.Group<Option<dnsmsg.Msg>>()
    let cache: DnsCache
    private var policy: Array<DnsPolicy> = Array<DnsPolicy>()
    var defaultResolver: Option<Resolver> = None

    public init(
        mainClients!: Array<DnsClient>,
        cache!: DnsCache,
        ipv6!: Bool = false,
        ipv6TimeoutMs!: Int64 = 0,
        policy!: Array<DnsPolicy> = Array<DnsPolicy>(),
    ) {
        this.ipv6 = ipv6
        this.ipv6TimeoutMs = ipv6TimeoutMs
        this.mainClients = mainClients
        this.cache = cache
        this.policy = policy
    }

    // setPolicy/setFallback 供 NewResolver 组装（对照 Go 直接赋值字段）
    public func setPolicy(policy: Array<DnsPolicy>): Unit {
        this.policy = policy
    }

    public func getPolicy(): Array<DnsPolicy> {
        return policy
    }

    public func setFallback(
        fallback: Array<DnsClient>,
        ipFilters: Array<constant.IpMatcher>,
        domainFilters: Array<constant.DomainMatcher>,
        lazyQuery: Bool,
    ): Unit {
        this.fallback = Some(fallback)
        this.fallbackIPFilters = ipFilters
        this.fallbackDomainFilters = domainFilters
        this.fallbackLazyQuery = lazyQuery
    }

    public func LookupIPPrimaryIPv4(ctx: context.Context, host: String): (Array<netip.Addr>, Option<Exception>) {
        let ch = AsyncResult<Array<netip.Addr>>()
        spawn {
            match (lookupIP(ctx, host, dnsmsg.TypeAAAA)) {
                case (ips, None) =>
                    ch.set(ips)
                case (_, Some(_)) =>
                    ch.close()
            }
        }

        let (ips, err) = lookupIP(ctx, host, dnsmsg.TypeA)
        if (err.isNone()) {
            return (ips, None)
        }

        let ipOpt = ch.wait()
        match (ipOpt) {
            case Some(ip) =>
                return (ip, None)
            case None =>
                return (Array<netip.Addr>(), Some(resolver.ErrIPNotFound()))
        }
    }

    public func LookupIP(ctx: context.Context, host: String): (Array<netip.Addr>, Option<Exception>) {
        let ch = AsyncResult<Array<netip.Addr>>()
        spawn {
            match (lookupIP(ctx, host, dnsmsg.TypeAAAA)) {
                case (ips, None) =>
                    ch.set(ips)
                case (_, Some(_)) =>
                    ch.close()
            }
        }

        let (ips, err) = lookupIP(ctx, host, dnsmsg.TypeA)
        let waitIPv6 = if (ipv6TimeoutMs > 0) {
            Duration.millisecond * ipv6TimeoutMs
        } else {
            Duration.millisecond * 100
        }
        let (ipv6sOpt, ended) = ch.waitTimeout(waitIPv6)
        if (!ended) {
            // 对照 Go select <-waitIPv6.C 分支：超时直接返回（忽略 A 查询错误）
            return (ips, None)
        }
        match (ipv6sOpt) {
            case Some(ipv6s) =>
                // ips = append(ips, ipv6s...)
                let out = ArrayList<netip.Addr>()
                for (ip in ips) {
                    out.add(ip)
                }
                for (ip in ipv6s) {
                    out.add(ip)
                }
                return (out.toArray(), None)
            case None =>
                if (err.isSome()) {
                    return (Array<netip.Addr>(), Some(resolver.ErrIPNotFound()))
                }
                return (ips, None)
        }
    }

    // LookupIPv4 request with TypeA
    public func LookupIPv4(ctx: context.Context, host: String): (Array<netip.Addr>, Option<Exception>) {
        return lookupIP(ctx, host, dnsmsg.TypeA)
    }

    // LookupIPv6 request with TypeAAAA
    public func LookupIPv6(ctx: context.Context, host: String): (Array<netip.Addr>, Option<Exception>) {
        return lookupIP(ctx, host, dnsmsg.TypeAAAA)
    }

    func shouldIPFallback(ip: netip.Addr): Bool {
        for (filter in fallbackIPFilters) {
            if (filter.MatchIp(ip)) {
                return true
            }
        }
        return false
    }

    public func ResolveECH(ctx: context.Context, host: String): (Array<UInt8>, Option<Exception>) {
        let query = dnsmsg.Msg()
        query.SetQuestion(dnsmsg.Fqdn(host), dnsmsg.TypeHTTPS)

        let (msgOpt, err) = ExchangeContext(ctx, query)
        if (err.isSome()) {
            return (Array<UInt8>(), err)
        }
        match (msgOpt) {
            case Some(msg) =>
                for (rr in msg.Answer) {
                    match (rr) {
                        case resource: dnsmsg.HTTPS =>
                            for (value in resource.Value) {
                                match (value) {
                                    case echConfig: dnsmsg.SVCBECHConfig =>
                                        return (echConfig.ECH, None)
                                    case _ =>
                                        ()
                                }
                            }
                        case _ =>
                            ()
                    }
                }
            case None =>
                ()
        }
        return (Array<UInt8>(), Some(Exception("no ECH config found in DNS records")))
    }

    // ExchangeContext 带缓存的批量 DNS 请求
    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        if (m.Question.size == 0) {
            return (None, Some(Exception("should have one question at least")))
        }
        let (msgOpt, err, continueFetch) = exchangeContextImpl(ctx, m)
        // 对照 Go defer：continueFetch 或 ctx 超时/取消时后台刷新缓存
        if (continueFetch || isDeadlineOrCanceled(err)) {
            let r = this
            spawn {
                let (bctx, cancel) = context.WithTimeout(context.Background(), Duration.millisecond * resolver.DefaultDNSTimeout)
                let _ = r.exchangeWithoutCache(bctx, m) // ignore result, just for putMsgToCache
                cancel()
            }
        }
        return (msgOpt, err)
    }

    private func exchangeContextImpl(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>, Bool) {
        let q = m.Question[0]
        let domain = msgToDomain(m)
        let (msgOpt, expireTime) = getMsgFromCache(cache, q)
        match (msgOpt) {
            case Some(msg) =>
                let now = nowMs()
                let expireMs = match (expireTime) {
                    case Some(t) =>
                        t.toUnixTimeStamp().toMilliseconds()
                    case None =>
                        0
                }
                log.Debugln("[DNS] cache hit ${domain} --> ${msgToLogString(msg)}, expire at unix ${expireMs / 1000}")
                var continueFetch = false
                if (expireMs < now) {
                    setMsgTTL(msg, 1) // Continue fetch
                    continueFetch = true
                } else {
                    // updating TTL by subtracting common delta time from each DNS record
                    updateMsgTTL(msg, UInt32((expireMs - now) / 1000))
                }
                return (Some(msg), None, continueFetch)
            case None =>
                let (mm, err) = exchangeWithoutCache(ctx, m)
                return (mm, err, false)
        }
    }

    // exchangeWithoutCache 不查缓存的批量 DNS 请求
    func exchangeWithoutCache(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        let q = m.Question[0]
        let retryMax: Int64 = 3
        let retry = RetryCounter()
        let r = this
        let fn: () -> (Option<dnsmsg.Msg>, Option<Exception>) = { =>
            // reset timeout in singleflight
            let (ictx, cancel) = context.WithTimeout(context.Background(), Duration.millisecond * resolver.DefaultDNSTimeout)
            let (result, cacheUse, exErr) = r.exchangeOnce(ictx, m, q)
            cancel()
            if (exErr.isSome()) {
                // 错误路径：借 Msg.Opcode 携带 retryNum（对照 Go）
                let carrier = dnsmsg.Msg()
                carrier.Opcode = retry.next()
                return (Some(carrier), exErr)
            }
            if (cacheUse) {
                match (result) {
                    case Some(rm) =>
                        putMsgToCache(r.cache, q, rm)
                    case None =>
                        ()
                }
            }
            return (result, None)
        }

        let ch = group.DoChan(q.toString(), fn)

        // 对照 Go select{<-ch, <-ctx.Done()}：轮询取数；ctx 到期时先尝试即时取数，
        // 取不到则启动后台重试监视器并返回 ctx.Err()
        var resultOpt = ch.tryDequeue()
        while (resultOpt.isNone()) {
            if (ctx.Done()) {
                resultOpt = ch.tryDequeue()
                if (resultOpt.isNone()) {
                    spawn { // start a retrying monitor in background
                        // dequeue() 阻塞直到 singleflight 出结果
                        let result = ch.dequeue()
                        let shared = result.Shared
                        if (result.Err.isSome() && !shared) {
                            match (result.Val) {
                                case Some(Some(carrier)) =>
                                    if (carrier.Opcode < retryMax) {
                                        r.group.DoChan(q.toString(), fn)
                                    }
                                case _ =>
                                    ()
                            }
                        }
                    }
                    return (None, ctx.Err())
                }
                break
            }
            resultOpt = ch.dequeue(Duration.millisecond * 50)
        }

        let result = resultOpt.getOrThrow()
        let shared = result.Shared
        if (result.Err.isSome() && !shared) {
            match (result.Val) {
                case Some(Some(carrier)) =>
                    if (carrier.Opcode < retryMax) { // retry
                        group.DoChan(q.toString(), fn)
                    }
                case _ =>
                    ()
            }
        }

        if (result.Err.isNone()) {
            match (result.Val) {
                case Some(Some(msg)) =>
                    if (shared) {
                        return (Some(msg.Copy()), None)
                    }
                    return (Some(msg), None)
                case _ =>
                    return (None, None)
            }
        }
        return (None, result.Err)
    }

    private func exchangeOnce(ctx: context.Context, m: dnsmsg.Msg, q: dnsmsg.Question): (Option<dnsmsg.Msg>, Bool, Option<Exception>) {
        let isIPReq = isIPRequest(q)
        if (isIPReq) {
            let (msg, err) = ipExchange(ctx, m)
            return (msg, true, err)
        }
        match (matchPolicy(m)) {
            case Some(matched) =>
                return batchExchange(ctx, matched, m)
            case None =>
                return batchExchange(ctx, mainClients, m)
        }
    }

    func matchPolicy(m: dnsmsg.Msg): Option<Array<DnsClient>> {
        if (policy.size == 0) {
            return None
        }

        let domain = msgToDomain(m)
        if (domain == "") {
            return None
        }

        for (p in policy) {
            match (p.Match(domain)) {
                case Some(clients) =>
                    if (clients.size > 0) {
                        return Some(clients)
                    }
                case None =>
                    ()
            }
        }
        return None
    }

    func shouldOnlyQueryFallback(m: dnsmsg.Msg): Bool {
        match (fallback) {
            case None =>
                return false
            case Some(_) =>
                ()
        }
        if (fallbackDomainFilters.size == 0) {
            return false
        }

        let domain = msgToDomain(m)
        if (domain == "") {
            return false
        }

        for (df in fallbackDomainFilters) {
            if (df.MatchDomain(domain)) {
                return true
            }
        }
        return false
    }

    func ipExchange(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        match (matchPolicy(m)) {
            case Some(matched) =>
                match (asyncExchange(ctx, matched, m).wait()) {
                    case Some(res) =>
                        return (res.Msg, res.Err)
                    case None =>
                        return (None, None)
                }
            case None =>
                ()
        }

        let onlyFallback = shouldOnlyQueryFallback(m)
        if (onlyFallback) {
            match (fallback) {
                case Some(fb) =>
                    match (asyncExchange(ctx, fb, m).wait()) {
                        case Some(res) =>
                            return (res.Msg, res.Err)
                        case None =>
                            return (None, None)
                    }
                case None =>
                    ()
            }
        }

        let msgCh = asyncExchange(ctx, mainClients, m)

        match (fallback) {
            case None =>
                // directly return if no fallback servers are available
                match (msgCh.wait()) {
                    case Some(res) =>
                        return (res.Msg, res.Err)
                    case None =>
                        return (None, None)
                }
            case Some(_) =>
                ()
        }

        var fallbackMsg: Option<AsyncResult<ExchangeResult>> = None
        if (!fallbackLazyQuery) {
            fallbackMsg = Some(asyncExchange(ctx, fallback.getOrThrow(), m))
        }
        let resOpt = msgCh.wait()
        match (resOpt) {
            case Some(res) =>
                if (res.Err.isNone()) {
                    match (res.Msg) {
                        case Some(rm) =>
                            let ips = msgToIP(rm)
                            if (ips.size != 0) {
                                var shouldNotFallback = true
                                for (ip in ips) {
                                    if (shouldIPFallback(ip)) {
                                        shouldNotFallback = false
                                        break
                                    }
                                }
                                if (shouldNotFallback) {
                                    return (res.Msg, res.Err) // no need to wait for fallback result
                                }
                            }
                        case None =>
                            ()
                    }
                }
            case None =>
                ()
        }

        if (fallbackMsg.isNone()) {
            fallbackMsg = Some(asyncExchange(ctx, fallback.getOrThrow(), m))
        }
        match (fallbackMsg.getOrThrow().wait()) {
            case Some(res) =>
                return (res.Msg, res.Err)
            case None =>
                return (None, None)
        }
    }

    func lookupIP(ctx: context.Context, host: String, dnsType: UInt16): (Array<netip.Addr>, Option<Exception>) {
        match (netip.ParseAddr(host)) {
            case Some(ip0) =>
                let ip = ip0.Unmap()
                let isIPv4 = ip.Is4()
                if (dnsType == dnsmsg.TypeAAAA && !isIPv4) {
                    return ([ip], None)
                } else if (dnsType == dnsmsg.TypeA && isIPv4) {
                    return ([ip], None)
                } else {
                    return (Array<netip.Addr>(), Some(resolver.ErrIPVersion()))
                }
            case None =>
                ()
        }

        let query = dnsmsg.Msg()
        query.SetQuestion(dnsmsg.Fqdn(host), dnsType)

        let (msgOpt, err) = ExchangeContext(ctx, query)
        if (err.isSome()) {
            return (Array<netip.Addr>(), err)
        }
        match (msgOpt) {
            case Some(msg) =>
                let ips = msgToIP(msg)
                if (ips.size == 0) {
                    return (Array<netip.Addr>(), Some(resolver.ErrIPNotFound()))
                }
                return (ips, None)
            case None =>
                return (Array<netip.Addr>(), Some(resolver.ErrIPNotFound()))
        }
    }

    func asyncExchange(ctx: context.Context, clients: Array<DnsClient>, msg: dnsmsg.Msg): AsyncResult<ExchangeResult> {
        let ch = AsyncResult<ExchangeResult>()
        spawn {
            let (res, _, err) = batchExchange(ctx, clients, msg)
            ch.set(ExchangeResult(res, err))
        }
        return ch
    }

    // Invalid 表示该 resolver 是否可用
    public func Invalid(): Bool {
        return mainClients.size > 0
    }

    public func ClearCache(): Unit {
        cache.Clear()
    }

    public func ResetConnection(): Unit {
        // 网络已变：在途查询走的是旧网络，可能永无应答。先清 in-flight，
        // 再 reset client（DoH 的 clientMu 可能阻塞），避免新查询加入旧死等。
        group.Reset()
        for (c in mainClients) {
            c.ResetConnection()
        }
        match (fallback) {
            case Some(fb) =>
                for (c in fb) {
                    c.ResetConnection()
                }
            case None =>
                ()
        }
        match (defaultResolver) {
            case Some(dr) =>
                dr.ResetConnection()
            case None =>
                ()
        }
        // 再清一次：reset 期间启动的查询可能仍持用旧连接，reset 之后的请求不得加入它。
        group.Reset()
    }
}

func isDeadlineOrCanceled(err: Option<Exception>): Bool {
    match (err) {
        case Some(e) =>
            return context.IsContextCanceledOrDeadline(e)
        case None =>
            return false
    }
}

// NameServer DNS 服务器配置（对照 Go NameServer）
public struct NameServer {
    public let Net: String
    public let Addr: String
    public let ProxyAdapter: Option<constant.ProxyAdapter>
    public let ProxyName: String
    public let Params: HashMap<String, String>
    public let PreferH3: Bool

    public init(
        net!: String,
        addr!: String,
        proxyAdapter!: Option<constant.ProxyAdapter> = None,
        proxyName!: String = "",
        params!: HashMap<String, String> = HashMap<String, String>(),
        preferH3!: Bool = false,
    ) {
        Net = net
        Addr = addr
        ProxyAdapter = proxyAdapter
        ProxyName = proxyName
        Params = params
        PreferH3 = preferH3
    }

    // Equal 全字段相等比较。
    // 差异：Cangjie 无法比较接口实例，ProxyAdapter 按 Name() 比较（代理名实践唯一）。
    public func Equal(ns2: NameServer): Bool {
        return this.Net == ns2.Net &&
            this.Addr == ns2.Addr &&
            adapterName(this.ProxyAdapter) == adapterName(ns2.ProxyAdapter) &&
            this.ProxyName == ns2.ProxyName &&
            mapsEqual(this.Params, ns2.Params) &&
            this.PreferH3 == ns2.PreferH3
    }

    // transportEqual 报告两个 NameServer 是否共享同一裸传输、可复用同一 client。
    // 除 wrapper-only 参数外全比较（双向 paramsEqual）。
    public func transportEqual(ns2: NameServer): Bool {
        return this.Net == ns2.Net &&
            this.Addr == ns2.Addr &&
            adapterName(this.ProxyAdapter) == adapterName(ns2.ProxyAdapter) &&
            this.ProxyName == ns2.ProxyName &&
            this.PreferH3 == ns2.PreferH3 &&
            paramsEqual(this.Params, ns2.Params) &&
            paramsEqual(ns2.Params, this.Params)
    }
}

func adapterName(a: Option<constant.ProxyAdapter>): String {
    match (a) {
        case Some(p) =>
            return p.Name()
        case None =>
            return ""
    }
}

func mapsEqual(a: HashMap<String, String>, b: HashMap<String, String>): Bool {
    if (a.size != b.size) {
        return false
    }
    for ((k, v) in a) {
        if ((b.get(k) ?? "") != v) {
            return false
        }
    }
    return true
}

func paramsEqual(a: HashMap<String, String>, b: HashMap<String, String>): Bool {
    for ((k, v) in a) {
        if (isWrapperOnlyParam(k)) {
            continue
        }
        match (b.get(k)) {
            case Some(bv) =>
                if (bv != v) {
                    return false
                }
            case None =>
                return false
        }
    }
    return true
}

// Policy DNS 分流策略条目（对照 Go Policy）
public struct Policy {
    public let Domain: String
    public let Matcher: Option<constant.DomainMatcher>
    public let NameServers: Array<NameServer>

    public init(domain!: String, matcher!: Option<constant.DomainMatcher>, nameServers!: Array<NameServer>) {
        Domain = domain
        Matcher = matcher
        NameServers = nameServers
    }
}

// Config Resolver 构造配置（对照 Go Config）
public struct Config {
    public var Main: Array<NameServer> = Array<NameServer>()
    public var Fallback: Array<NameServer> = Array<NameServer>()
    public var Default: Array<NameServer> = Array<NameServer>()
    public var ProxyServer: Array<NameServer> = Array<NameServer>()
    public var DirectServer: Array<NameServer> = Array<NameServer>()
    public var DirectFollowPolicy: Bool = false
    public var IPv6: Bool = false
    public var IPv6Timeout: Int64 = 0 // 毫秒
    public var FallbackIPFilter: Array<constant.IpMatcher> = Array<constant.IpMatcher>()
    public var FallbackDomainFilter: Array<constant.DomainMatcher> = Array<constant.DomainMatcher>()
    public var FallbackLazyQuery: Bool = false
    // 成员名避开类型名 Policy（Cangjie 同名遮蔽）
    public var Policies: Array<Policy> = Array<Policy>()
    public var ProxyServerPolicies: Array<Policy> = Array<Policy>()
    public var CacheAlgorithm: String = ""
    public var CacheMaxSize: Int64 = 0

    public init() {
    }

    // newCache 构造 DNS 消息缓存（CacheMaxSize 0→4096；"arc"→ARC 否则 Lru+WithStale）
    public func newCache(): DnsCache {
        var size = CacheMaxSize
        if (size == 0) {
            size = 4096
        }
        if (CacheAlgorithm == "arc") {
            return ArcDnsCache(arc.ARC<String, dnsmsg.Msg>([arc.WithSize<String, dnsmsg.Msg>(size)]))
        }
        return LruDnsCache(lru.LruCache<String, dnsmsg.Msg>([
            lru.WithSize<String, dnsmsg.Msg>(size),
            lru.WithStale<String, dnsmsg.Msg>(true),
        ]))
    }
}

// Resolvers 三路 resolver 聚合（对照 Go Resolvers）
public class Resolvers {
    public let MainResolver: Resolver
    public let ProxyResolver: Option<Resolver>
    public let DirectResolver: Option<Resolver>

    public init(mainResolver: Resolver, proxyResolver: Option<Resolver>, directResolver: Option<Resolver>) {
        MainResolver = mainResolver
        ProxyResolver = proxyResolver
        DirectResolver = directResolver
    }

    public func ClearCache(): Unit {
        MainResolver.ClearCache()
        match (ProxyResolver) {
            case Some(r) =>
                r.ClearCache()
            case None =>
                ()
        }
        match (DirectResolver) {
            case Some(r) =>
                r.ClearCache()
            case None =>
                ()
        }
    }

    public func ResetConnection(): Unit {
        MainResolver.ResetConnection()
        match (ProxyResolver) {
            case Some(r) =>
                r.ResetConnection()
            case None =>
                ()
        }
        match (DirectResolver) {
            case Some(r) =>
                r.ResetConnection()
            case None =>
                ()
        }
    }
}

public func NewResolverFromClient(client: DnsClient): Resolver {
    return Resolver(
        mainClients: [client],
        cache: Config().newCache(),
        ipv6: true,
    )
}

// ClientCacheEntry/ClientTransformer 对照 Go NewResolver 内局部闭包
// cacheTransform 捕获 var nameServerCache：类容器持有可变缓存
class ClientCacheEntry {
    let ns: NameServer
    let client: DnsClient

    init(ns: NameServer, client: DnsClient) {
        this.ns = ns
        this.client = client
    }
}

class ClientTransformer {
    let defaultResolver: Option<resolver.Resolver>
    let entries = ArrayList<ClientCacheEntry>()

    init(defaultResolver: Option<resolver.Resolver>) {
        this.defaultResolver = defaultResolver
    }

    // transformServers 对照 Go cacheTransform：exact match 原样复用；
    // transportEqual 复用裸传输并 rewrap；否则 transform 全新构造
    func transformServers(nameservers: Array<NameServer>): Array<DnsClient> {
        let result = ArrayList<DnsClient>()
        for (ns in nameservers) {
            var exact: Option<DnsClient> = None
            var raw: Option<DnsClient> = None
            for (entry in entries) {
                if (entry.ns.Equal(ns)) {
                    exact = Some(entry.client) // exact match wins: reuse the wrapped client as-is
                    break
                }
                if (raw.isNone() && entry.ns.transportEqual(ns)) {
                    raw = Some(entry.client) // reusable raw transport; keep scanning for an exact match
                }
            }
            match (exact) {
                case Some(c) =>
                    result.add(c)
                    continue
                case None =>
                    ()
            }
            var dc: DnsClient
            match (raw) {
                case Some(r0) =>
                    dc = rewrapClient(r0, ns.Params) // reuse raw transport, re-wrap the client
                case None =>
                    // no reusable transport: build from scratch
                    let built = transform([ns], defaultResolver)
                    if (built.size == 0) {
                        continue
                    }
                    dc = built[0]
            }
            entries.add(ClientCacheEntry(ns, dc))
            result.add(dc)
        }
        return result.toArray()
    }
}

// PolicyBuilder 对照 Go makePolicy 局部闭包（triePolicy var 由类容器持有）
class PolicyBuilder {
    let transformer: ClientTransformer
    private var triePolicy: Option<trie.DomainTrie<Array<DnsClient>>> = None
    private let dnsPolicies = ArrayList<DnsPolicy>()

    init(transformer: ClientTransformer) {
        this.transformer = transformer
    }

    func insertPolicy(policy: Option<DnsPolicy>): Unit {
        match (triePolicy) {
            case Some(t) =>
                t.Optimize()
                dnsPolicies.add(DomainTriePolicy(t))
                triePolicy = None
            case None =>
                ()
        }
        match (policy) {
            case Some(p) =>
                dnsPolicies.add(p)
            case None =>
                ()
        }
    }

    func build(policies: Array<Policy>): Array<DnsPolicy> {
        for (policy in policies) {
            match (policy.Matcher) {
                case Some(matcher) =>
                    insertPolicy(Some(DomainMatcherPolicy(matcher, transformer.transformServers(policy.NameServers))))
                case None =>
                    if (triePolicy.isNone()) {
                        triePolicy = Some(trie.DomainTrie<Array<DnsClient>>())
                    }
                    match (triePolicy) {
                        case Some(t) =>
                            match (t.Insert(policy.Domain, transformer.transformServers(policy.NameServers))) {
                                case Some(err) =>
                                    log.Warnln("[DNS] skip invalid nameserver policy: ${err.toString()}")
                                case None =>
                                    ()
                            }
                        case None =>
                            ()
                    }
            }
        }
        insertPolicy(None)
        return dnsPolicies.toArray()
    }
}

// NewResolver 按配置构造三路 resolver（对照 Go NewResolver）
public func NewResolver(config: Config): Resolvers {
    let defaultResolver = Resolver(
        mainClients: transform(config.Default, None),
        cache: config.newCache(),
        ipv6TimeoutMs: config.IPv6Timeout,
    )

    let transformer = ClientTransformer(Some(defaultResolver))

    let r = Resolver(
        mainClients: transformer.transformServers(config.Main),
        cache: config.newCache(),
        ipv6: config.IPv6,
        ipv6TimeoutMs: config.IPv6Timeout,
        policy: PolicyBuilder(transformer).build(config.Policies),
    )
    r.defaultResolver = defaultResolver

    var proxyResolver: Option<Resolver> = None
    if (config.ProxyServer.size != 0) {
        proxyResolver = Some(
            Resolver(
                mainClients: transformer.transformServers(config.ProxyServer),
                cache: config.newCache(),
                ipv6: config.IPv6,
                ipv6TimeoutMs: config.IPv6Timeout,
                policy: PolicyBuilder(transformer).build(config.ProxyServerPolicies),
            )
        )
    }

    var directResolver: Option<Resolver> = None
    if (config.DirectServer.size != 0) {
        let dr = Resolver(
            mainClients: transformer.transformServers(config.DirectServer),
            cache: config.newCache(),
            ipv6: config.IPv6,
            ipv6TimeoutMs: config.IPv6Timeout,
        )
        if (config.DirectFollowPolicy) {
            dr.setPolicy(r.getPolicy())
        }
        directResolver = Some(dr)
    }

    if (config.Fallback.size != 0) {
        r.setFallback(
            transformer.transformServers(config.Fallback),
            config.FallbackIPFilter,
            config.FallbackDomainFilter,
            config.FallbackLazyQuery,
        )
    }

    return Resolvers(r, proxyResolver, directResolver)
}

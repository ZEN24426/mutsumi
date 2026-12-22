// 解析增强器（对照 mihomo dns/enhancer.go）
package mutsumi_core.dns

import mutsumi_base.common.lru
import mutsumi_base.common.netip
import mutsumi_core.component.fakeip
import mutsumi_core.component.resolver
import mutsumi_contract.constant

// ResolverEnhancer Fake-IP / hosts 映射增强（实现 resolver.Enhancer）
public class ResolverEnhancer <: resolver.Enhancer {
    let ipv6: Bool
    let mode: constant.DNSMode
    let fakeIPPool: Option<fakeip.Pool>
    let fakeIPPool6: Option<fakeip.Pool>
    let fakeIPSkipper: Option<fakeip.Skipper>
    let fakeIPTTL: Int64
    let fakeIPDisableMapping: Bool
    let mapping: Option<lru.LruCache<netip.Addr, String>>
    let useHosts: Bool

    init(
        ipv6!: Bool,
        mode!: constant.DNSMode,
        fakeIPPool!: Option<fakeip.Pool>,
        fakeIPPool6!: Option<fakeip.Pool>,
        fakeIPSkipper!: Option<fakeip.Skipper>,
        fakeIPTTL!: Int64,
        fakeIPDisableMapping!: Bool = false,
        mapping!: Option<lru.LruCache<netip.Addr, String>>,
        useHosts!: Bool,
    ) {
        this.ipv6 = ipv6
        this.mode = mode
        this.fakeIPPool = fakeIPPool
        this.fakeIPPool6 = fakeIPPool6
        this.fakeIPSkipper = fakeIPSkipper
        this.fakeIPTTL = fakeIPTTL
        this.fakeIPDisableMapping = fakeIPDisableMapping
        this.mapping = mapping
        this.useHosts = useHosts
    }

    public func FakeIPEnabled(): Bool {
        return mode == constant.DNSMode.DNSFakeIP
    }

    public func MappingEnabled(): Bool {
        return mode == constant.DNSMode.DNSFakeIP || mode == constant.DNSMode.DNSMapping
    }

    public func IsExistFakeIP(ip: netip.Addr): Bool {
        if (!FakeIPEnabled()) {
            return false
        }

        match (fakeIPPool) {
            case Some(pool) =>
                if (pool.Exist(ip)) {
                    return true
                }
            case None =>
                ()
        }

        match (fakeIPPool6) {
            case Some(pool6) =>
                if (pool6.Exist(ip)) {
                    return true
                }
            case None =>
                ()
        }

        return false
    }

    public func IsFakeIP(ip: netip.Addr): Bool {
        if (!FakeIPEnabled()) {
            return false
        }

        match (fakeIPPool) {
            case Some(pool) =>
                if (pool.IPNet().Contains(ip) && ip != pool.Gateway() && ip != pool.Broadcast()) {
                    return true
                }
            case None =>
                ()
        }

        match (fakeIPPool6) {
            case Some(pool6) =>
                if (pool6.IPNet().Contains(ip) && ip6Not(pool6, ip)) {
                    return true
                }
            case None =>
                ()
        }

        return false
    }

    private func ip6Not(pool6: fakeip.Pool, ip: netip.Addr): Bool {
        return ip != pool6.Gateway() && ip != pool6.Broadcast()
    }

    public func IsFakeBroadcastIP(ip: netip.Addr): Bool {
        if (!FakeIPEnabled()) {
            return false
        }

        match (fakeIPPool) {
            case Some(pool) =>
                if (pool.Broadcast() == ip) {
                    return true
                }
            case None =>
                ()
        }

        match (fakeIPPool6) {
            case Some(pool6) =>
                if (pool6.Broadcast() == ip) {
                    return true
                }
            case None =>
                ()
        }

        return false
    }

    public func FindHostByIP(ip: netip.Addr): (String, Bool) {
        match (fakeIPPool) {
            case Some(pool) =>
                match (pool.LookBack(ip)) {
                    case Some(host) =>
                        return (host, true)
                    case None =>
                        ()
                }
            case None =>
                ()
        }

        match (fakeIPPool6) {
            case Some(pool6) =>
                match (pool6.LookBack(ip)) {
                    case Some(host) =>
                        return (host, true)
                    case None =>
                        ()
                }
            case None =>
                ()
        }

        match (mapping) {
            case Some(m) =>
                match (m.Get(ip)) {
                    case Some(host) =>
                        return (host, true)
                    case None =>
                        ()
                }
            case None =>
                ()
        }

        return ("", false)
    }

    public func InsertHostByIP(ip: netip.Addr, host: String): Unit {
        match (mapping) {
            case Some(m) =>
                m.Set(ip, host)
            case None =>
                ()
        }
    }

    public func FlushFakeIP(): Option<Exception> {
        var firstErr: Option<Exception> = None
        match (fakeIPPool) {
            case Some(pool) =>
                match (pool.FlushFakeIP()) {
                    case Some(e) =>
                        if (firstErr.isNone()) {
                            firstErr = Some(e)
                        }
                    case None =>
                        ()
                }
            case None =>
                ()
        }
        match (fakeIPPool6) {
            case Some(pool6) =>
                match (pool6.FlushFakeIP()) {
                    case Some(e) =>
                        if (firstErr.isNone()) {
                            firstErr = Some(e)
                        }
                    case None =>
                        ()
                }
            case None =>
                ()
        }
        return firstErr
    }

    // PatchFrom 从旧实例迁移缓存（对照 Go PatchFrom；errors.Join 取首个错误）
    public func PatchFrom(o: ResolverEnhancer): Unit {
        match (mapping) {
            case Some(hm) =>
                match (o.mapping) {
                    case Some(om) =>
                        om.CloneTo(hm)
                    case None =>
                        ()
                }
            case None =>
                ()
        }

        match (fakeIPPool) {
            case Some(hp) =>
                match (o.fakeIPPool) {
                    case Some(op) =>
                        hp.CloneFrom(op)
                    case None =>
                        ()
                }
            case None =>
                ()
        }

        match (fakeIPPool6) {
            case Some(hp6) =>
                match (o.fakeIPPool6) {
                    case Some(op6) =>
                        hp6.CloneFrom(op6)
                    case None =>
                        ()
                }
            case None =>
                ()
        }
    }

    public func StoreFakePoolState(): Unit {
        match (fakeIPPool) {
            case Some(pool) =>
                pool.StoreState()
            case None =>
                ()
        }

        match (fakeIPPool6) {
            case Some(pool6) =>
                pool6.StoreState()
            case None =>
                ()
        }
    }
}

// EnhancerConfig 增强器构造配置（对照 Go EnhancerConfig）
public struct EnhancerConfig {
    public let IPv6: Bool
    public let EnhancedMode: constant.DNSMode
    public let FakeIPPool: Option<fakeip.Pool>
    public let FakeIPPool6: Option<fakeip.Pool>
    public let FakeIPSkipper: Option<fakeip.Skipper>
    public let FakeIPTTL: Int64
    public let FakeIPDisableMapping: Bool
    public let UseHosts: Bool

    public init(
        ipv6!: Bool,
        enhancedMode!: constant.DNSMode,
        fakeIPPool!: Option<fakeip.Pool> = None,
        fakeIPPool6!: Option<fakeip.Pool> = None,
        fakeIPSkipper!: Option<fakeip.Skipper> = None,
        fakeIPTTL!: Int64 = 1,
        fakeIPDisableMapping!: Bool = false,
        useHosts!: Bool = false,
    ) {
        IPv6 = ipv6
        EnhancedMode = enhancedMode
        FakeIPPool = fakeIPPool
        FakeIPPool6 = fakeIPPool6
        FakeIPSkipper = fakeIPSkipper
        FakeIPTTL = fakeIPTTL
        FakeIPDisableMapping = fakeIPDisableMapping
        UseHosts = useHosts
    }
}

// NewEnhancer 按配置构造增强器
public func NewEnhancer(cfg: EnhancerConfig): ResolverEnhancer {
    var fakeIPPool: Option<fakeip.Pool> = None
    var fakeIPPool6: Option<fakeip.Pool> = None
    var fakeIPSkipper: Option<fakeip.Skipper> = None
    var fakeIPTTL: Int64 = 1
    var mapping: Option<lru.LruCache<netip.Addr, String>> = None

    if (cfg.EnhancedMode != constant.DNSMode.DNSNormal) {
        fakeIPPool = cfg.FakeIPPool
        if (cfg.IPv6) {
            fakeIPPool6 = cfg.FakeIPPool6
        }
        fakeIPSkipper = cfg.FakeIPSkipper
        fakeIPTTL = cfg.FakeIPTTL
        if (fakeIPTTL < 1) {
            fakeIPTTL = 1
        }
        mapping = Some(lru.LruCache<netip.Addr, String>([
            lru.WithSize<netip.Addr, String>(4096),
        ]))
    }

    return ResolverEnhancer(
        ipv6: cfg.IPv6,
        mode: cfg.EnhancedMode,
        fakeIPPool: fakeIPPool,
        fakeIPPool6: fakeIPPool6,
        fakeIPSkipper: fakeIPSkipper,
        fakeIPTTL: fakeIPTTL,
        fakeIPDisableMapping: cfg.FakeIPDisableMapping,
        mapping: mapping,
        useHosts: cfg.UseHosts,
    )
}

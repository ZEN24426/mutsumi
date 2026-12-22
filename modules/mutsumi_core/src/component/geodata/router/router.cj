package mutsumi_core.component.geodata.router

// 对齐 mihomo component/geodata/router/condition.go：
// DomainMatcher/IPMatcher 接口、succinctDomainMatcher、v2rayDomainMatcher（mph）、
// geoIPMatcher、not 包装与构造器。matcherTypeMap 同上游。

import std.collection.ArrayList

import mutsumi_base.common.netip
import mutsumi_base.common.utils.ToLower
import mutsumi_core.component.cidr
import mutsumi_core.component.geodata.strmatcher
import mutsumi_core.component.trie.{DomainSet, DomainSetBuilder}

// DomainMatcher 对齐 condition.go DomainMatcher。
public interface DomainMatcher {
    func ApplyDomain(domain: String): Bool
    func Count(): Int64
}

// IPMatcher 对齐 condition.go IPMatcher。
public interface IPMatcher {
    func Match(ip: netip.Addr): Bool
    func Count(): Int64
}

// matcherTypeOf 对齐 matcherTypeMap：Domain_Type → strmatcher.Type。
func matcherTypeOf(domainType: Int64): Option<strmatcher.Type> {
    if (domainType == Domain_Plain) {
        return Some(strmatcher.Type.Substr)
    } else if (domainType == Domain_Regex) {
        return Some(strmatcher.Type.Regex)
    } else if (domainType == Domain_Domain) {
        return Some(strmatcher.Type.Domain)
    } else if (domainType == Domain_Full) {
        return Some(strmatcher.Type.Full)
    }
    return None
}

// SuccinctDomainMatcher 对齐 succinctDomainMatcher。
public class SuccinctDomainMatcher <: DomainMatcher {
    private let set: DomainSet
    private let otherMatchers: Array<strmatcher.Matcher>
    private let countV: Int64

    init(set: DomainSet, otherMatchers: Array<strmatcher.Matcher>, count: Int64) {
        this.set = set
        this.otherMatchers = otherMatchers
        this.countV = count
    }

    public func ApplyDomain(domain: String): Bool {
        var isMatched = set.Has(domain)
        if (!isMatched) {
            for (matcher in otherMatchers) {
                isMatched = matcher.Match(domain)
                if (isMatched) {
                    break
                }
            }
        }
        return isMatched
    }

    public func Count(): Int64 {
        return countV
    }
}

// NewSuccinctMatcherGroup 对齐 NewSuccinctMatcherGroup。
public func NewSuccinctMatcherGroup(domains: Array<Domain>): (DomainMatcher, Option<Exception>) {
    let builder = DomainSetBuilder()
    let otherMatchers = ArrayList<strmatcher.Matcher>()
    for (d in domains) {
        if (d.Type == Domain_Plain || d.Type == Domain_Regex) {
            match (matcherTypeOf(d.Type)) {
                case None =>
                    return (NewEmptyDomainMatcher(), Some(IllegalArgumentException("unsupported domain type ${d.Type}")))
                case Some(t) =>
                    let (matcher, err) = strmatcher.New(t, d.Value)
                    if (err.isSome()) {
                        return (NewEmptyDomainMatcher(),
                            Some(IllegalArgumentException("failed to create domain matcher, base error: ${err.getOrThrow().message}")))
                    }
                    otherMatchers.add(matcher.getOrThrow())
            }
        } else if (d.Type == Domain_Domain) {
            let err = builder.Insert("+." + d.Value)
            if (err.isSome()) {
                return (NewEmptyDomainMatcher(), err)
            }
        } else if (d.Type == Domain_Full) {
            let err = builder.Insert(d.Value)
            if (err.isSome()) {
                return (NewEmptyDomainMatcher(), err)
            }
        } else {
            return (NewEmptyDomainMatcher(), Some(IllegalArgumentException("unsupported domain type ${d.Type}")))
        }
    }
    return (SuccinctDomainMatcher(builder.Build(), otherMatchers.toArray(), domains.size), None)
}

// V2rayDomainMatcher 对齐 v2rayDomainMatcher。
public class V2rayDomainMatcher <: DomainMatcher {
    private let matchers: strmatcher.MphMatcherGroup
    private let countV: Int64

    init(matchers: strmatcher.MphMatcherGroup, count: Int64) {
        this.matchers = matchers
        this.countV = count
    }

    public func ApplyDomain(domain: String): Bool {
        return matchers.Match(ToLower(domain)).size > 0
    }

    public func Count(): Int64 {
        return countV
    }
}

// NewMphMatcherGroup 对齐 NewMphMatcherGroup。
public func NewMphMatcherGroup(domains: Array<Domain>): (DomainMatcher, Option<Exception>) {
    let g = strmatcher.MphMatcherGroup()
    for (d in domains) {
        match (matcherTypeOf(d.Type)) {
            case None =>
                return (NewEmptyDomainMatcher(), Some(IllegalArgumentException("unsupported domain type ${d.Type}")))
            case Some(t) =>
                let err = g.AddPattern(d.Value, t)
                if (err.isSome()) {
                    return (NewEmptyDomainMatcher(), err)
                }
        }
    }
    g.Build()
    return (V2rayDomainMatcher(g, domains.size), None)
}

// NotDomainMatcher 对齐 notDomainMatcher（!geosite 反选）。
public class NotDomainMatcher <: DomainMatcher {
    private let inner: DomainMatcher

    init(inner: DomainMatcher) {
        this.inner = inner
    }

    public func ApplyDomain(domain: String): Bool {
        return !inner.ApplyDomain(domain)
    }

    public func Count(): Int64 {
        return inner.Count()
    }
}

// NewNotDomainMatcherGroup 对齐 NewNotDomainMatcherGroup。
public func NewNotDomainMatcherGroup(matcher: DomainMatcher): DomainMatcher {
    return NotDomainMatcher(matcher)
}

// GeoIPMatcher 对齐 geoIPMatcher。
public class GeoIPMatcher <: IPMatcher {
    private let cidrSet: cidr.IpCidrSet
    private let countV: Int64

    init(cidrSet: cidr.IpCidrSet, count: Int64) {
        this.cidrSet = cidrSet
        this.countV = count
    }

    public func Match(ip: netip.Addr): Bool {
        return cidrSet.IsContain(ip)
    }

    public func Count(): Int64 {
        return countV
    }
}

// NewGeoIPMatcher 对齐 NewGeoIPMatcher。
public func NewGeoIPMatcher(cidrList: Array<CIDR>): (IPMatcher, Option<Exception>) {
    let cidrSet = cidr.IpCidrSet()
    for (c in cidrList) {
        match (netip.AddrFromSlice(c.Ip)) {
            case Some(addr) =>
                let err = cidrSet.AddIpCidr(netip.PrefixFrom(addr, Int64(c.Prefix)))
                if (err.isSome()) {
                    return (GeoIPMatcher(cidrSet, cidrList.size),
                        Some(IllegalArgumentException("error when loading GeoIP: ${err.getOrThrow().message}")))
                }
            case None =>
                return (GeoIPMatcher(cidrSet, cidrList.size),
                    Some(IllegalArgumentException("error when loading GeoIP: invalid IP")))
        }
    }
    let err = cidrSet.Merge()
    if (err.isSome()) {
        return (GeoIPMatcher(cidrSet, cidrList.size), err)
    }
    return (GeoIPMatcher(cidrSet, cidrList.size), None)
}

// NotIPMatcher 对齐 notIPMatcher（!geoip 反选）。
public class NotIPMatcher <: IPMatcher {
    private let inner: IPMatcher

    init(inner: IPMatcher) {
        this.inner = inner
    }

    public func Match(ip: netip.Addr): Bool {
        return !inner.Match(ip)
    }

    public func Count(): Int64 {
        return inner.Count()
    }
}

// NewNotIpMatcherGroup 对齐 NewNotIpMatcherGroup。
public func NewNotIpMatcherGroup(matcher: IPMatcher): IPMatcher {
    return NotIPMatcher(matcher)
}

// ---- 错误路径占位 matcher（geodata 单飞 fn 出错时仍须返回同型值）----

class EmptyDomainMatcher <: DomainMatcher {
    public func ApplyDomain(domain: String): Bool {
        return false
    }

    public func Count(): Int64 {
        return 0
    }
}

class EmptyIPMatcher <: IPMatcher {
    public func Match(ip: netip.Addr): Bool {
        return false
    }

    public func Count(): Int64 {
        return 0
    }
}

// NewEmptyDomainMatcher 返回恒不命中的 DomainMatcher 占位。
public func NewEmptyDomainMatcher(): DomainMatcher {
    return EmptyDomainMatcher()
}

// NewEmptyIPMatcher 返回恒不命中的 IPMatcher 占位。
public func NewEmptyIPMatcher(): IPMatcher {
    return EmptyIPMatcher()
}

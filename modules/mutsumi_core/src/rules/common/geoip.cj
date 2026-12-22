package mutsumi_core.rules.common

// 对齐 mihomo rules/common/geoip.go：GEOIP/SrcGEOIP 规则 + dnsFallbackFilter。
// 差异：metadata.SrcGeoIP/DstGeoIP 为 Option<Array<String>>（None = Go nil）；
// NewGEOIP 失败抛异常（Go 返回 error，ParseRule 统一抛出）。

import mutsumi_base.common.netip
import mutsumi_base.common.utils.ToLower
import mutsumi_core.component.geodata
import mutsumi_core.component.mmdb
import mutsumi_core.component.geodata.router
import mutsumi_contract.constant
import mutsumi_log.log.{Errorln, Infoln}

// appendGeoIP：Go append(metadata.SrcGeoIP, country) 的 Option 等价。
func appendGeoIP(cur: Option<Array<String>>, country: String): Array<String> {
    match (cur) {
        case Some(arr) =>
            let out = Array<String>(arr.size + 1, { i => arr[i] })
            out[arr.size] = country
            return out
        case None =>
            return [country]
    }
}

public class GEOIP <: constant.Rule & constant.IpMatcher {
    private let country: String
    private let adapterV: String
    private let noResolveIP: Bool
    private let isSourceIP: Bool

    init(country: String, adapter: String, isSrc: Bool, noResolveIP: Bool) {
        this.country = country
        this.adapterV = adapter
        this.noResolveIP = noResolveIP
        this.isSourceIP = isSrc
    }

    public func RuleType(): constant.RuleType {
        if (isSourceIP) {
            return constant.RuleType.SrcGEOIP
        }
        return constant.RuleType.GEOIP
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        if (!noResolveIP && !isSourceIP && helper.ResolveIP.isSome()) {
            helper.ResolveIP.getOrThrow()()
        }
        var ip = metadata.DstIP
        if (isSourceIP) {
            ip = metadata.SrcIP
        }
        if (!ip.IsValid()) {
            return (false, "")
        }
        if (country == "lan") {
            return (isLan(ip), adapterV)
        }
        if (geodata.GeodataMode()) {
            if (isSourceIP) {
                match (metadata.SrcGeoIP) {
                    case Some(arr) =>
                        if (containsStr(arr, country)) {
                            return (true, adapterV)
                        }
                    case None =>
                        ()
                }
            } else {
                match (metadata.DstGeoIP) {
                    case Some(arr) =>
                        if (containsStr(arr, country)) {
                            return (true, adapterV)
                        }
                    case None =>
                        ()
                }
            }
            let (matcher, err) = getIPMatcher()
            if (err.isSome()) {
                return (false, "")
            }
            let matched = matcher.getOrThrow().Match(ip)
            if (matched) {
                if (isSourceIP) {
                    metadata.SrcGeoIP = Some(appendGeoIP(metadata.SrcGeoIP, country))
                } else {
                    metadata.DstGeoIP = Some(appendGeoIP(metadata.DstGeoIP, country))
                }
            }
            return (matched, adapterV)
        }
        if (isSourceIP) {
            match (metadata.SrcGeoIP) {
                case Some(arr) =>
                    return (containsStr(arr, country), adapterV)
                case None =>
                    ()
            }
        } else {
            match (metadata.DstGeoIP) {
                case Some(arr) =>
                    return (containsStr(arr, country), adapterV)
                case None =>
                    ()
            }
        }
        let codes = mmdb.IPInstance().LookupCode(ip.AsSlice())
        if (isSourceIP) {
            metadata.SrcGeoIP = Some(codes)
        } else {
            metadata.DstGeoIP = Some(codes)
        }
        if (containsStr(codes, country)) {
            return (true, adapterV)
        }
        return (false, "")
    }

    // MatchIp 实现 constant.IpMatcher。
    public func MatchIp(ip: netip.Addr): Bool {
        if (!ip.IsValid()) {
            return false
        }
        if (country == "lan") {
            return isLan(ip)
        }
        if (geodata.GeodataMode()) {
            let (matcher, err) = getIPMatcher()
            if (err.isSome()) {
                return false
            }
            return matcher.getOrThrow().Match(ip)
        }
        let codes = mmdb.IPInstance().LookupCode(ip.AsSlice())
        return containsStr(codes, country)
    }

    // DnsFallbackFilter 对齐 GEOIP.DnsFallbackFilter（dns.fallback-filter.geoip）。
    public func DnsFallbackFilter(): constant.IpMatcher {
        return DnsFallbackFilterImpl(this)
    }

    func isLan(ip: netip.Addr): Bool {
        return ip.IsPrivate() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
            ip.IsLinkLocalUnicast()
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return country
    }

    public func GetCountry(): String {
        return country
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }

    // GetIPMatcher 对齐 GEOIP.GetIPMatcher（非 geodata 模式报错）。
    public func GetIPMatcher(): (Option<router.IPMatcher>, Option<Exception>) {
        if (geodata.GeodataMode()) {
            return getIPMatcher()
        }
        return (None, Some(IllegalStateException("not geodata mode")))
    }

    func getIPMatcher(): (Option<router.IPMatcher>, Option<Exception>) {
        let (matcher, err) = geodata.LoadGeoIPMatcher(country)
        if (err.isSome()) {
            return (None, Some(IllegalStateException("[GeoIP] ${err.getOrThrow().message}")))
        }
        return (matcher, None)
    }

    // GetRecodeSize 对齐 GEOIP.GetRecodeSize。
    public func GetRecodeSize(): Int64 {
        if (country == "lan") { // skip pseudorule lan
            return 0
        }
        let (matcher, err) = GetIPMatcher()
        if (err.isNone()) {
            return matcher.getOrThrow().Count()
        }
        return 0
    }
}

// DnsFallbackFilterImpl 对齐 dnsFallbackFilter（isLan 反兼容 + 结果取反）。
class DnsFallbackFilterImpl <: constant.IpMatcher {
    private let g: GEOIP

    init(g: GEOIP) {
        this.g = g
    }

    public func MatchIp(ip: netip.Addr): Bool {
        if (!ip.IsValid()) {
            return false
        }
        if (g.isLan(ip)) { // compatible with original behavior
            return false
        }
        if (g.GetCountry() == "lan") {
            return !g.isLan(ip)
        }
        if (geodata.GeodataMode()) {
            let (matcher, err) = g.getIPMatcher()
            if (err.isSome()) {
                return false
            }
            return !matcher.getOrThrow().Match(ip)
        }
        let codes = mmdb.IPInstance().LookupCode(ip.AsSlice())
        return !containsStr(codes, g.GetCountry())
    }
}

// NewGEOIP 对齐 NewGEOIP（失败抛异常）。
public func NewGEOIP(country: String, adapter: String, isSrc: Bool, noResolveIP: Bool): GEOIP {
    let cc = ToLower(country)
    let geoip = GEOIP(cc, adapter, isSrc, noResolveIP)
    if (cc == "lan") {
        return geoip
    }
    match (geodata.InitGeoIP()) {
        case Some(err) =>
            Errorln("can't initial GeoIP: ${err.message}")
            throw err
        case None =>
            ()
    }
    if (geodata.GeodataMode()) {
        let (matcher, err) = geoip.getIPMatcher() // test load
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        Infoln("Finished initial GeoIP rule ${cc} => ${adapter}, records: ${matcher.getOrThrow().Count()}")
    }
    return geoip
}

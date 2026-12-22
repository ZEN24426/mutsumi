package mutsumi_core.rules.common

// 对齐 mihomo rules/common/geosite.go：GEOSITE 规则。

import mutsumi_base.common.utils.ToLower
import mutsumi_core.component.geodata
import mutsumi_core.component.geodata.router
import mutsumi_contract.constant
import mutsumi_log.log.{Errorln, Infoln}

public class GEOSITE <: constant.Rule & constant.DomainMatcher {
    private let country: String
    private let adapterV: String

    init(country: String, adapter: String) {
        this.country = country
        this.adapterV = adapter
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.GEOSITE
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        return (MatchDomain(ToLower(metadata.RuleHost())), adapterV)
    }

    // MatchDomain 实现 constant.DomainMatcher。
    public func MatchDomain(domain: String): Bool {
        if (domain.size == 0) {
            return false
        }
        let (matcher, err) = GetDomainMatcher()
        if (err.isSome()) {
            return false
        }
        return matcher.getOrThrow().ApplyDomain(domain)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return country
    }

    public func GetDomainMatcher(): (Option<router.DomainMatcher>, Option<Exception>) {
        let (matcher, err) = geodata.LoadGeoSiteMatcher(country)
        if (err.isSome()) {
            return (None, Some(IllegalStateException("load GeoSite data error, ${err.getOrThrow().message}")))
        }
        return (matcher, None)
    }

    public func GetRecodeSize(): Int64 {
        let (matcher, err) = GetDomainMatcher()
        if (err.isNone()) {
            return matcher.getOrThrow().Count()
        }
        return 0
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

// NewGEOSITE 对齐 NewGEOSITE（失败抛异常）。
public func NewGEOSITE(country: String, adapter: String): GEOSITE {
    match (geodata.InitGeoSite()) {
        case Some(err) =>
            Errorln("can't initial GeoSite: ${err.message}")
            throw err
        case None =>
            ()
    }
    let geoSite = GEOSITE(country, adapter)
    let (matcher, err) = geoSite.GetDomainMatcher() // test load
    if (err.isSome()) {
        throw err.getOrThrow()
    }
    Infoln("Finished initial GeoSite rule ${country} => ${adapter}, records: ${matcher.getOrThrow().Count()}")
    return geoSite
}

package mutsumi_core.component.geodata

// 对齐 mihomo component/geodata/utils.go：geoMode/geoLoaderName/geoSiteMatcher
// 全局态、Verify、LoadGeoSiteMatcher/LoadGeoIPMatcher（双层 singleflight）与缓存清理。

import mutsumi_base.common.singleflight.Group
import mutsumi_base.common.utils.{ToLower, TrimSpace}
import mutsumi_core.component.geodata.router
import mutsumi_contract.constant
import mutsumi_log.log.{Infoln, Warnln}

private var geoMode: Bool = false
private var geoLoaderName: String = "memconservative"
private var geoSiteMatcher: String = "succinct"

public func GeodataMode(): Bool {
    return geoMode
}

public func LoaderName(): String {
    return geoLoaderName
}

public func SiteMatcherName(): String {
    return geoSiteMatcher
}

public func SetGeodataMode(newGeodataMode: Bool): Unit {
    geoMode = newGeodataMode
}

public func SetLoader(newLoader: String): Unit {
    if (newLoader == "memc") {
        geoLoaderName = "memconservative"
        return
    }
    geoLoaderName = newLoader
}

public func SetSiteMatcher(newMatcher: String): Unit {
    if (newMatcher == "mph" || newMatcher == "hybrid") {
        geoSiteMatcher = "mph"
    } else {
        geoSiteMatcher = "succinct"
    }
}

// Verify 对齐 utils.go Verify（"GeoSite.dat"/"GeoIP.dat" 之外报 not support name）。
public func Verify(name: String): Option<Exception> {
    if (name == constant.GeositeName) {
        let (_, err) = LoadGeoSiteMatcher("CN")
        return err
    }
    if (name == constant.GeoipName) {
        let (_, err) = LoadGeoIPMatcher("CN")
        return err
    }
    return Some(IllegalArgumentException("not support name"))
}

private func newListSF(): Group<Array<router.Domain>> {
    let g = Group<Array<router.Domain>>()
    g.StoreResult = true
    return g
}

private func newSiteSF(): Group<router.DomainMatcher> {
    let g = Group<router.DomainMatcher>()
    g.StoreResult = true
    return g
}

private func newIPSF(): Group<router.IPMatcher> {
    let g = Group<router.IPMatcher>()
    g.StoreResult = true
    return g
}

private let loadGeoSiteMatcherListSF: Group<Array<router.Domain>> = newListSF()
private let loadGeoSiteMatcherSF: Group<router.DomainMatcher> = newSiteSF()
private let loadGeoIPMatcherSF: Group<router.IPMatcher> = newIPSF()

// LoadGeoSiteMatcher 对齐 utils.go LoadGeoSiteMatcher
// （'!' 反选 + @attrs 过滤 + list/matcher 双层 singleflight + succinct/mph 选择）。
public func LoadGeoSiteMatcher(countryCode: String): (Option<router.DomainMatcher>, Option<Exception>) {
    if (countryCode == "") {
        return (None, Some(IllegalStateException("country code could not be empty")))
    }
    var not = false
    var cc = countryCode
    if (cc.toArray()[0] == 33) { // '!'
        not = true
        let b0 = cc.toArray() // 闭包捕获中转（不可捕获 var）
        cc = String.fromUtf8(Array<UInt8>(b0.size - 1, { i => b0[i + 1] }))
        if (cc == "") {
            return (None, Some(IllegalStateException("country code could not be empty")))
        }
    }
    cc = ToLower(cc)

    let parts = cc.split("@")
    let listName = TrimSpace(parts[0])
    let attrs = ParseAttrs(Array<String>(parts.size - 1, { i => parts[i + 1] }))
    if (listName == "") {
        return (None, Some(IllegalStateException("empty listname in rule: ${cc}")))
    }
    let matcherName = if (!attrs.IsEmpty()) {
        listName + "@" + attrs.ToString()
    } else {
        listName
    }
    let rawCC = cc // 闭包中转（不可捕获 var）
    let (matcherOpt, err, shared) = loadGeoSiteMatcherSF.Do(matcherName, { =>
        Infoln("Load GeoSite rule: ${matcherName}")
        let (domainsOpt, lerr, lshared) = loadGeoSiteMatcherListSF.Do(listName, { =>
            let (loaderOpt, gerr) = GetGeoDataLoader(geoLoaderName)
            if (gerr.isSome()) {
                return (Array<router.Domain>(0, { _ => router.Domain() }), gerr)
            }
            return loaderOpt.getOrThrow().LoadGeoSite(listName)
        })
        if (lerr.isSome()) {
            if (!lshared) {
                loadGeoSiteMatcherListSF.Forget(listName) // don't store the error result
            }
            return (router.NewEmptyDomainMatcher(), lerr)
        }
        var domains = domainsOpt.getOrThrow()
        if (attrs.IsEmpty()) {
            if (parts.size > 1) {
                Warnln("empty attribute list: ${rawCC}")
            }
        } else {
            let filteredDomains = Array<router.Domain>(domains.size, { _ => router.Domain() })
            var hasAttrMatched = false
            var n: Int64 = 0
            for (domain in domains) {
                if (attrs.Match(domain)) {
                    hasAttrMatched = true
                    filteredDomains[n] = domain
                    n += 1
                }
            }
            if (!hasAttrMatched) {
                Warnln("attribute match no rule: geosite: ${rawCC}")
            }
            domains = Array<router.Domain>(n, { i => filteredDomains[i] })
        }
        if (geoSiteMatcher == "mph") {
            let (m, err) = router.NewMphMatcherGroup(domains)
            if (err.isSome()) {
                return (router.NewEmptyDomainMatcher(), err)
            }
            return (m, None)
        }
        let (m, err) = router.NewSuccinctMatcherGroup(domains)
        if (err.isSome()) {
            return (router.NewEmptyDomainMatcher(), err)
        }
        return (m, None)
    })
    if (err.isSome()) {
        if (!shared) {
            loadGeoSiteMatcherSF.Forget(matcherName) // don't store the error result
        }
        return (None, err)
    }
    let matcher = matcherOpt.getOrThrow()
    if (not) {
        return (Some(router.NewNotDomainMatcherGroup(matcher)), Option<Exception>.None)
    }
    return (Some(matcher), Option<Exception>.None)
}

// LoadGeoIPMatcher 对齐 utils.go LoadGeoIPMatcher。
public func LoadGeoIPMatcher(country: String): (Option<router.IPMatcher>, Option<Exception>) {
    if (country == "") {
        return (None, Some(IllegalStateException("country code could not be empty")))
    }
    var not = false
    var c = country
    if (c.toArray()[0] == 33) { // '!'
        not = true
        let b0 = c.toArray() // 闭包捕获中转（不可捕获 var）
        c = String.fromUtf8(Array<UInt8>(b0.size - 1, { i => b0[i + 1] }))
    }
    c = ToLower(c)
    let key = c // 闭包捕获中转（不可捕获 var）
    let (matcherOpt, err, shared) = loadGeoIPMatcherSF.Do(key, { =>
        Infoln("Load GeoIP rule: ${key}")
        let (loaderOpt, gerr) = GetGeoDataLoader(geoLoaderName)
        if (gerr.isSome()) {
            return (router.NewEmptyIPMatcher(), gerr)
        }
        let (cidrList, lerr) = loaderOpt.getOrThrow().LoadGeoIP(key)
        if (lerr.isSome()) {
            return (router.NewEmptyIPMatcher(), lerr)
        }
        let (m, merr) = router.NewGeoIPMatcher(cidrList)
        if (merr.isSome()) {
            return (router.NewEmptyIPMatcher(), merr)
        }
        return (m, None)
    })
    if (err.isSome()) {
        if (!shared) {
            loadGeoIPMatcherSF.Forget(key) // don't store the error result
            Warnln("Load GeoIP rule: ${key}")
        }
        return (None, err)
    }
    let matcher = matcherOpt.getOrThrow()
    if (not) {
        return (Some(router.NewNotIpMatcherGroup(matcher)), Option<Exception>.None)
    }
    return (Some(matcher), Option<Exception>.None)
}

// ClearGeoSiteCache 对齐 utils.go ClearGeoSiteCache。
public func ClearGeoSiteCache(): Unit {
    loadGeoSiteMatcherListSF.Reset()
    loadGeoSiteMatcherSF.Reset()
}

// ClearGeoIPCache 对齐 utils.go ClearGeoIPCache。
public func ClearGeoIPCache(): Unit {
    loadGeoIPMatcherSF.Reset()
}

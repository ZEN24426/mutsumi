package mutsumi_core.component.geodata

// 对齐 mihomo component/geodata/standard/standard.go：全量读入 + 整表 proto 解码。
// 差异：作为本包文件实现（Go 为子包 + init 注册，见 loader.cj 说明）。

import std.fs

import mutsumi_base.common.utils.EqualsFold
import mutsumi_contract.constant
import mutsumi_core.component.geodata.router

// ReadFile 对齐 standard.ReadFile（缺失文件抛异常，Go 返回 err）。
public func ReadFile(path: String): Array<UInt8> {
    return fs.File.readFrom(path)
}

// ReadAsset 对齐 standard.ReadAsset。
public func ReadAsset(file: String): Array<UInt8> {
    return ReadFile(constant.Path.GetAssetLocation(file))
}

private func loadIP(geoipBytes: Array<UInt8>, country: String): (Array<router.CIDR>, Option<Exception>) {
    let (list, err) = router.DecodeGeoIPList(geoipBytes)
    if (err.isSome()) {
        return (Array<router.CIDR>(0, { _ => router.CIDR() }), err)
    }
    for (geoip in list.Entry) {
        if (EqualsFold(geoip.CountryCode, country)) {
            return (geoip.Cidr, None)
        }
    }
    return (Array<router.CIDR>(0, { _ => router.CIDR() }), Some(IllegalStateException("country ${country} not found")))
}

private func loadSite(geositeBytes: Array<UInt8>, list: String): (Array<router.Domain>, Option<Exception>) {
    let (siteList, err) = router.DecodeGeoSiteList(geositeBytes)
    if (err.isSome()) {
        return (Array<router.Domain>(0, { _ => router.Domain() }), err)
    }
    for (site in siteList.Entry) {
        if (EqualsFold(site.CountryCode, list)) {
            return (site.Domain, None)
        }
    }
    return (Array<router.Domain>(0, { _ => router.Domain() }), Some(IllegalStateException("list ${list} not found")))
}

// StandardLoader 对齐 standardLoader。
public class StandardLoader <: LoaderImplementation {
    public init() {}

    public func LoadSiteByPath(filename: String, list: String): (Array<router.Domain>, Option<Exception>) {
        let geositeBytes: Array<UInt8>
        try {
            geositeBytes = ReadAsset(filename)
        } catch (e: Exception) {
            return (Array<router.Domain>(0, { _ => router.Domain() }),
                Some(IllegalStateException("failed to open file: ${filename}, base error: ${e.message}")))
        }
        return loadSite(geositeBytes, list)
    }

    public func LoadSiteByBytes(geositeBytes: Array<UInt8>, list: String): (Array<router.Domain>, Option<Exception>) {
        return loadSite(geositeBytes, list)
    }

    public func LoadIPByPath(filename: String, country: String): (Array<router.CIDR>, Option<Exception>) {
        let geoipBytes: Array<UInt8>
        try {
            geoipBytes = ReadAsset(filename)
        } catch (e: Exception) {
            return (Array<router.CIDR>(0, { _ => router.CIDR() }),
                Some(IllegalStateException("failed to open file: ${filename}, base error: ${e.message}")))
        }
        return loadIP(geoipBytes, country)
    }

    public func LoadIPByBytes(geoipBytes: Array<UInt8>, country: String): (Array<router.CIDR>, Option<Exception>) {
        return loadIP(geoipBytes, country)
    }
}

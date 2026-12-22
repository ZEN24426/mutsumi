package mutsumi_core.component.geodata

// 对齐 mihomo component/geodata/geodataproto.go + geodata.go：
// LoaderImplementation/Loader 接口与 loader 注册表。
// 差异：Go 靠各 loader 子包 init() + 空导入注册；Cangjie 无此机制，
// 由本包 ensureBuiltinLoaders()（Once）自动注册 "standard" 与
// "memconservative"（空导入等效物），亦可由外部显式
// RegisterGeoDataLoaderImplementationCreator 覆盖。

import std.collection.HashMap
import std.sync.Mutex

import mutsumi_base.common.once.Once
import mutsumi_core.component.geodata.router
import mutsumi_contract.constant

// LoaderImplementation 对齐 geodataproto.go LoaderImplementation。
public interface LoaderImplementation {
    func LoadSiteByPath(filename: String, list: String): (Array<router.Domain>, Option<Exception>)
    func LoadSiteByBytes(geositeBytes: Array<UInt8>, list: String): (Array<router.Domain>, Option<Exception>)
    func LoadIPByPath(filename: String, country: String): (Array<router.CIDR>, Option<Exception>)
    func LoadIPByBytes(geoipBytes: Array<UInt8>, country: String): (Array<router.CIDR>, Option<Exception>)
}

// Loader 对齐 geodataproto.go Loader（组合 + LoadGeoSite/LoadGeoIP）。
public interface Loader {
    func LoadGeoSite(list: String): (Array<router.Domain>, Option<Exception>)
    func LoadGeoIP(country: String): (Array<router.CIDR>, Option<Exception>)
}

// GeoDataLoader 对齐 geodata.go loader 结构体。
public class GeoDataLoader <: Loader {
    private let impl: LoaderImplementation

    init(impl: LoaderImplementation) {
        this.impl = impl
    }

    public func LoadGeoSite(list: String): (Array<router.Domain>, Option<Exception>) {
        return impl.LoadSiteByPath(constant.GeositeName, list)
    }

    public func LoadGeoIP(country: String): (Array<router.CIDR>, Option<Exception>) {
        return impl.LoadIPByPath(constant.GeoipName, country)
    }
}

private let loadersMu: Mutex = Mutex()
private var loaders: HashMap<String, () -> LoaderImplementation> = HashMap<String, () -> LoaderImplementation>()
private let builtinOnce: Once = Once()

// RegisterGeoDataLoaderImplementationCreator 对齐同名函数。
public func RegisterGeoDataLoaderImplementationCreator(name: String, loader: () -> LoaderImplementation): Unit {
    loadersMu.lock()
    try {
        loaders.add(name, loader)
    } finally {
        loadersMu.unlock()
    }
}

private func getGeoDataLoaderImplementation(name: String): (Option<LoaderImplementation>, Option<Exception>) {
    ensureBuiltinLoaders()
    loadersMu.lock()
    let creator = loaders.get(name)
    loadersMu.unlock()
    match (creator) {
        case Some(c) =>
            return (Some(c()), None)
        case None =>
            return (None, Some(IllegalStateException("unable to locate GeoData loader ${name}")))
    }
}

// ensureBuiltinLoaders 注册内置 loader（Go 各子包 init() 的等效物）。
public func ensureBuiltinLoaders(): Unit {
    builtinOnce.Do {
        RegisterGeoDataLoaderImplementationCreator("standard", { => StandardLoader() })
        RegisterGeoDataLoaderImplementationCreator("memconservative", { => NewMemConservativeLoader() })
    }
}

// GetGeoDataLoader 对齐同名函数。
public func GetGeoDataLoader(name: String): (Option<Loader>, Option<Exception>) {
    let (impl, err) = getGeoDataLoaderImplementation(name)
    match (err) {
        case Some(e) =>
            return (None, Some(e))
        case None =>
            return (Some(GeoDataLoader(impl.getOrThrow())), None)
    }
}

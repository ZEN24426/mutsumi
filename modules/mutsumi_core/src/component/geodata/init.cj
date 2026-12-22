package mutsumi_core.component.geodata

// 对齐 mihomo component/geodata/init.go：InitGeoSite/InitGeoIP/InitASN。
// 下载经 component/resource.httpGet（最小 HTTP/1.1 客户端，批 56）。

import std.collection.HashMap
import std.fs
import std.sync.{Mutex, AtomicBool}

import mutsumi_core.component.mmdb
import mutsumi_core.component.resource
import mutsumi_contract.constant
import mutsumi_log.log.{Infoln, Warnln}

private var initGeoSite: Bool = false
private var initGeoIP: Int64 = 0 // 0=未校验 1=geodata 2=mmdb
private var initASN: Bool = false

private let initGeoSiteMutex: Mutex = Mutex()
private let initGeoIPMutex: Mutex = Mutex()
private let initASNMutex: Mutex = Mutex()

private let geoIpEnable: AtomicBool = AtomicBool(false)
private let geoSiteEnable: AtomicBool = AtomicBool(false)
private let asnEnable: AtomicBool = AtomicBool(false)

private var geoIpUrl: String = ""
private var mmdbUrl: String = ""
private var geoSiteUrl: String = ""
private var asnUrl: String = ""

// os.Stat + os.IsNotExist 等价：空路径/非法路径视为不存在（Go 语义：
// os.Stat("") 返回 ENOENT 错误而非 panic，Cangjie fs.exists 会抛异常）
func pathExists(p: String): Bool {
    try {
        return fs.exists(p)
    } catch (e: Exception) {
        return false
    }
}


public func GeoIpUrl(): String {
    return geoIpUrl
}

public func SetGeoIpUrl(url: String): Unit {
    geoIpUrl = url
}

public func MmdbUrl(): String {
    return mmdbUrl
}

public func SetMmdbUrl(url: String): Unit {
    mmdbUrl = url
}

public func GeoSiteUrl(): String {
    return geoSiteUrl
}

public func SetGeoSiteUrl(url: String): Unit {
    geoSiteUrl = url
}

public func ASNUrl(): String {
    return asnUrl
}

public func SetASNUrl(url: String): Unit {
    asnUrl = url
}

// DownloadToPath：远端下载并落盘（resource.httpGet，直连；超时 DefaultHttpTimeout）。
public func DownloadToPath(url: String, path: String): Option<Exception> {
    if (url == "") {
        return Some(IllegalStateException("can't download: empty url to ${path}"))
    }
    try {
        let resp = resource.httpGet(url, HashMap<String, String>(),
            resource.DefaultHttpTimeout, 0, "")
        fs.File.writeTo(path, resp.Body)
        return None
    } catch (e: Exception) {
        return Some(e)
    }
}

// downloadToPath 对齐 init.go downloadToPath。
private func downloadToPath(url: String, path: String): Option<Exception> {
    return DownloadToPath(url, path)
}

// InitGeoSite 对齐 init.go InitGeoSite。
public func InitGeoSite(): Option<Exception> {
    geoSiteEnable.store(true)
    initGeoSiteMutex.lock()
    try {
        if (!pathExists(constant.Path.GeoSite())) {
            Infoln("Can't find GeoSite.dat, start download")
            match (downloadToPath(GeoSiteUrl(), constant.Path.GeoSite())) {
                case Some(e) =>
                    return Some(IllegalStateException("can't download GeoSite.dat: ${e.message}"))
                case None =>
                    ()
            }
            Infoln("Download GeoSite.dat finish")
            initGeoSite = false
        }
        if (!initGeoSite) {
            match (Verify(constant.GeositeName)) {
                case Some(err) =>
                    Warnln("GeoSite.dat invalid, remove and download: ${err.message}")
                    try {
                        fs.remove(constant.Path.GeoSite())
                    } catch (e: Exception) {
                        return Some(IllegalStateException("can't remove invalid GeoSite.dat: ${e.message}"))
                    }
                    match (downloadToPath(GeoSiteUrl(), constant.Path.GeoSite())) {
                        case Some(e) =>
                            return Some(IllegalStateException("can't download GeoSite.dat: ${e.message}"))
                        case None =>
                            ()
                    }
                case None =>
                    ()
            }
            initGeoSite = true
        }
        return None
    } finally {
        initGeoSiteMutex.unlock()
    }
}

// InitGeoIP 对齐 init.go InitGeoIP（geodata 模式用 GeoIP.dat，否则用 Country.mmdb）。
public func InitGeoIP(): Option<Exception> {
    geoIpEnable.store(true)
    initGeoIPMutex.lock()
    try {
        if (GeodataMode()) {
            if (!pathExists(constant.Path.GeoIP())) {
                Infoln("Can't find GeoIP.dat, start download")
                match (downloadToPath(GeoIpUrl(), constant.Path.GeoIP())) {
                    case Some(e) =>
                        return Some(IllegalStateException("can't download GeoIP.dat: ${e.message}"))
                    case None =>
                        ()
                }
                Infoln("Download GeoIP.dat finish")
                initGeoIP = 0
            }
            if (initGeoIP != 1) {
                match (Verify(constant.GeoipName)) {
                    case Some(err) =>
                        Warnln("GeoIP.dat invalid, remove and download: ${err.message}")
                        try {
                            fs.remove(constant.Path.GeoIP())
                        } catch (e: Exception) {
                            return Some(IllegalStateException("can't remove invalid GeoIP.dat: ${e.message}"))
                        }
                        match (downloadToPath(GeoIpUrl(), constant.Path.GeoIP())) {
                            case Some(e) =>
                                return Some(IllegalStateException("can't download GeoIP.dat: ${e.message}"))
                            case None =>
                                ()
                        }
                    case None =>
                        ()
                }
                initGeoIP = 1
            }
            return None
        }
        if (!pathExists(constant.Path.MMDB())) {
            Infoln("Can't find MMDB, start download")
            match (downloadToPath(MmdbUrl(), constant.Path.MMDB())) {
                case Some(e) =>
                    return Some(IllegalStateException("can't download MMDB: ${e.message}"))
                case None =>
                    ()
            }
        }
        if (initGeoIP != 2) {
            if (!mmdb.Verify(constant.Path.MMDB())) {
                Warnln("MMDB invalid, remove and download")
                try {
                    fs.remove(constant.Path.MMDB())
                } catch (e: Exception) {
                    return Some(IllegalStateException("can't remove invalid MMDB: ${e.message}"))
                }
                match (downloadToPath(MmdbUrl(), constant.Path.MMDB())) {
                    case Some(e) =>
                        return Some(IllegalStateException("can't download MMDB: ${e.message}"))
                    case None =>
                        ()
                }
            }
            initGeoIP = 2
        }
        return None
    } finally {
        initGeoIPMutex.unlock()
    }
}

// InitASN 对齐 init.go InitASN。
public func InitASN(): Option<Exception> {
    asnEnable.store(true)
    initASNMutex.lock()
    try {
        if (!pathExists(constant.Path.ASN())) {
            Infoln("Can't find ASN.mmdb, start download")
            match (downloadToPath(ASNUrl(), constant.Path.ASN())) {
                case Some(e) =>
                    return Some(IllegalStateException("can't download ASN.mmdb: ${e.message}"))
                case None =>
                    ()
            }
            Infoln("Download ASN.mmdb finish")
            initASN = false
        }
        if (!initASN) {
            if (!mmdb.Verify(constant.Path.ASN())) {
                Warnln("ASN invalid, remove and download")
                try {
                    fs.remove(constant.Path.ASN())
                } catch (e: Exception) {
                    return Some(IllegalStateException("can't remove invalid ASN.mmdb: ${e.message}"))
                }
                match (downloadToPath(ASNUrl(), constant.Path.ASN())) {
                    case Some(e) =>
                        return Some(IllegalStateException("can't download ASN.mmdb: ${e.message}"))
                    case None =>
                        ()
                }
            }
            initASN = true
        }
        return None
    } finally {
        initASNMutex.unlock()
    }
}

public func GeoIpEnable(): Bool {
    return geoIpEnable.load()
}

public func GeoSiteEnable(): Bool {
    return geoSiteEnable.load()
}

public func ASNEnable(): Bool {
    return asnEnable.load()
}

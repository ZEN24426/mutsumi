package mutsumi_core.component.updater

// 对齐 mihomo component/updater（update_geo.go 参数面 + update_ui.go UiUpdater）。
// 差异：update_core.go（自更新下载）[-]；update_geo.go 的 Geo 更新执行体
//（HTTP 下载 mmdb/dat）[-]——仅保留参数全局（executor.updateUpdater 写入、
// GetGeneral 读取）；UiUpdater 的 zip 下载解压 [-]——AutoDownloadUI 对空
// externalUIURL 与上游一致直接返回，非空时 Warnln 不支持。

import std.sync.{AtomicBool, AtomicInt64}

import mutsumi_log.log

// ---- Geo 自动更新参数（update_geo.go）----

let geoAutoUpdate = AtomicBool(false)
let geoUpdateInterval = AtomicInt64(0) // 小时（上游 uint；默认 24 由 config 层补）

// GeoAutoUpdate 返回是否开启 Geo 自动更新。
public func GeoAutoUpdate(): Bool {
    return geoAutoUpdate.load()
}

// SetGeoAutoUpdate 设置是否开启 Geo 自动更新。
public func SetGeoAutoUpdate(v: Bool): Unit {
    geoAutoUpdate.store(v)
}

// GeoUpdateInterval 返回 Geo 自动更新间隔（小时）。
public func GeoUpdateInterval(): Int64 {
    return geoUpdateInterval.load()
}

// SetGeoUpdateInterval 设置 Geo 自动更新间隔（小时）。
public func SetGeoUpdateInterval(v: Int64): Unit {
    geoUpdateInterval.store(v)
}

// ---- UiUpdater（update_ui.go）----

// UiUpdater 外部 UI 下载器。
public class UiUpdater {
    public let ExternalUI: String
    public let ExternalUIURL: String
    public let ExternalUIName: String

    public init(externalUI: String, externalUIURL: String, externalUIName: String) {
        ExternalUI = externalUI
        ExternalUIURL = externalUIURL
        ExternalUIName = externalUIName
    }

    // AutoDownloadUI 自动下载外部 UI。
    // 上游：ExternalUIURL 空/已存在则跳过；非空下载 zip 解压。此处下载 [-]。
    public func AutoDownloadUI(): Unit {
        if (ExternalUI == "") {
            return
        }
        if (ExternalUIURL == "") {
            return
        }
        log.Warnln("download external ui is not supported yet (external-ui: ${ExternalUI})")
    }
}

// DefaultUiUpdater 全局默认 UI 下载器（executor.updateUpdater 装配）。
public var DefaultUiUpdater = UiUpdater("", "", "")

// NewUiUpdater 构造 UiUpdater。
public func NewUiUpdater(externalUI: String, externalUIURL: String, externalUIName: String): UiUpdater {
    return UiUpdater(externalUI, externalUIURL, externalUIName)
}

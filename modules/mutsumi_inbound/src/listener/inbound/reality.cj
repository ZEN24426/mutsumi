package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/reality.go（批 150-E4）。
// 六个入站（vless/vmess/trojan/socks/mixed/http）共用同一份 inbound 字段集。
//
// 差异：limit-fallback-upload/download 自批 150-E6 起接线（Build 落到
// mutsumi_contract.constant 的 LimitFallback（#123 接缝边 2 前在 component/ratelimit），访客直传路径生效），字段名与上游逐一对齐。

import std.collection.ArrayList

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC

// RealityLimitFallbackOption：回退直传限速（inbound tag）。
public class RealityLimitFallbackOption {
    @Tag["after-bytes,omitempty"]
    public var AfterBytes: Int64 = 0
    @Tag["bytes-per-sec,omitempty"]
    public var BytesPerSec: Int64 = 0
    @Tag["burst-bytes-per-sec,omitempty"]
    public var BurstBytesPerSec: Int64 = 0

    public init() {
    }

    public func Build(): constant.LimitFallback {
        constant.LimitFallback(AfterBytes, BytesPerSec, BurstBytesPerSec)
    }

    public func ConfigString(): String {
        return this.Build().ConfigString()
    }
}

// RealityConfigOption：入站 reality-config 段。
public class RealityConfigOption {
    @Tag["dest,omitempty"]
    public var Dest: String = ""
    @Tag["private-key,omitempty"]
    public var PrivateKey: String = ""
    @Tag["short-id,omitempty"]
    public var ShortId: ArrayList<String> = ArrayList<String>()
    @Tag["server-names,omitempty"]
    public var ServerNames: ArrayList<String> = ArrayList<String>()
    @Tag["max-time-difference,omitempty"]
    public var MaxTimeDifference: Int64 = 0
    @Tag["proxy,omitempty"]
    public var Proxy: String = ""
    @Tag["limit-fallback-upload,omitempty"]
    public var LimitFallbackUpload: RealityLimitFallbackOption = RealityLimitFallbackOption()
    @Tag["limit-fallback-download,omitempty"]
    public var LimitFallbackDownload: RealityLimitFallbackOption = RealityLimitFallbackOption()

    public init() {
    }

    // Enabled 对照上游 `config.RealityConfig.PrivateKey != ""`。
    public func Enabled(): Bool {
        return this.PrivateKey != ""
    }

    // Build 对照 inbound.RealityConfig.Build() → reality.Config。
    public func Build(): LC.RealityConfig {
        let c = LC.RealityConfig()
        c.Dest = this.Dest
        c.PrivateKey = this.PrivateKey
        c.ShortId = this.ShortId
        c.ServerNames = this.ServerNames
        c.MaxTimeDifference = this.MaxTimeDifference
        c.Proxy = this.Proxy
        // 批 150-E6 接线：上游是 uint64 三字段，本端沿用 inbound 的 Int64 承载
        // （负值在上游会让 json 解码报错、在本端按"桶建不出来→不限速"退化，见 AUDIT 批 150-E6）。
        c.LimitFallbackUpload = this.LimitFallbackUpload.Build()
        c.LimitFallbackDownload = this.LimitFallbackDownload.Build()
        return c
    }

    public func ConfigString(): String {
        return "reality{dest=${this.Dest},key=${this.PrivateKey}," +
            "short-id=[${String.join(this.ShortId.toArray(), delimiter: ",")}]," +
            "names=[${String.join(this.ServerNames.toArray(), delimiter: ",")}]," +
            "max-time-diff=${this.MaxTimeDifference},proxy=${this.Proxy}," +
            "fb-up=${this.LimitFallbackUpload.ConfigString()}," +
            "fb-down=${this.LimitFallbackDownload.ConfigString()}}"
    }
}

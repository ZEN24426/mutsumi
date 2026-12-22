package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/auth.go 里引用的 reality.Config
// （以及 listener/inbound/reality.go 的 inbound 侧同名字段）。批 150-E4。
//
// 差异：无。LimitFallbackUpload/Download 自批 150-E6 起接线；该值类自 #123 接缝边 2 起在 mutsumi_contract.constant。

import std.collection.ArrayList

import mutsumi_contract.constant

// RealityConfig：入站 REALITY 服务端配置（未 Build 前的原始字符串形态）。
public class RealityConfig {
    public var Dest: String = ""
    public var PrivateKey: String = ""
    public var ShortId: ArrayList<String> = ArrayList<String>()
    public var ServerNames: ArrayList<String> = ArrayList<String>()
    /// 微秒（Go: time.Duration(MaxTimeDifference) * time.Microsecond）
    public var MaxTimeDifference: Int64 = 0
    /// dest 拨号走指定代理（Go: inner.HandleTcp(tunnel, address, Proxy)）
    public var Proxy: String = ""
    /// 访客（未通过核验的连接）双向直传限速；BytesPerSec=0 即不启用（上游默认）
    public var LimitFallbackUpload: constant.LimitFallback = constant.LimitFallback()
    public var LimitFallbackDownload: constant.LimitFallback = constant.LimitFallback()

    public init() {
    }

    // Enabled 对照上游 `config.RealityConfig.PrivateKey != ""` 这一路判断。
    public func Enabled(): Bool {
        return this.PrivateKey != ""
    }

    // ConfigString 供入站 Equal 比较（Go 靠 json.Marshal 比较配置串）。
    // limit-fallback 两段自批 150-E6 起参与比较：改限速值会触发入站重建，和 Go 一致。
    public func ConfigString(): String {
        return "reality{dest=${this.Dest},key=${this.PrivateKey},short-id=[${String.join(this.ShortId.toArray(), delimiter: ",")}]," +
            "names=[${String.join(this.ServerNames.toArray(), delimiter: ",")}],max-time-diff=${this.MaxTimeDifference},proxy=${this.Proxy}," +
            "fb-up=${this.LimitFallbackUpload.ConfigString()},fb-down=${this.LimitFallbackDownload.ConfigString()}}"
    }
}

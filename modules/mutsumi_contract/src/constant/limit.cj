package mutsumi_contract.constant

// 限速回退配置（#123 接缝边 2 下沉件，原在 mutsumi_core.component.ratelimit.limited）。
//
// 为什么在契约层：`listener.config.Reality.LimitFallback{Upload,Download}` 只是把 inbound yaml
// 里这两个结构原样搬到配置对象上，它不需要 Bucket/Clock 这套限速实现体；把值类留在
// component.ratelimit 就让 schema 层反向引 core（#123 四条切边之一）。实现（Bucket /
// RateLimitedReader / newRateLimitedReader）仍留在 component.ratelimit，它反向 import 这里。

// LimitFallback：对应 utls.RealityLimitFallback（字段名按 inbound yaml 的 kebab-case）。
public class LimitFallback {
    /// 传输指定字节后开始限速
    public var AfterBytes: Int64 = 0
    /// 基准速率（字节/秒）；0 = 不启用
    public var BytesPerSec: Int64 = 0
    /// 突发速率（字节/秒），大于 BytesPerSec 时生效
    public var BurstBytesPerSec: Int64 = 0

    public init() {
    }

    public init(afterBytes: Int64, bytesPerSec: Int64, burstBytesPerSec: Int64) {
        this.AfterBytes = afterBytes
        this.BytesPerSec = bytesPerSec
        this.BurstBytesPerSec = burstBytesPerSec
    }

    public func Enabled(): Bool {
        this.BytesPerSec != 0
    }

    /// 配置比较用（入站 Equal 靠它判断 reality-config 是否变化）
    public func ConfigString(): String {
        "{after=${AfterBytes},bps=${BytesPerSec},burst=${BurstBytesPerSec}}"
    }
}

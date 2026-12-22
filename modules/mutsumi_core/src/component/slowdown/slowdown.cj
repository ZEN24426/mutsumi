package mutsumi_core.component.slowdown

// 对齐 mihomo component/slowdown/backoff.go（jpillora/backoff v1.0.0 修改版）。
// Fetcher 失败重试用；SlowDown（HTTP 限速器）随 HTTP 组件后置。

import std.math.pow
import std.sync.AtomicUInt64
import std.time.DateTime

// Backoff 是一个 Duration 计数器，从 Min 起，每次 Duration/ForAttempt 乘 Factor，不超过 Max。
// Min/Max/Factor/Jitter 由使用方配置（Go struct 字段语义）。
public class Backoff {
    private let attemptCounter = AtomicUInt64(0)
    public var Factor: Float64 = 2.0
    public var Jitter: Bool = false
    public var Min: Duration = Duration.Zero
    public var Max: Duration = Duration.Zero

    public init() {}

    public init(factor: Float64, jitter: Bool, min: Duration, max: Duration) {
        this.Factor = factor
        this.Jitter = jitter
        this.Min = min
        this.Max = max
    }

    // NextBackOff 返回当前 attempt 的时长并自增计数（对齐 Go Duration()；
    // 方法名 Duration 与核心类型 Duration 冲突，采用 jpillora/backoff 原名 NextBackOff）。
    public func NextBackOff(): Duration {
        let n = attemptCounter.fetchAdd(1)
        return forAttempt(Float64(n))
    }

    // ForAttempt 返回指定 attempt 的退避时长（attempt 从 0 起）。
    public func forAttempt(attempt: Float64): Duration {
        var minD = Min
        if (minD <= Duration.Zero) {
            minD = Duration.millisecond * 100
        }
        var maxD = Max
        if (maxD <= Duration.Zero) {
            maxD = Duration.second * 10
        }
        if (minD >= maxD) {
            return maxD
        }
        var factor = Factor
        if (factor <= 0.0) {
            factor = 2.0
        }
        // Duration 转毫秒数运算（Int64 精度足够）
        let minMs = Float64(minD.toMilliseconds())
        var durf = minMs * pow(factor, attempt)
        if (Jitter) {
            // randv2.Float64() 等价：非机密用途，纳秒时钟驱动
            let nano = DateTime.now().toUnixTimeStamp().toNanoseconds()
            let r = Float64(nano % 1000000) / 1000000.0
            durf = r * (durf - minMs) + minMs
        }
        if (durf > Float64(Int64.Max)) {
            return maxD
        }
        var dur = Duration.millisecond * Int64(durf)
        if (dur < minD) {
            dur = minD
        }
        if (dur > maxD) {
            dur = maxD
        }
        return dur
    }

    // Reset 重置 attempt 计数。
    public func Reset(): Unit {
        attemptCounter.store(0)
    }

    // Attempt 返回当前 attempt 计数。
    public func Attempt(): Float64 {
        return Float64(attemptCounter.load())
    }

    // AddAttempt 计数加一。
    public func AddAttempt(): Unit {
        attemptCounter.fetchAdd(1)
    }

    // Copy 返回同参数的新 Backoff（不含计数）。
    public func Copy(): Backoff {
        return Backoff(Factor, Jitter, Min, Max)
    }
}

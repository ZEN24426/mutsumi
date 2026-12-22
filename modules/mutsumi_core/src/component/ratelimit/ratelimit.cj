package mutsumi_core.component.ratelimit

// 令牌桶（批 150-E6）。
//
// 对照 github.com/metacubex/utls/internal/ratelimit（= Canonical 的 juju/ratelimit，
// LGPLv3 + static-linking exception，REALITY 的回落限速用的就是它）：
//   - 时间按等长 tick 计量（fillInterval 一个 tick），每个 tick 补 quantum 个令牌；
//   - 只有在取令牌时才做算术，常数时间完成，不记录当前时间而记录 latestTick；
//   - NewBucketWithRate 用 1e9*quantum/rate 反解 fillInterval，并把 |Rate()-rate|/rate
//     压进 1% 以内（rateMargin），quantum 按 q*11/10 缓慢指数增长地试探。
// 单位统一用 Int64 纳秒（Go 的 time.Duration 也是 ns），便于逐 tick 对拍。

import std.sync.Mutex
import std.time.DateTime

// Go 的 Clock 接口（Now/Sleep），测试里换成假时钟即可确定性复现逐 tick 行为。
public interface Clock {
    func Now(): Int64
    func Sleep(ns: Int64): Unit
}

public class RealClock <: Clock {
    public func Now(): Int64 {
        DateTime.now().toUnixTimeStamp().toNanoseconds()
    }

    public func Sleep(ns: Int64): Unit {
        if (ns > 0) {
            sleep(Duration.nanosecond * ns)
        }
    }
}

let rateMargin: Float64 = 0.01

/// 可用 maxWait=0x7fffffffffffffff 表达 Go 的 infinityDuration（take 里只做 > 比较）。
public let INFINITY_NS: Int64 = 0x7fffffffffffffff

func nowNs(): Int64 {
    DateTime.now().toUnixTimeStamp().toNanoseconds()
}

public class Bucket {
    let clock: Clock
    let startTime: Int64
    let capacity: Int64
    let mu = Mutex()
    var quantum: Int64 = 1
    // ns；Go 里是 time.Duration
    var fillInterval: Int64 = 1
    // 有消费者欠账时为负
    var availableTokens: Int64
    var latestTick: Int64 = 0

    /// 对照 NewBucketWithQuantumAndClock：三个参数都必须为正，桶初始是满的。
    public init(fillInterval: Int64, capacity: Int64, quantum: Int64, clock: Clock) {
        if (fillInterval <= 0) {
            throw IllegalArgumentException("token bucket fill interval is not > 0")
        }
        if (capacity <= 0) {
            throw IllegalArgumentException("token bucket capacity is not > 0")
        }
        if (quantum <= 0) {
            throw IllegalArgumentException("token bucket quantum is not > 0")
        }
        this.clock = clock
        this.startTime = clock.Now()
        this.fillInterval = fillInterval
        this.capacity = capacity
        this.quantum = quantum
        this.availableTokens = capacity
    }

    // ---- 内部算法（对照 ratelimit.go 的小写函数）----

    func currentTick(now: Int64): Int64 {
        (now - startTime) / fillInterval
    }

    func adjustavailableTokens(tick: Int64): Unit {
        let lastTick = this.latestTick
        this.latestTick = tick
        if (this.availableTokens >= this.capacity) {
            return
        }
        this.availableTokens = this.availableTokens + (tick - lastTick) * this.quantum
        if (this.availableTokens > this.capacity) {
            this.availableTokens = this.capacity
        }
    }

    /// 返回还需等待的 ns（0 表示立即可用）；ok=false 表示超过 maxWait、未取任何令牌。
    func take(now: Int64, count: Int64, maxWait: Int64): (Int64, Bool) {
        if (count <= 0) {
            return (0, true)
        }
        let tick = currentTick(now)
        adjustavailableTokens(tick)
        let avail = this.availableTokens - count
        if (avail >= 0) {
            this.availableTokens = avail
            return (0, true)
        }
        // 缺的令牌向上取整到 quantum 的整数倍——不到那个 tick 是不会有的
        let endTick = tick + (-avail + this.quantum - 1) / this.quantum
        let endTime = this.startTime + endTick * this.fillInterval
        let waitTime = endTime - now
        if (waitTime > maxWait) {
            return (0, false)
        }
        this.availableTokens = avail
        return (waitTime, true)
    }

    // ---- 对外 API ----

    /// 取 count 个令牌，不够就阻塞到够为止（Go: Wait）。
    public func Wait(count: Int64): Unit {
        let d = Take(count)
        if (d > 0) {
            clock.Sleep(d)
        }
    }

    /// 取 count 个令牌但不阻塞，返回调用方应等待的 ns。
    public func Take(count: Int64): Int64 {
        mu.lock()
        let (d, _) = take(clock.Now(), count, INFINITY_NS)
        mu.unlock()
        d
    }

    /// 只在等待不超过 maxWait 时才取（Go: WaitMaxDuration）。
    public func WaitMaxDuration(count: Int64, maxWait: Int64): Bool {
        mu.lock()
        let (d, ok) = take(clock.Now(), count, maxWait)
        mu.unlock()
        if (d > 0) {
            clock.Sleep(d)
        }
        ok
    }

    /// 立刻能取多少取多少（Go: TakeAvailable），不阻塞。
    public func TakeAvailable(count: Int64): Int64 {
        mu.lock()
        let now = clock.Now()
        var n: Int64 = 0
        if (count > 0) {
            adjustavailableTokens(currentTick(now))
            if (this.availableTokens > 0) {
                n = count
                if (n > this.availableTokens) {
                    n = this.availableTokens
                }
                this.availableTokens = this.availableTokens - n
            }
        }
        mu.unlock()
        n
    }

    public func Available(): Int64 {
        mu.lock()
        adjustavailableTokens(currentTick(clock.Now()))
        let v = this.availableTokens
        mu.unlock()
        v
    }

    public func Capacity(): Int64 {
        this.capacity
    }

    /// 每秒令牌数（Go: Rate，float64 除法）
    public func Rate(): Float64 {
        1e9 * Float64(this.quantum) / Float64(this.fillInterval)
    }
}

func nextQuantum(q: Int64): Int64 {
    var q1 = q * 11 / 10
    if (q1 == q) {
        q1 = q + 1
    }
    q1
}

/// 对照 NewBucketWithRateAndClock。
/// Go 找不到合适 quantum 时 panic（会打死整个进程）；这里返回 None，由调用方退化为不限速
/// 并打日志——见 AUDIT 批 150-E6 的有意偏差表。
public func newBucketWithRate(rate: Float64, capacity: Int64, clock: Clock): Option<Bucket> {
    // !(rate > 0) 同时挡掉 0、负数与 NaN（Go 的 panic 面，本端退化为不限速）。
    // 上界挡住 Int64 转换溢出的浮点值：本仓唯一调用方传的是 Int64 字节率，
    // 最大 9.2e18，正好落在可表示区间内。
    if (!(rate > 0.0) || rate > 9.3e18 || capacity <= 0) {
        return None
    }
    let tb = Bucket(1, capacity, 1, clock)
    var quantum: Int64 = 1
    while (quantum < (1 << 50)) {
        let raw = 1e9 * Float64(quantum) / rate
        if (raw < 9.3e18) {
            let fillInterval = Int64(raw)
            if (fillInterval > 0) {
                tb.fillInterval = fillInterval
                tb.quantum = quantum
                let diff = rate - tb.Rate()
                let abs = if (diff < 0.0) { -diff } else { diff }
                if (abs / rate <= rateMargin) {
                    return Some(tb)
                }
            }
        }
        quantum = nextQuantum(quantum)
    }
    None
}

public func newBucketWithRate(rate: Float64, capacity: Int64): Option<Bucket> {
    newBucketWithRate(rate, capacity, RealClock())
}

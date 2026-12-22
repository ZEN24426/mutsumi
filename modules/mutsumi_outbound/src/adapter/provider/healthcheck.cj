package mutsumi_outbound.adapter.provider

// 对照 mihomo adapter/provider/healthcheck.go。
// 差异：
//   - Go errgroup.SetLimit(10) → errGroup（MultiConditionMonitor 计数信号量，
//     go 在任务内部阻塞 acquire，并发上限等价）；
//   - Go regexp2 → std.regex.Regex（单参构造无 flag，探针实测）；
//   - lastTouch atomic.TypedValue[time.Time] → AtomicInt64（unix ms，0=从未）；
//   - expectedStatus 为值类型 utils.IntRanges<UInt16>，Go nil 语义由
//     空 ranges 承载（空 Check 恒 true，nil 语义匹配）；
//   - time.NewTicker → 200ms sleep 分片轮询 ctx.Done()。

import std.collection.{ArrayList, HashMap, HashSet}
import std.regex.Regex
import std.sync.{AtomicInt64, ConditionID, MultiConditionMonitor, Mutex}
import std.time.DateTime

import mutsumi_base.common.context
import mutsumi_base.common.singledo
import mutsumi_base.common.utils
import mutsumi_contract.constant
import mutsumi_log.log.Debugln

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

public class HealthCheckOption {
    public var URL: String = ""
    public var Interval: UInt64 = 0

    public init() {
    }
}

// extraOption：分组注册的附加健康检查参数（对照 Go extraOption）。
class extraOption {
    var expectedStatus: utils.IntRanges<UInt16>
    let filters: HashSet<String>

    init(expectedStatus: utils.IntRanges<UInt16>) {
        this.expectedStatus = expectedStatus
        this.filters = HashSet<String>()
    }
}

// errGroup：并发受限任务组（对照 Go errgroup.Group + SetLimit(10)）。
class errGroup {
    private let mon = MultiConditionMonitor()
    private let cid: ConditionID
    private let limit: Int64
    private var running: Int64 = 0
    private var active: Int64 = 0 // running + 等待 acquire 的

    init(limit: Int64) {
        this.limit = limit
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    // go：提交任务（不阻塞调用方）；任务内部先竞争并发额度再执行。
    func go(f: () -> Unit): Unit {
        this.mon.lock()
        this.active += 1
        this.mon.unlock()
        spawn {
            mon.lock()
            while (running >= limit) {
                mon.wait(cid, timeout: Duration.millisecond * 200)
            }
            running += 1
            mon.unlock()
            try {
                f()
            } catch (e: Exception) {
                // 对照 errgroup：任务错误被 Wait 丢弃（本组任务恒返回 nil）
            }
            mon.lock()
            running -= 1
            active -= 1
            mon.notifyAll(cid)
            mon.unlock()
        }
    }

    // wait：阻塞直至全部任务完成。
    func wait(): Unit {
        this.mon.lock()
        while (this.active > 0) {
            this.mon.wait(this.cid, timeout: Duration.millisecond * 200)
        }
        this.mon.unlock()
    }
}

public class HealthCheck {
    private let ctx: context.Context
    private let ctxCancel: () -> Unit
    private let urlV: String
    private let mu: Mutex
    private var extra: HashMap<String, extraOption>
    private var proxiesV: Array<constant.Proxy>
    private var intervalMs: Int64 // Go interval time.Duration
    private let lazy: Bool
    private let expectedStatusV: utils.IntRanges<UInt16>
    private let lastTouch: AtomicInt64 // unix ms；0 = 从未 touch
    private let singleDo: singledo.Single<Unit>
    private let timeoutMs: Int64

    init(ctx: context.Context, ctxCancel: () -> Unit, proxies: Array<constant.Proxy>, url: String,
            intervalMs: Int64, lazy: Bool, expectedStatus: utils.IntRanges<UInt16>,
            timeoutMs: Int64) {
        this.ctx = ctx
        this.ctxCancel = ctxCancel
        this.proxiesV = proxies
        this.urlV = url
        this.intervalMs = intervalMs
        this.lazy = lazy
        this.expectedStatusV = expectedStatus
        this.timeoutMs = timeoutMs
        this.extra = HashMap<String, extraOption>()
        this.mu = Mutex()
        this.lastTouch = AtomicInt64(0)
        this.singleDo = singledo.NewSingle<Unit>(Duration.second)
    }

    // process：周期健康检查主循环（对照 Go process；阻塞调用线程，
    // 调用方须 spawn）。ctx 取消后退出。
    public func process(): Unit {
        spawn {
            this.check()
        }
        var nextAt = nowMs() + this.intervalMs
        while (!this.ctx.Done()) {
            sleep(Duration.millisecond * 200)
            let n = nowMs()
            if (n >= nextAt) {
                nextAt = n + this.intervalMs
                if (!this.lazy || n - this.lastTouch.load() < this.intervalMs) {
                    this.check()
                } else {
                    Debugln("Skip once health check because we are lazy")
                }
            }
        }
    }

    public func setProxies(proxies: Array<constant.Proxy>): Unit {
        this.mu.lock()
        this.proxiesV = proxies
        this.mu.unlock()
    }

    // url：健康检查测试 URL（上游直接字段访问；provider.cj MarshalJSON 使用）。
    public func url(): String {
        return this.urlV
    }

    // expectedStatus：期望状态码区间（provider.cj MarshalJSON 使用）。
    public func expectedStatus(): utils.IntRanges<UInt16> {
        return this.expectedStatusV
    }

    public func registerHealthCheckTask(url: String, expectedStatus: utils.IntRanges<UInt16>, filter: String, interval: UInt64): Unit {
        let trimmed = utils.TrimSpace(url)
        if (trimmed == "" || trimmed == this.urlV) {
            Debugln("ignore invalid health check url: ${trimmed}")
            return
        }

        this.mu.lock()
        // if the provider has not set up health checks, then modify it to be the same as the group's interval
        if (this.intervalMs == 0) {
            this.intervalMs = Int64(interval) * 1000
        }

        // prioritize the use of previously registered configurations, especially those from provider
        if (this.extra.contains(trimmed)) {
            // provider default health check does not set filter
            if (trimmed != this.urlV && filter != "") {
                splitAndAddFiltersToExtra(filter, this.extra.get(trimmed).getOrThrow())
            }
            Debugln("health check url: ${trimmed} exists")
            this.mu.unlock()
            return
        }

        let option = extraOption(expectedStatus)
        splitAndAddFiltersToExtra(filter, option)
        this.extra.add(trimmed, option)
        this.mu.unlock()
    }

    public func auto(): Bool {
        return this.intervalMs != 0
    }

    public func touch(): Unit {
        this.lastTouch.store(nowMs())
    }

    public func check(): Unit {
        this.mu.lock()
        let proxies = this.proxiesV
        this.mu.unlock()
        if (proxies.size == 0) {
            return
        }

        let (_, _, _) = this.singleDo.Do({ =>
            let id = utils.NewUUIDV4().toString()
            Debugln("Start New Health Checking {${id}}")
            let b = errGroup(10)

            this.mu.lock()
            let extraSnapshot = ArrayList<(String, extraOption)>()
            for ((u, o) in this.extra) {
                extraSnapshot.add((u, o))
            }
            this.mu.unlock()

            // execute default health check
            let option = extraOption(this.expectedStatusV)
            this.execute(b, this.urlV, id, option, proxies)

            // execute extra health check
            if (extraSnapshot.size != 0) {
                for ((u, o) in extraSnapshot) {
                    this.execute(b, u, id, o, proxies)
                }
            }
            b.wait()
            Debugln("Finish A Health Checking {${id}}")
            return ((), None)
        })
    }

    private func execute(b: errGroup, url: String, uid: String, option: extraOption, proxies: Array<constant.Proxy>): Unit {
        let trimmed = utils.TrimSpace(url)
        if (trimmed == "") {
            Debugln("Health Check has been skipped due to testUrl is empty, {${uid}}")
            return
        }

        var filterReg: Option<Regex> = None
        if (option.filters.size != 0) {
            let sb = StringBuilder()
            var first = true
            for (f in option.filters) {
                if (!first) {
                    sb.append("|")
                }
                first = false
                sb.append(f)
            }
            filterReg = Some(Regex(sb.toString()))
        }

        for (p0 in proxies) {
            // skip proxies that do not require health check
            if (filterReg.isSome()) {
                if (!filterReg.getOrThrow().matches(p0.Name())) {
                    continue
                }
            }

            let p = p0
            b.go({ =>
                let (ictx, cancel) = context.WithTimeout(this.ctx, Duration.millisecond * this.timeoutMs)
                Debugln("Health Checking, proxy: ${p.Name()}, url: ${trimmed}, id: {${uid}}")
                let _ = p.URLTest(ictx, trimmed, option.expectedStatus)
                cancel()
                Debugln("Health Checked, proxy: ${p.Name()}, url: ${trimmed}, alive: ${p.AliveForTestUrl(trimmed)}, delay: ${p.LastDelayForTestUrl(trimmed)} ms uid: {${uid}}")
            })
        }
    }

    public func close(): Unit {
        this.ctxCancel()
    }

    // closed：只读探针，供 Provider.Closed() 转发（任务 #114）。cancel 之后 process() 的
    // 200ms 轮询循环会在下一次迭代退出，所以这里的 true 表示"已请求终止"，不是"循环已退出"。
    public func closed(): Bool {
        return this.ctx.Done()
    }
}

func splitAndAddFiltersToExtra(filter: String, option: extraOption): Unit {
    let trimmed = utils.TrimSpace(filter)
    if (trimmed != "") {
        for (regex0 in trimmed.split("`")) {
            let regex = utils.TrimSpace(regex0)
            if (regex != "") {
                option.filters.add(regex)
            }
        }
    }
}

public func NewHealthCheck(proxies: Array<constant.Proxy>, url: String, timeout: UInt64, interval: UInt64, lazy: Bool, expectedStatus: utils.IntRanges<UInt16>): HealthCheck {
    var expected = expectedStatus
    var interval2 = interval
    if (url == "") {
        expected = utils.NewUInt16Ranges("")
        interval2 = UInt64(0)
    }
    var timeout2 = timeout
    if (timeout2 == UInt64(0)) {
        timeout2 = UInt64(5000)
    }
    let (ctx, cancel) = context.WithCancel(context.Background())

    return HealthCheck(ctx, cancel, proxies, url,
        Int64(interval2) * 1000, lazy, expected, Int64(timeout2))
}

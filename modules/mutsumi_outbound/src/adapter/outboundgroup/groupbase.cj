package mutsumi_outbound.adapter.outboundgroup

// 对照 mihomo adapter/outboundgroup/groupbase.go。
// 差异：
//   - Go GroupBase 内嵌 *outbound.Base → Cangjie 类继承（GroupBase <: Base，
//     super 仅传 Name/Type，BaseOption 其余零值）；
//   - EmptyFallback 为 Option<constant.Proxy>（Go C.Proxy nil 语义）；
//     GetProxies 空时无 fallback 抛 IllegalStateException（Go 会返回含 nil
//     的切片，后续必然空指针）；
//   - regexp2 → std.regex.Regex（部分匹配语义一致）；
//   - Go strings.EqualFold → toAsciiLower 比较（类型名均 ASCII）；
//   - time.Since(failedTime) → unix ms 差值；atomic.Bool → AtomicBool；
//   - URLTest 并发收集：proxy.URLTest 吞错返回 0（成功恒 >=1ms，adapter.cj
//     实证），t != 0 ⟺ Go err == nil。

import std.collection.{ArrayList, HashSet, HashMap}
import std.regex.Regex
import std.sync.{AtomicBool, Mutex}
import std.time.DateTime

import mutsumi_outbound.adapter.outbound
import mutsumi_base.common.context
import mutsumi_base.common.utils
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_log.log.{Debugln, Warnln}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// u32ArraysEqual：uint32 数组逐元素相等（对照 Go slices.Equal）。
private func u32ArraysEqual(a: Array<UInt32>, b: Array<UInt32>): Bool {
    if (a.size != b.size) {
        return false
    }
    for (i in 0..a.size) {
        if (a[i] != b[i]) {
            return false
        }
    }
    return true
}

public class GroupBaseOption {
    public var Name: String = ""
    public var Type: constant.AdapterType = constant.AdapterType.Direct
    public var Hidden: Bool = false
    public var Icon: String = ""
    public var Filter: String = ""
    public var ExcludeFilter: String = ""
    public var ExcludeType: String = ""
    public var TestTimeout: Int64 = 0
    public var MaxFailedTimes: Int64 = 0
    public var EmptyFallback: Option<constant.Proxy> = None
    public var Providers: Array<P.ProxyProvider> = Array<P.ProxyProvider>(0, {_ =>
        throw IllegalStateException("unreachable") })

    public init() {
    }
}

// NewGroupBase：GroupBase 工厂（对照 Go NewGroupBase）。
public func NewGroupBase(opt: GroupBaseOption): GroupBase {
    return GroupBase(opt)
}

// groupBaseOptionToBaseOption：GroupBaseOption → BaseOption（Go 内嵌
// outbound.NewBase(outbound.BaseOption{Name/Type}) 的等价构造）。
private func groupBaseOptionToBaseOption(opt: GroupBaseOption): outbound.BaseOption {
    let b = outbound.BaseOption()
    b.Name = opt.Name
    b.Type = opt.Type
    return b
}

// GroupBase：分组公共基座（对照 Go GroupBase；继承 outbound.Base 承担
// C.ProxyAdapter / DialOptions / ResolveUDP 契约）。
public open class GroupBase <: outbound.Base {
    private let hiddenV: Bool
    private let iconV: String
    private let filterRegs: Array<Regex>
    private let excludeFilterRegs: Array<Regex>
    private let excludeTypeArray: Array<String>
    protected let providersV: Array<P.ProxyProvider>
    private let failedTestMu: Mutex
    private var failedTimes: Int64
    private var failedTimeMs: Int64
    private let failedTesting: AtomicBool
    private let testTimeoutV: Int64
    private let maxFailedTimesV: Int64
    private let emptyFallbackV: Option<constant.Proxy>

    // for GetProxies
    private let getProxiesMutex: Mutex
    private var providerVersions: Array<UInt32>
    private var providerProxies: Array<constant.Proxy>

    public init(opt: GroupBaseOption) {
        super(groupBaseOptionToBaseOption(opt))

        var excludeTypeArray: Array<String> = Array<String>(0, {_ => ""})
        if (opt.ExcludeType != "") {
            excludeTypeArray = opt.ExcludeType.split("|")
        }
        this.excludeTypeArray = excludeTypeArray

        let excludeFilterRegs = ArrayList<Regex>()
        if (opt.ExcludeFilter != "") {
            for (excludeFilter in opt.ExcludeFilter.split("`")) {
                excludeFilterRegs.add(Regex(excludeFilter))
            }
        }
        this.excludeFilterRegs = excludeFilterRegs.toArray()

        let filterRegs = ArrayList<Regex>()
        if (opt.Filter != "") {
            for (f in opt.Filter.split("`")) {
                filterRegs.add(Regex(f))
            }
        }
        this.filterRegs = filterRegs.toArray()

        var testTimeout = opt.TestTimeout
        if (testTimeout == 0) {
            testTimeout = 5000
        }
        var maxFailedTimes = opt.MaxFailedTimes
        if (maxFailedTimes == 0) {
            maxFailedTimes = 5
        }

        this.hiddenV = opt.Hidden
        this.iconV = opt.Icon
        this.providersV = opt.Providers
        this.failedTestMu = Mutex()
        this.failedTimes = 0
        this.failedTimeMs = 0
        this.failedTesting = AtomicBool(false)
        this.testTimeoutV = testTimeout
        this.maxFailedTimesV = maxFailedTimes
        this.emptyFallbackV = opt.EmptyFallback

        this.getProxiesMutex = Mutex()
        this.providerVersions = Array<UInt32>(0, repeat: UInt32(0))
        this.providerProxies = Array<constant.Proxy>(0, {_ =>
            throw IllegalStateException("unreachable") })
    }

    public func Hidden(): Bool {
        return hiddenV
    }

    public func Icon(): String {
        return iconV
    }

    public func EmptyFallback(): Option<constant.Proxy> {
        return emptyFallbackV
    }

    public func Touch(): Unit {
        for (pd in providersV) {
            pd.Touch()
        }
    }

    // GetProxies：聚合各 provider 代理（版本缓存 + filter/exclude 多级过滤；
    // 对照 Go GetProxies）。
    public func GetProxies(touch: Bool): Array<constant.Proxy> {
        let providerVersions = Array<UInt32>(providersV.size, { i: Int64 =>
            if (touch) { // touch first
                providersV[i].Touch()
            }
            providersV[i].Version()
        })

        // thread safe
        getProxiesMutex.lock()

        // return the cached proxies if version not changed
        if (u32ArraysEqual(providerVersions, this.providerVersions)) {
            let cached = providerProxies
            getProxiesMutex.unlock()
            return cached
        }

        var proxies = ArrayList<constant.Proxy>()
        if (filterRegs.size == 0) {
            for (pd in providersV) {
                for (p in pd.Proxies()) {
                    proxies.add(p)
                }
            }
        } else {
            for (pd in providersV) {
                if (pd.VehicleType() == P.VehicleType.Compatible) { // compatible provider unneeded filter
                    for (p in pd.Proxies()) {
                        proxies.add(p)
                    }
                    continue
                }

                let newProxies = ArrayList<constant.Proxy>()
                let proxiesSet = HashSet<String>()
                for (filterReg in filterRegs) {
                    for (p in pd.Proxies()) {
                        let name = p.Name()
                        if (filterReg.matches(name)) {
                            if (!proxiesSet.contains(name)) {
                                proxiesSet.add(name)
                                newProxies.add(p)
                            }
                        }
                    }
                }
                for (p in newProxies) {
                    proxies.add(p)
                }
            }
        }

        // Multiple filers means that proxies are sorted in the order in which the filers appear.
        // Although the filter has been performed once in the previous process,
        // when there are multiple providers, the array needs to be reordered as a whole.
        if (providersV.size > 1 && filterRegs.size > 1) {
            let newProxies = ArrayList<constant.Proxy>()
            let proxiesSet = HashSet<String>()
            for (filterReg in filterRegs) {
                for (p in proxies) {
                    let name = p.Name()
                    if (filterReg.matches(name)) {
                        if (!proxiesSet.contains(name)) {
                            proxiesSet.add(name)
                            newProxies.add(p)
                        }
                    }
                }
            }
            for (p in proxies) { // add not matched proxies at the end
                let name = p.Name()
                if (!proxiesSet.contains(name)) {
                    proxiesSet.add(name)
                    newProxies.add(p)
                }
            }
            proxies = newProxies
        }

        if (excludeFilterRegs.size > 0) {
            let newProxies = ArrayList<constant.Proxy>()
            for (p in proxies) {
                let name = p.Name()
                var excluded = false
                for (excludeFilterReg in excludeFilterRegs) {
                    if (excludeFilterReg.matches(name)) {
                        excluded = true
                        break
                    }
                }
                if (!excluded) {
                    newProxies.add(p)
                }
            }
            proxies = newProxies
        }

        if (excludeTypeArray.size > 0) {
            let newProxies = ArrayList<constant.Proxy>()
            for (p in proxies) {
                let mType = p.Type().toString()
                var excluded = false
                for (excludeType in excludeTypeArray) {
                    // Go strings.EqualFold（类型名均 ASCII）
                    if (mType.toAsciiLower() == excludeType.toAsciiLower()) {
                        excluded = true
                        break
                    }
                }
                if (!excluded) {
                    newProxies.add(p)
                }
            }
            proxies = newProxies
        }

        if (proxies.size == 0) {
            getProxiesMutex.unlock()
            if (emptyFallbackV.isSome()) {
                return [emptyFallbackV.getOrThrow()]
            }
            // Go 返回含 nil 的切片（后续必然空指针）；显式报错
            throw IllegalStateException("group ${Name()} has no proxies and no empty fallback")
        }

        // only cache when proxies not empty
        this.providerVersions = providerVersions
        this.providerProxies = proxies.toArray()

        let result = this.providerProxies
        getProxiesMutex.unlock()
        return result
    }

    // URLTest：并发测试全部分组代理（对照 Go GroupBase.URLTest）。
    // proxy.URLTest 吞错返回 0（成功恒 >=1ms）：t != 0 ⟺ Go err == nil。
    open public func URLTest(ctx: context.Context, url: String, expectedStatus: utils.IntRanges<UInt16>): (HashMap<String, UInt16>, Option<Exception>) {
        let wg = utils.WaitGroup()
        let lock = Mutex()
        let mp = HashMap<String, UInt16>()
        let proxies = GetProxies(false)
        for (proxy in proxies) {
            wg.Add(1)
            spawn {
                let delay = proxy.URLTest(ctx, url, expectedStatus)
                if (delay != UInt16(0)) {
                    lock.lock()
                    mp.add(proxy.Name(), delay)
                    lock.unlock()
                }
                wg.Done()
            }
        }
        wg.Wait()

        if (mp.size == 0) {
            return (mp, Some(Exception("get delay: all proxies timeout")))
        }
        return (mp, None)
    }

    // onDialFailed：拨号失败计数，超限触发健康检查（对照 Go onDialFailed）。
    func onDialFailed(adapterType: constant.AdapterType, err: Exception, fn: () -> Unit): Unit {
        if (adapterType == constant.AdapterType.Direct || adapterType == constant.AdapterType.Compatible ||
            adapterType == constant.AdapterType.Reject || adapterType == constant.AdapterType.Pass ||
            adapterType == constant.AdapterType.RejectDrop) {
            return
        }

        if (err is constant.ErrNotSupport) {
            return
        }

        spawn {
            if (err.message.contains("connection refused")) {
                fn()
                return
            }

            failedTestMu.lock()
            failedTimes += 1
            if (failedTimes == 1) {
                Debugln("ProxyGroup: ${Name()} first failed")
                failedTimeMs = nowMs()
            } else {
                if (nowMs() - failedTimeMs > testTimeoutV) {
                    failedTimes = 0
                    failedTestMu.unlock()
                    return
                }

                Debugln("ProxyGroup: ${Name()} failed count: ${failedTimes}")
                if (failedTimes >= maxFailedTimesV) {
                    Warnln("because ${Name()} failed multiple times, activate health check")
                    fn()
                }
            }
            failedTestMu.unlock()
        }
    }

    // healthCheck：触发全部 provider 健康检查（open：URLTest 分组覆写）。
    public open func healthCheck(): Unit {
        if (failedTesting.load()) {
            return
        }

        failedTesting.store(true)
        let wg = utils.WaitGroup()
        for (proxyProvider in providersV) {
            wg.Add(1)
            let pd = proxyProvider
            spawn {
                pd.HealthCheck()
                wg.Done()
            }
        }

        wg.Wait()
        failedTesting.store(false)
        failedTimes = 0
    }

    func onDialSuccess(): Unit {
        if (!failedTesting.load()) {
            failedTimes = 0
        }
    }
}

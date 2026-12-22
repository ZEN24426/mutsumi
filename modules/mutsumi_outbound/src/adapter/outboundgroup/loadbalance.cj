package mutsumi_outbound.adapter.outboundgroup

// 对照 mihomo adapter/outboundgroup/loadbalance.go。
// 差异：
//   - Go 内嵌 GroupBase → Cangjie 类继承；错误契约 throw；
//   - strategyFn（Go func 类型）→ 接口 + 策略类（Cangjie 闭包不可捕获
//     可变局部变量：roundRobin idx / stickySessions lruCache 须为类字段）；
//   - [-] golang.org/x/net/publicsuffix：effectiveTLDPlusOne 近似为
//     "取最后两个 label"（PSL nuance 如 co.uk 不处理）；
//   - jumpHash：UInt64 乘/加溢出抛异常 → std.overflow.CarryingOp 回绕
//     （探针实证 (carry, wrapped) 元组序、MAX+1→(true,0)）；
//   - key/idx 加法回绕统一 carryingAdd；
//   - metadata 非 null（Go *C.Metadata nil 检查删除，调用方恒传）。

import std.collection.{ArrayList, HashMap}
import std.overflow.CarryingOp
import std.sync.Mutex

import mutsumi_contract.common.callback
import mutsumi_base.common.context
import mutsumi_schema.common.json
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.lru
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.utils
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P

public class LoadBalanceOption {
    @Tag["strategy,omitempty"]
    public var Strategy: String = ""
    @Tag["hash-key,omitempty"]
    public var HashKey: String = ""

    public init() {
    }
}

// strategyFn：负载均衡策略（Go func 类型 → 接口）。
interface strategyFn {
    func pick(proxies: Array<constant.Proxy>, metadata: constant.Metadata, touch: Bool): constant.Proxy
}

// keyFn：哈希键提取函数（对照 Go keyFn）。
type keyFn = (constant.Metadata) -> String

// effectiveTLDPlusOne：[-] publicsuffix 近似——取最后两个 label
// （无 "." 或以 "." 结尾 → ""，调用方 fallthrough 到 DstIP）。
func effectiveTLDPlusOne(host: String): String {
    let lastDot = host.lastIndexOf(".")
    if (lastDot.isNone()) {
        return ""
    }
    let s = lastDot.getOrThrow()
    if (s == 0 || s == host.size - 1) {
        // ".com" / "com." → 无效
        return ""
    }
    let prevDot = host[0..s].lastIndexOf(".")
    if (prevDot.isSome()) {
        return host[(prevDot.getOrThrow() + 1)..host.size]
    }
    return host
}

func getKey(metadata: constant.Metadata): String {
    if (metadata.Host != "") {
        // ip host
        let ip = netip.ParseAddr(metadata.Host)
        if (ip.isSome() && ip.getOrThrow().IsValid()) {
            return metadata.Host
        }

        let etld = effectiveTLDPlusOne(metadata.Host)
        if (etld != "") {
            return etld
        }
    }

    if (!metadata.DstIP.IsValid()) {
        return ""
    }

    return metadata.DstIP.toString()
}

func getKeyWithSrcAndDst(metadata: constant.Metadata): String {
    let dst = getKey(metadata)
    let src = metadata.SrcIP.toString()

    return "${src}${dst}"
}

// getKeyWithInUser pins on the authenticated inbound user instead of on an
// address. Both address-derived keys assume one client's traffic to one
// destination is one unit of work, which is false for a client whose single
// unit of work walks several destinations: the hash moves with the host, and
// the egress IP changes underneath a session the destination is tracking.
// The inbound user is the only identity the client itself controls, and
// `IN-USER` rules already match on it -- hence the option value `in-user`,
// which names the same thing those rules do. An unauthenticated request keeps
// the strategy's own key rather than collapsing every such request onto one
// node.
func getKeyWithInUser(fallback: keyFn): keyFn {
    return { metadata: constant.Metadata =>
        if (metadata.InUser != "") {
            return metadata.InUser
        }

        return fallback(metadata)
    }
}

// hashKey resolves the `hash-key` option into a decorator over whichever key
// the chosen strategy derives by default.
func hashKey(name: String): (keyFn) -> keyFn {
    if (name == "") {
        return { fn: keyFn => fn }
    }
    if (name == "in-user") {
        return { fn: keyFn => getKeyWithInUser(fn) }
    }

    throw IllegalArgumentException("unsupported hash-key: ${name}")
}

// nowNanoWrap：key + now(ns) 回绕加法（Go uint64 加自然回绕）。
func nowNanoWrap(key: UInt64): UInt64 {
    let nano = UInt64(nowMs() * 1000000) // time.Now().UnixNano() 近似（ms→ns）
    let (_, wrapped) = key.carryingAdd(nano)
    return wrapped
}

func jumpHash(key: UInt64, buckets: Int32): Int32 {
    var b: Int64 = 0
    var j: Int64 = 0
    var k = key
    let bLen = Int64(buckets)

    while (j < bLen) {
        b = j
        // key = key*2862933555777941757 + 1（回绕：UInt64 溢出抛异常）
        let (_, mul) = k.carryingMul(UInt64(2862933555777941757))
        let (_, added) = mul.carryingAdd(UInt64(1))
        k = added
        j = Int64(Float64(b + 1) * (Float64(Int64(1) << 31) / Float64((k >> 33) + UInt64(1))))
    }

    return Int32(b)
}

// === 策略类（Go 闭包捕获可变状态 → Cangjie 类字段） ===

class roundRobin <: strategyFn {
    private let url: String
    private let mu: Mutex = Mutex()
    private var idx: Int64 = 0

    init(url: String) {
        this.url = url
    }

    public func pick(proxies: Array<constant.Proxy>, metadata: constant.Metadata, touch: Bool): constant.Proxy {
        mu.lock()
        var i: Int64 = 0
        let length = proxies.size
        var found: Option<constant.Proxy> = None
        while (i < length) {
            let id = (idx + i) % length
            let proxy = proxies[id]
            if (proxy.AliveForTestUrl(url)) {
                i += 1
                found = Some(proxy)
                break
            }
            i += 1
        }
        if (touch) {
            idx = (idx + i) % length
        }
        mu.unlock()
        if (found.isSome()) {
            return found.getOrThrow()
        }
        return proxies[0]
    }
}

class consistentHashing <: strategyFn {
    private let url: String
    private let keyOf: keyFn

    init(url: String, keyOf: keyFn) {
        this.url = url
        this.keyOf = keyOf
    }

    public func pick(proxies: Array<constant.Proxy>, metadata: constant.Metadata, touch: Bool): constant.Proxy {
        var key = utils.MapHash(keyOf(metadata))
        let buckets = Int32(proxies.size)
        let maxRetry: Int64 = 5
        for (_ in 0..maxRetry) {
            let idx = jumpHash(key, buckets)
            let proxy = proxies[Int64(idx)]
            if (proxy.AliveForTestUrl(url)) {
                return proxy
            }
            let (_, k2) = key.carryingAdd(UInt64(1))
            key = k2
        }

        // when availability is poor, traverse the entire list to get the available nodes
        for (proxy in proxies) {
            if (proxy.AliveForTestUrl(url)) {
                return proxy
            }
        }

        return proxies[0]
    }
}

class stickySessions <: strategyFn {
    private let url: String
    private let keyOf: keyFn
    private let lruCache: lru.LruCache<UInt64, Int64>

    init(url: String, keyOf: keyFn) {
        this.url = url
        this.keyOf = keyOf
        this.lruCache = lru.LruCache<UInt64, Int64>([
            lru.WithAge<UInt64, Int64>(600), // time.Minute * 10
            lru.WithSize<UInt64, Int64>(1000)
        ])
    }

    public func pick(proxies: Array<constant.Proxy>, metadata: constant.Metadata, touch: Bool): constant.Proxy {
        let key = utils.MapHash(keyOf(metadata))
        let length = proxies.size
        let cached = lruCache.Get(key)
        let has = cached.isSome()
        var idx: Int64 = 0
        if (has) {
            idx = cached.getOrThrow()
        }
        if (!has || idx >= length) {
            idx = Int64(jumpHash(nowNanoWrap(key), Int32(length)))
        }

        var nowIdx = idx
        let maxRetry: Int64 = 5
        var i: Int64 = 1
        while (i < maxRetry) {
            let proxy = proxies[nowIdx]
            if (proxy.AliveForTestUrl(url)) {
                if (!has || nowIdx != idx) {
                    lruCache.Set(key, nowIdx)
                }

                return proxy
            } else {
                nowIdx = Int64(jumpHash(nowNanoWrap(key), Int32(length)))
            }
            i += 1
        }

        lruCache.Set(key, 0)
        return proxies[0]
    }
}

// === LoadBalance ===

public class LoadBalance <: GroupBase & ProxyGroup {
    private let strategyFnV: strategyFn
    private let disableUDPV: Bool
    private let testUrlV: String
    private let expectedStatusV: String

    init(option: GroupCommonOption, strategy: strategyFn, emptyFallback: constant.Proxy, providers: Array<P.ProxyProvider>) {
        super(groupBaseOptionFromCommon(option, constant.AdapterType.LoadBalance, emptyFallback, providers))
        this.strategyFnV = strategy
        this.disableUDPV = option.DisableUDP
        this.testUrlV = option.URL
        this.expectedStatusV = option.ExpectedStatus
    }

    // DialContext implements C.ProxyAdapter
    public override func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let proxy = Unwrap(metadata, true).getOrThrow()
        var c: constant.Conn
        try {
            c = proxy.DialContext(ctx, metadata)
        } catch (e: Exception) {
            onDialFailed(proxy.Type(), e, { => healthCheck() })
            throw e
        }

        c.AppendToChains(this)

        if (net.NeedHandshake(c)) {
            c = callback.NewFirstWriteCallBackConn(c, { err: Option<Exception> =>
                if (err.isNone()) {
                    onDialSuccess()
                } else {
                    onDialFailed(proxy.Type(), err.getOrThrow(), { => healthCheck() })
                }
            })
        }

        return c
    }

    // ListenPacketContext implements C.ProxyAdapter
    public override func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        let proxy = Unwrap(metadata, true).getOrThrow()
        let pc: constant.PacketConn
        try {
            pc = proxy.ListenPacketContext(ctx, metadata)
        } catch (e: Exception) {
            onDialFailed(proxy.Type(), e, { => healthCheck() })
            throw e
        }
        pc.AppendToChains(this)

        return pc
    }

    // SupportUDP implements C.ProxyAdapter
    public override func SupportUDP(): Bool {
        return !disableUDPV
    }

    // IsL3Protocol implements C.ProxyAdapter
    public override func IsL3Protocol(metadata: constant.Metadata): Bool {
        return Unwrap(metadata, false).getOrThrow().IsL3Protocol(metadata)
    }

    // Unwrap implements C.ProxyAdapter
    public override func Unwrap(metadata: constant.Metadata, touch: Bool): Option<constant.Proxy> {
        let proxies = GetProxies(touch)
        return Some(strategyFnV.pick(proxies, metadata, touch))
    }

    // WriteMapping implements 控制面 JSON 快路径（覆写 Base：分组不输出 id 键）
    public override func WriteMapping(m: json.JsonMapping): Unit {
        let all = ArrayList<String>()
        for (proxy in GetProxies(false)) {
            all.add(proxy.Name())
        }
        m.Put("type", Type().toString())
        m.Put("all", all)
        m.Put("testUrl", testUrlV)
        m.Put("expectedStatus", expectedStatusV)
        m.Put("hidden", Hidden())
        m.Put("icon", Icon())
        m.Put("emptyFallback", EmptyFallback().getOrThrow().Name())
    }

    // Providers implements ProxyGroup
    public func Providers(): Array<P.ProxyProvider> {
        return providersV
    }

    // Proxies implements ProxyGroup
    public func Proxies(): Array<constant.Proxy> {
        return GetProxies(false)
    }

    // Now implements ProxyGroup
    public func Now(): String {
        return ""
    }
}

// NewLoadBalance：构造 LoadBalance 分组（对照 Go；非法 strategy/hash-key throw）。
public func NewLoadBalance(option: GroupCommonOption, loadBalanceOption: LoadBalanceOption, emptyFallback: constant.Proxy, providers: Array<P.ProxyProvider>): LoadBalance {
    let withKey = hashKey(loadBalanceOption.HashKey)
    var strategy: strategyFn
    if (loadBalanceOption.Strategy == "" || loadBalanceOption.Strategy == "consistent-hashing") {
        strategy = consistentHashing(option.URL, withKey(getKey))
    } else if (loadBalanceOption.Strategy == "round-robin") {
        // Rejected rather than ignored: round-robin hashes nothing, so a
        // hash-key here means the config expects stickiness it will not get.
        if (loadBalanceOption.HashKey != "") {
            throw IllegalArgumentException("unsupported hash-key: round-robin does not hash")
        }
        strategy = roundRobin(option.URL)
    } else if (loadBalanceOption.Strategy == "sticky-sessions") {
        strategy = stickySessions(option.URL, withKey(getKeyWithSrcAndDst))
    } else {
        throw IllegalArgumentException("unsupported strategy: ${loadBalanceOption.Strategy}")
    }
    return LoadBalance(option, strategy, emptyFallback, providers)
}

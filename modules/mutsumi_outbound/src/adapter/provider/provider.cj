package mutsumi_outbound.adapter.provider

// 对照 mihomo adapter/provider/provider.go。
// 差异：
//   - Go 内嵌组合（baseProvider / *resource.Fetcher）→ Cangjie 组合字段 + 委托；
//   - 错误契约：New* / 解析失败 throw（本批统一 throw 风格，verify 用
//     checkThrows 断言）；
//   - [-] runtime.SetFinalizer 自动 GC 关闭（Cangjie 无 finalizer，此前批次
//     autoClose 同因跳过）；
//   - [-] HTTPVehicle.SetInRead 订阅头回调 + cachefile 订阅信息持久化
//     （component/profile、transport/http 未移植）：subscriptionInfo 恒 None；
//   - [-] component/age：age-secret-key 非空直接 throw（NewProxiesParser）；
//   - MarshalJSON：updatedAt 输出 unix 毫秒（Go time.Time 零值经 omitempty
//     不省略——struct 非 empty；CompatibleProvider 对应 0）；Proxies 经各代理
//     MarshalJSON → json.Parse 展开嵌入；
//   - yaml.Unmarshal 失败回退 convert.ConvertsV2Ray；"proxies" 字段缺失报
//     "file must have a `proxies` field"。

import std.collection.{ArrayList, HashMap, HashSet}
import std.regex.Regex
import std.sync.Mutex
import std.time.DateTime

import mutsumi_outbound.adapter
import mutsumi_schema.common.convert
import mutsumi_schema.common.json
import mutsumi_base.common.utils
import mutsumi_schema.common.yaml
import mutsumi_core.component.resource
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_core.tunnel.statistic

public let ReservedName: String = "default"

// HealthCheckT：类内 HealthCheck() 方法名遮蔽同名类（对齐上游 DelayHistoryT 先例）。
type HealthCheckT = HealthCheck

// baseProvider：订阅提供者公共基座（对照 Go baseProvider）。
public class baseProvider {
    protected let mu: Mutex
    private let nameV: String
    protected var proxiesV: Array<constant.Proxy>
    private let healthCheckV: HealthCheckT
    private var versionV: UInt32
    // serialV：对象身份戳，供 reload 时区分"换对象"与"同对象重复应用"（接口注释见
    // constant/provider/interface.cj 的 Provider.Serial）。
    private let serialV: UInt64 = P.NextProviderSerial()

    public func Serial(): UInt64 {
        return serialV
    }

    public init(name: String, proxies: Array<constant.Proxy>, healthCheck: HealthCheckT) {
        this.mu = Mutex()
        this.nameV = name
        this.proxiesV = proxies
        this.healthCheckV = healthCheck
        this.versionV = UInt32(0)
    }

    public func Name(): String {
        return nameV
    }

    public func Version(): UInt32 {
        mu.lock()
        let v = versionV
        mu.unlock()
        return v
    }

    public func Initial(): Unit {
        if (healthCheckV.auto()) {
            spawn {
                healthCheckV.process()
            }
        }
    }

    public func HealthCheck(): Unit {
        healthCheckV.check()
    }

    public func Type(): P.ProviderType {
        return P.ProviderType.Proxy
    }

    public func Proxies(): Array<constant.Proxy> {
        mu.lock()
        let ps = proxiesV
        mu.unlock()
        return ps
    }

    public func Count(): Int64 {
        mu.lock()
        let n = proxiesV.size
        mu.unlock()
        return n
    }

    public func Touch(): Unit {
        healthCheckV.touch()
    }

    public func HealthCheckURL(): String {
        return healthCheckV.url()
    }

    // ExpectedStatus：期望状态码区间（上游直接访问 healthCheck.expectedStatus；
    // MarshalJSON 使用）。
    public func ExpectedStatus(): utils.IntRanges<UInt16> {
        return healthCheckV.expectedStatus()
    }

    public func RegisterHealthCheckTask(url: String, expectedStatus: utils.IntRanges<UInt16>, filter: String, interval: UInt64): Unit {
        healthCheckV.registerHealthCheckTask(url, expectedStatus, filter, interval)
    }

    // setProxies：内容更新回调（Fetcher onUpdate 路径；对照 Go setProxies）。
    public func setProxies(proxies: Array<constant.Proxy>): Unit {
        mu.lock()
        proxiesV = proxies
        // uint32 溢出回绕（Go 自然回绕；Cangjie UInt32 溢出抛异常，边界手工回绕）
        if (versionV == UInt32(0xffffffff)) {
            versionV = UInt32(0)
        } else {
            versionV += UInt32(1)
        }
        mu.unlock()
        healthCheckV.setProxies(proxies)
        if (healthCheckV.auto()) {
            spawn {
                healthCheckV.check()
            }
        }
    }

    public func Close(): Unit {
        healthCheckV.close()
    }

    public func Closed(): Bool {
        return healthCheckV.closed()
    }
}

// providerForApiToJSON：providerForApi 结构 → JSON 字节
// （对照 Go json.Marshal(providerForApi{...})；键序由 json.Marshal 决定）。
private func providerForApiToJSON(name: String, providerType: P.ProviderType, vehicleType: P.VehicleType,
        proxies: Array<constant.Proxy>, testUrl: String, expectedStatus: String,
        updatedAt: Int64, subscriptionInfo: Option<SubscriptionInfo>): Array<Byte> {
    let mapping = HashMap<String, Any>()
    mapping.add("name", name)
    mapping.add("type", providerType.toString())
    mapping.add("vehicleType", vehicleType.toString())
    let arr = ArrayList<Any>()
    for (p in proxies) {
        arr.add(json.Parse(String.fromUtf8(p.MarshalJSON())))
    }
    mapping.add("proxies", arr)
    mapping.add("testUrl", testUrl)
    mapping.add("expectedStatus", expectedStatus)
    mapping.add("updatedAt", updatedAt)
    if (subscriptionInfo.isSome()) {
        let si = subscriptionInfo.getOrThrow()
        let sm = HashMap<String, Any>()
        sm.add("Upload", si.Upload)
        sm.add("Download", si.Download)
        sm.add("Total", si.Total)
        sm.add("Expire", si.Expire)
        mapping.add("subscriptionInfo", sm)
    }
    return json.Marshal(mapping).toArray()
}

// closeProviderConnections：更新后关闭提供者名下全部连接（对照 Go
// proxySetProvider.closeAllConnections；Tracker 接口仅 ID/Info，须下转型
// constant.Conn / constant.PacketConn 取 ProviderChains）。
private func closeProviderConnections(name: String): Unit {
    statistic.DefaultManager.Range({ c: statistic.Tracker =>
        if (c is constant.Conn) {
            let cc = (c as constant.Conn).getOrThrow()
            for (chain in cc.ProviderChains().Items()) {
                if (chain == name) {
                    cc.Close()
                    break
                }
            }
        } else {
            if (c is constant.PacketConn) {
                let pc = (c as constant.PacketConn).getOrThrow()
                for (chain in pc.ProviderChains().Items()) {
                    if (chain == name) {
                        pc.Close()
                        break
                    }
                }
            }
        }
        return true
    })
}

// === ProxySetProvider ===

// ProxySetProvider：文件/HTTP 车辆订阅提供者（对照 Go ProxySetProvider）。
public class ProxySetProvider <: P.ProxyProvider {
    private let bp: baseProvider
    private let fetcher: resource.Fetcher<Array<constant.Proxy>>
    // subscriptionInfo：[-] HTTPVehicle.SetInRead + cachefile 未移植，恒 None
    private let subscriptionInfoV: Option<SubscriptionInfo> = None

    init(bp: baseProvider, fetcher: resource.Fetcher<Array<constant.Proxy>>) {
        this.bp = bp
        this.fetcher = fetcher
    }

    public func MarshalJSON(): Array<Byte> {
        return providerForApiToJSON(Name(), Type(), VehicleType(), Proxies(),
            bp.HealthCheckURL(), bp.ExpectedStatus().toString(),
            fetcher.UpdatedAt().toUnixTimeStamp().toMilliseconds(), subscriptionInfoV)
    }

    // Name implements P.Provider
    public func Name(): String {
        return fetcher.Name()
    }

    // VehicleType implements P.Provider
    public func VehicleType(): P.VehicleType {
        return fetcher.VehicleType()
    }

    // Type implements P.Provider
    public func Type(): P.ProviderType {
        return bp.Type()
    }

    // Update implements P.Provider
    public func Update(): Unit {
        let _ = fetcher.Update()
    }

    // Initial implements P.Provider
    public func Initial(): Unit {
        bp.Initial()
        let _ = fetcher.Initial()
        // cachefile 订阅信息读取：[-]（component/profile 未移植）
        closeProviderConnections(Name())
    }

    // Proxies implements P.ProxyProvider
    public func Proxies(): Array<constant.Proxy> {
        return bp.Proxies()
    }

    // Count implements P.ProxyProvider
    public func Count(): Int64 {
        return bp.Count()
    }

    // Touch implements P.ProxyProvider
    public func Touch(): Unit {
        bp.Touch()
    }

    // HealthCheck implements P.ProxyProvider
    public func HealthCheck(): Unit {
        bp.HealthCheck()
    }

    // Version implements P.ProxyProvider
    public func Version(): UInt32 {
        return bp.Version()
    }

    // RegisterHealthCheckTask implements P.ProxyProvider
    public func RegisterHealthCheckTask(url: String, expectedStatus: utils.IntRanges<UInt16>, filter: String, interval: UInt64): Unit {
        bp.RegisterHealthCheckTask(url, expectedStatus, filter, interval)
    }

    // HealthCheckURL implements P.ProxyProvider
    public func HealthCheckURL(): String {
        return bp.HealthCheckURL()
    }

    public func Close(): Unit {
        bp.Close()
        fetcher.Close()
    }

    public func Closed(): Bool {
        return bp.Closed() && fetcher.Closed()
    }

    public func Serial(): UInt64 {
        return bp.Serial()
    }
}

// payloadToAny：typed payload 列表规范为 yaml canonical 形态 ArrayList<Any>。
// Cangjie `is` 对泛型实参严格校验（不协变）：ArrayList<HashMap<...>> 不是
// ArrayList<Any>，而 yaml.Marshal 只认 canonical 形态，须先装箱。
private func payloadToAny(payload: ArrayList<HashMap<String, Any>>): ArrayList<Any> {
    let out = ArrayList<Any>()
    for (e in payload) {
        out.add(e)
    }
    return out
}

// NewProxySetProvider：构造文件/HTTP 订阅提供者（对照 Go；解析失败 throw）。
public func NewProxySetProvider(name: String, interval: Duration, payload: ArrayList<HashMap<String, Any>>,
        parser: resource.Parser<Array<constant.Proxy>>, vehicle: P.Vehicle, hc: HealthCheck): ProxySetProvider {
    var proxies: Array<constant.Proxy> = ArrayList<constant.Proxy>().toArray()
    if (payload.size > 0) { // using as fallback proxies
        // ProxySchema{Proxies: payload} 序列化 yaml 后走 parser（对照 Go）
        let schema = HashMap<String, Any>()
        schema.add("proxies", payloadToAny(payload))
        let buf = yaml.Marshal(schema).toArray()
        proxies = parser(buf)
        // direct call setProxies on hc to avoid starting a health check process
        // immediately, it should be done by Initial()
        hc.setProxies(proxies)
    }

    let bp = baseProvider(name, proxies, hc)
    let fetcher = resource.Fetcher<Array<constant.Proxy>>(name, interval, vehicle, None, parser,
        { ps: Array<constant.Proxy> =>
            bp.setProxies(ps)
        })
    // HTTPVehicle.SetInRead 订阅头回调：[-]（transport/http 未移植）
    return ProxySetProvider(bp, fetcher)
}

// === InlineProvider ===

// InlineProvider：payload 内联提供者（对照 Go InlineProvider）。
public class InlineProvider <: P.ProxyProvider {
    private let bp: baseProvider
    private var updateAtV: DateTime

    init(bp: baseProvider, updateAt: DateTime) {
        this.bp = bp
        this.updateAtV = updateAt
    }

    public func MarshalJSON(): Array<Byte> {
        return providerForApiToJSON(bp.Name(), Type(), VehicleType(), Proxies(),
            bp.HealthCheckURL(), bp.ExpectedStatus().toString(),
            updateAtV.toUnixTimeStamp().toMilliseconds(), None)
    }

    // Name implements P.Provider
    public func Name(): String {
        return bp.Name()
    }

    // VehicleType implements P.Provider
    public func VehicleType(): P.VehicleType {
        return P.VehicleType.Inline
    }

    // Type implements P.Provider
    public func Type(): P.ProviderType {
        return bp.Type()
    }

    // Update implements P.Provider
    public func Update(): Unit {
        // make api update happy
        updateAtV = DateTime.now()
    }

    // Initial implements P.Provider
    public func Initial(): Unit {
        bp.Initial()
    }

    // Proxies implements P.ProxyProvider
    public func Proxies(): Array<constant.Proxy> {
        return bp.Proxies()
    }

    // Count implements P.ProxyProvider
    public func Count(): Int64 {
        return bp.Count()
    }

    // Touch implements P.ProxyProvider
    public func Touch(): Unit {
        bp.Touch()
    }

    // HealthCheck implements P.ProxyProvider
    public func HealthCheck(): Unit {
        bp.HealthCheck()
    }

    // Version implements P.ProxyProvider
    public func Version(): UInt32 {
        return bp.Version()
    }

    // RegisterHealthCheckTask implements P.ProxyProvider
    public func RegisterHealthCheckTask(url: String, expectedStatus: utils.IntRanges<UInt16>, filter: String, interval: UInt64): Unit {
        bp.RegisterHealthCheckTask(url, expectedStatus, filter, interval)
    }

    // HealthCheckURL implements P.ProxyProvider
    public func HealthCheckURL(): String {
        return bp.HealthCheckURL()
    }

    public func Close(): Unit {
        bp.Close()
    }

    public func Closed(): Bool {
        return bp.Closed()
    }

    public func Serial(): UInt64 {
        return bp.Serial()
    }
}

// NewInlineProvider：构造内联提供者（对照 Go；解析失败 throw）。
public func NewInlineProvider(name: String, payload: ArrayList<HashMap<String, Any>>,
        parser: resource.Parser<Array<constant.Proxy>>, hc: HealthCheck): InlineProvider {
    let schema = HashMap<String, Any>()
    schema.add("proxies", payloadToAny(payload))
    let buf = yaml.Marshal(schema).toArray()
    let proxies = parser(buf)
    // direct call setProxies on hc to avoid starting a health check process
    // immediately, it should be done by Initial()
    hc.setProxies(proxies)

    let bp = baseProvider(name, proxies, hc)
    return InlineProvider(bp, DateTime.now())
}

// === CompatibleProvider ===

// CompatibleProvider：分组内建兼容提供者（对照 Go CompatibleProvider）。
public class CompatibleProvider <: P.ProxyProvider {
    private let bp: baseProvider

    init(bp: baseProvider) {
        this.bp = bp
    }

    public func MarshalJSON(): Array<Byte> {
        return providerForApiToJSON(bp.Name(), Type(), VehicleType(), Proxies(),
            bp.HealthCheckURL(), bp.ExpectedStatus().toString(), 0, None)
    }

    // Name implements P.Provider
    public func Name(): String {
        return bp.Name()
    }

    // VehicleType implements P.Provider
    public func VehicleType(): P.VehicleType {
        return P.VehicleType.Compatible
    }

    // Type implements P.Provider
    public func Type(): P.ProviderType {
        return bp.Type()
    }

    // Update implements P.Provider
    public func Update(): Unit {
    }

    // Initial implements P.Provider
    public func Initial(): Unit {
        bp.Initial()
    }

    // Proxies implements P.ProxyProvider
    public func Proxies(): Array<constant.Proxy> {
        return bp.Proxies()
    }

    // Count implements P.ProxyProvider
    public func Count(): Int64 {
        return bp.Count()
    }

    // Touch implements P.ProxyProvider
    public func Touch(): Unit {
        bp.Touch()
    }

    // HealthCheck implements P.ProxyProvider
    public func HealthCheck(): Unit {
        bp.HealthCheck()
    }

    // Version implements P.ProxyProvider
    public func Version(): UInt32 {
        return bp.Version()
    }

    // RegisterHealthCheckTask implements P.ProxyProvider
    public func RegisterHealthCheckTask(url: String, expectedStatus: utils.IntRanges<UInt16>, filter: String, interval: UInt64): Unit {
        bp.RegisterHealthCheckTask(url, expectedStatus, filter, interval)
    }

    // HealthCheckURL implements P.ProxyProvider
    public func HealthCheckURL(): String {
        return bp.HealthCheckURL()
    }

    public func Close(): Unit {
        bp.Close()
    }

    public func Closed(): Bool {
        return bp.Closed()
    }

    public func Serial(): UInt64 {
        return bp.Serial()
    }
}

// NewCompatibleProvider：构造兼容提供者（对照 Go；空代理列表 throw）。
public func NewCompatibleProvider(name: String, proxies: Array<constant.Proxy>, hc: HealthCheck): CompatibleProvider {
    if (proxies.size == 0) {
        throw IllegalArgumentException("provider need one proxy at least")
    }
    return CompatibleProvider(baseProvider(name, proxies, hc))
}

// === NewProxiesParser ===

// parseOneMapping：单个代理映射的过滤/覆写/解析（对照 Go NewProxiesParser
// 内层 LOOP1 体；命中排除条件直接 return 对齐 continue LOOP1）。
// 注意（对照上游语义）：excludeType 设置时 type 缺失/非字符串 → 跳过该代理；
// name 缺失/非字符串 → 跳过。解析成功时写入 proxies/proxiesSet。
private func parseOneMapping(mapping: HashMap<String, Any>, idx: Int64, filterReg: Regex, filter: String,
        excludeTypeArray: Array<String>, excludeFilterRegs: ArrayList<Regex>, dialerProxy: String,
        overrideOpt: overrideSchema, pdName: String, tunnel: Option<constant.Tunnel>,
        proxies: ArrayList<constant.Proxy>, proxiesSet: HashSet<String>): Unit {
    if (excludeTypeArray.size > 0) {
        let mTypeOpt = mapping.get("type")
        if (mTypeOpt.isNone()) {
            return
        }
        let mType = mTypeOpt.getOrThrow()
        if (!(mType is String)) {
            return
        }
        let pType = (mType as String).getOrThrow()
        for (excludeType in excludeTypeArray) {
            // Go strings.EqualFold（Unicode 折叠）→ ASCII lower（代理类型均 ASCII）
            if (pType.toAsciiLower() == excludeType.toAsciiLower()) {
                return
            }
        }
    }
    let mNameOpt = mapping.get("name")
    if (mNameOpt.isNone()) {
        return
    }
    let mName = mNameOpt.getOrThrow()
    if (!(mName is String)) {
        return
    }
    let name = (mName as String).getOrThrow()
    if (excludeFilterRegs.size > 0) {
        for (excludeFilterReg in excludeFilterRegs) {
            if (excludeFilterReg.matches(name)) {
                return
            }
        }
    }
    if (filter.size > 0) {
        if (!filterReg.matches(name)) {
            return
        }
    }
    if (proxiesSet.contains(name)) {
        return
    }

    if (dialerProxy.size > 0) {
        mapping.add("dialer-proxy", dialerProxy)
    }

    try {
        overrideOpt.Apply(mapping)
    } catch (e: Exception) {
        throw IllegalArgumentException("proxy ${idx} override error: ${e.message}")
    }

    let opts = ArrayList<adapter.ProxyOption>()
    opts.add(adapter.WithProviderName(pdName))
    if (let Some(t) <- tunnel) {
        opts.add(adapter.WithTunnelForAPI(t))
    }
    let (proxyOpt, perr) = adapter.ParseProxy(mapping, opts.toArray())
    if (perr.isSome()) {
        throw IllegalArgumentException("proxy ${idx} error: ${perr.getOrThrow().message}")
    }

    proxiesSet.add(name)
    proxies.add(proxyOpt.getOrThrow())
}

// NewProxiesParser：构造订阅内容解析器（对照 Go；正则非法/age 密钥 throw）。
public func NewProxiesParser(pdName: String, tunnel: Option<constant.Tunnel>, filter: String, excludeFilter: String,
        excludeType: String, dialerProxy: String, overrideOpt: overrideSchema, ageSecretKey: String): resource.Parser<Array<constant.Proxy>> {
    let excludeTypeArray: Array<String> = if (excludeType != "") {
        excludeType.split("|")
    } else {
        Array<String>(0, {_ => ""})
    }

    let excludeFilterRegs = ArrayList<Regex>()
    if (excludeFilter != "") {
        for (ef in excludeFilter.split("`")) {
            try {
                excludeFilterRegs.add(Regex(ef))
            } catch (e: Exception) {
                throw IllegalArgumentException("invalid excludeFilter regex: ${e.message}")
            }
        }
    }

    let filterRegs = ArrayList<Regex>()
    // Go strings.Split("", "`") == [""]（filterRegs 恒非空，驱动解析主循环）；
    // Cangjie "".split(sep) 返回空数组，空 filter 须补一个空串占位
    let filterParts: Array<String> = if (filter == "") {
        Array<String>(1, repeat: "")
    } else {
        filter.split("`")
    }
    for (f in filterParts) {
        try {
            filterRegs.add(Regex(f))
        } catch (e: Exception) {
            throw IllegalArgumentException("invalid filter regex: ${e.message}")
        }
    }

    if (ageSecretKey != "") {
        // component/age 未移植 [-]：age-secret-key 非空直接报错
        throw UnsupportedException("invalid age-secret-key: age decrypt not supported (component/age not ported [-])")
    }

    return { buf: Array<Byte> =>
        var schemaProxies: Option<ArrayList<HashMap<String, Any>>> = None
        var yamlErr: Option<Exception> = None
        try {
            let root = yaml.Unmarshal(String.fromUtf8(buf))
            if (root is HashMap<String, Any>) {
                let m = (root as HashMap<String, Any>).getOrThrow()
                let pxOpt = m.get("proxies")
                if (pxOpt.isSome()) {
                    let px = pxOpt.getOrThrow()
                    if (px is ArrayList<Any>) {
                        let list = ArrayList<HashMap<String, Any>>()
                        var k: Int64 = 0
                        for (e in (px as ArrayList<Any>).getOrThrow()) {
                            if (!(e is HashMap<String, Any>)) {
                                throw IllegalArgumentException("yaml: proxies[${k}] is not a map")
                            }
                            list.add((e as HashMap<String, Any>).getOrThrow())
                            k += 1
                        }
                        schemaProxies = Some(list)
                    } else {
                        throw IllegalArgumentException("yaml: proxies is not a slice")
                    }
                }
                // proxies 字段缺失：保持 None（对照 Go schema.Proxies == nil）
            } else {
                throw IllegalArgumentException("yaml: cannot unmarshal into ProxySchema")
            }
        } catch (e: Exception) {
            yamlErr = Some(e)
        }

        // yaml 解析失败回退 V2Ray 订阅转换（对照 Go yaml.Unmarshal err 分支）
        if (schemaProxies.isNone() && yamlErr.isSome()) {
            schemaProxies = Some(convert.ConvertsV2Ray(buf))
        }
        if (schemaProxies.isNone()) {
            throw IllegalArgumentException("file must have a `proxies` field")
        }

        let proxies = ArrayList<constant.Proxy>()
        let proxiesSet = HashSet<String>()
        for (filterReg in filterRegs) {
            var idx: Int64 = 0
            for (mapping in schemaProxies.getOrThrow()) {
                parseOneMapping(mapping, idx, filterReg, filter, excludeTypeArray, excludeFilterRegs,
                    dialerProxy, overrideOpt, pdName, tunnel, proxies, proxiesSet)
                idx += 1
            }
        }

        if (proxies.size == 0) {
            if (filter.size > 0) {
                throw IllegalArgumentException("doesn't match any proxy, please check your filter")
            }
            throw IllegalArgumentException("file doesn't have any proxy")
        }
        return proxies.toArray()
    }
}

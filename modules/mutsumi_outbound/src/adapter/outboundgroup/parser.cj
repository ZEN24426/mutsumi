package mutsumi_outbound.adapter.outboundgroup

// 对照 mihomo adapter/outboundgroup/parser.go。
// 差异：Go map[string]any → HashMap<String,Any>；Go error 返回 → throw
// IllegalArgumentException（消息对齐上游 %w 包装文本）；regexp2 → std.regex
// （部分匹配语义一致）；[]string AllProxies/AllProviders → Array<String>。

import std.collection.{ArrayList, HashMap}
import std.regex.Regex

import mutsumi_outbound.adapter.provider
import mutsumi_schema.common.json.Tag
import mutsumi_schema.common.structure
import mutsumi_base.common.utils
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_log.log.Errorln

public class GroupCommonOption {
    @Tag["name"]
    public var Name: String = ""
    @Tag["type"]
    public var Type: String = ""
    @Tag["proxies,omitempty"]
    public var Proxies: ArrayList<String> = ArrayList<String>()
    @Tag["use,omitempty"]
    public var Use: ArrayList<String> = ArrayList<String>()
    @Tag["url,omitempty"]
    public var URL: String = ""
    @Tag["interval,omitempty"]
    public var Interval: Int64 = 0
    @Tag["timeout,omitempty"]
    public var TestTimeout: Int64 = 0
    @Tag["max-failed-times,omitempty"]
    public var MaxFailedTimes: Int64 = 0
    @Tag["empty-fallback,omitempty"]
    public var EmptyFallback: String = ""
    @Tag["lazy,omitempty"]
    public var Lazy: Bool = false
    @Tag["disable-udp,omitempty"]
    public var DisableUDP: Bool = false
    @Tag["filter,omitempty"]
    public var Filter: String = ""
    @Tag["exclude-filter,omitempty"]
    public var ExcludeFilter: String = ""
    @Tag["exclude-type,omitempty"]
    public var ExcludeType: String = ""
    @Tag["expected-status,omitempty"]
    public var ExpectedStatus: String = ""
    @Tag["include-all,omitempty"]
    public var IncludeAll: Bool = false
    @Tag["include-all-proxies,omitempty"]
    public var IncludeAllProxies: Bool = false
    @Tag["include-all-providers,omitempty"]
    public var IncludeAllProviders: Bool = false
    @Tag["hidden,omitempty"]
    public var Hidden: Bool = false
    @Tag["icon,omitempty"]
    public var Icon: String = ""

    public init() {
    }
}

// ParseProxyGroup：解析并构造策略分组（对照 Go）。
// config: 分组映射；proxyMap: 已解析代理表；providersMap: 已解析 provider 表；
// allProxies: 全部代理名（include-all-proxies 用）；allProviders: 全部 provider 名。
// 错误契约：throw（decode 失败/type 或 name 缺失 → "format error"）。
public func ParseProxyGroup(config: HashMap<String, Any>, proxyMap: HashMap<String, constant.Proxy>,
        providersMap: HashMap<String, P.ProxyProvider>, allProxies: Array<String>,
        allProviders: Array<String>): ProxyGroup {
    let decoder = structure.NewDecoder(structure.Option(TagName: "group", WeaklyTypedInput: true))

    let groupOption = GroupCommonOption()
    // 对照 Go Lazy: true 预设（decode 不覆盖缺失字段）
    groupOption.Lazy = true
    try {
        decoder.Decode(config, groupOption)
    } catch (_: Exception) {
        throw IllegalArgumentException("format error")
    }

    if (groupOption.Type == "" || groupOption.Name == "") {
        throw IllegalArgumentException("format error")
    }

    if (config.contains("routing-mark")) {
        Errorln("The group [${groupOption.Name}] with routing-mark configuration was removed, " +
            "please set it directly on the proxy instead")
    }
    if (config.contains("interface-name")) {
        Errorln("The group [${groupOption.Name}] with interface-name configuration was removed, " +
            "please set it directly on the proxy instead")
    }
    if (config.contains("dialer-proxy")) {
        Errorln("The group [${groupOption.Name}] with dialer-proxy configuration is not allowed, " +
            "please set it directly on the proxy instead")
    }

    let groupName = groupOption.Name

    if (groupOption.EmptyFallback == "") {
        groupOption.EmptyFallback = "COMPATIBLE"
    }
    let emptyFallbackOpt = proxyMap.get(groupOption.EmptyFallback)
    if (emptyFallbackOpt.isNone()) {
        throw IllegalArgumentException("${groupName}: empty fallback proxy '${groupOption.EmptyFallback}' not found")
    }
    let emptyFallback = emptyFallbackOpt.getOrThrow()
    // 严格禁止 empty-fallback 填分组：Adapter() 为 ProxyGroup 即拒绝（同上游）
    if (emptyFallback.Adapter() is ProxyGroup) {
        throw IllegalArgumentException("${groupName}: empty fallback proxy '${groupOption.EmptyFallback}' not found")
    }

    let providers = ArrayList<P.ProxyProvider>()

    if (groupOption.IncludeAll) {
        groupOption.IncludeAllProviders = true
        groupOption.IncludeAllProxies = true
    }

    if (groupOption.IncludeAllProviders) {
        let use = ArrayList<String>()
        for (name in allProviders) {
            use.add(name)
        }
        groupOption.Use = use
    }
    if (groupOption.IncludeAllProxies) {
        if (groupOption.Filter != "") {
            let filterRegs = ArrayList<Regex>()
            for (filter in groupOption.Filter.split("`")) {
                filterRegs.add(Regex(filter))
            }
            for (p in allProxies) {
                for (filterReg in filterRegs) {
                    if (filterReg.matches(p)) {
                        groupOption.Proxies.add(p)
                    }
                }
            }
        } else {
            for (p in allProxies) {
                groupOption.Proxies.add(p)
            }
        }
        if (groupOption.Proxies.size == 0 && groupOption.Use.size == 0) {
            groupOption.Proxies.add(groupOption.EmptyFallback)
        }
    }

    if (groupOption.Proxies.size == 0 && groupOption.Use.size == 0) {
        throw IllegalArgumentException("${groupName}: `use` or `proxies` missing")
    }

    let expectedStatus = try {
        utils.NewUInt16Ranges(groupOption.ExpectedStatus)
    } catch (e: Exception) {
        throw IllegalArgumentException("${groupName}: ${e.message}")
    }

    let status = groupOption.ExpectedStatus.trimAscii()
    groupOption.ExpectedStatus = if (status == "") {
        "*"
    } else {
        status
    }

    if (groupOption.Use.size != 0) {
        let PDs = try {
            getProviders(providersMap, groupOption.Use.toArray())
        } catch (e: Exception) {
            throw IllegalArgumentException("${groupName}: ${e.message}")
        }

        // 测试 URL 为空时，取 provider 的第一个健康检查 URL
        if (groupOption.URL == "") {
            for (pd in PDs) {
                if (pd.HealthCheckURL() != "") {
                    groupOption.URL = pd.HealthCheckURL()
                    break
                }
            }
            if (groupOption.URL == "") {
                groupOption.URL = constant.DefaultTestURL
            }
        } else {
            addTestUrlToProviders(PDs, groupOption.URL, expectedStatus, groupOption.Filter, UInt64(groupOption.Interval))
        }
        for (pd in PDs) {
            providers.add(pd)
        }
    }

    if (groupOption.Proxies.size != 0) {
        let ps = try {
            getProxies(proxyMap, groupOption.Proxies.toArray())
        } catch (e: Exception) {
            throw IllegalArgumentException("${groupName}: ${e.message}")
        }

        if (providersMap.contains(groupName)) {
            throw IllegalArgumentException("${groupName}: duplicate provider name")
        }

        if (groupOption.URL == "") {
            groupOption.URL = constant.DefaultTestURL
        }

        // select 不需要自动健康检查
        if (groupOption.Type != "select" && groupOption.Type != "relay") {
            if (groupOption.Interval == 0) {
                groupOption.Interval = 300
            }
        }

        let hc = provider.NewHealthCheck(ps, groupOption.URL, UInt64(groupOption.TestTimeout),
            UInt64(groupOption.Interval), groupOption.Lazy, expectedStatus)

        let pd = provider.NewCompatibleProvider(groupName, ps, hc)

        providers.add(pd, at: 0)
        providersMap.add(groupName, pd)
    }

    match (groupOption.Type) {
        case "url-test" =>
            let opt = URLTestOption()
            decoder.Decode(config, opt)
            return NewURLTest(groupOption, opt, emptyFallback, providers.toArray())
        case "select" =>
            let opt = SelectorOption()
            decoder.Decode(config, opt)
            return NewSelector(groupOption, opt, emptyFallback, providers.toArray())
        case "fallback" =>
            let opt = FallbackOption()
            decoder.Decode(config, opt)
            return NewFallback(groupOption, opt, emptyFallback, providers.toArray())
        case "load-balance" =>
            let opt = LoadBalanceOption()
            decoder.Decode(config, opt)
            return NewLoadBalance(groupOption, opt, emptyFallback, providers.toArray())
        case "relay" =>
            throw IllegalArgumentException("unsupported type: The group [${groupName}] with relay type was removed, " +
                "please using dialer-proxy instead")
        case _ =>
            throw IllegalArgumentException("unsupported type: ${groupOption.Type}")
    }
}

func getProxies(mapping: HashMap<String, constant.Proxy>, list: Array<String>): Array<constant.Proxy> {
    let ps = ArrayList<constant.Proxy>()
    for (name in list) {
        let pOpt = mapping.get(name)
        if (pOpt.isNone()) {
            throw IllegalArgumentException("'${name}' not found")
        }
        ps.add(pOpt.getOrThrow())
    }
    return ps.toArray()
}

func getProviders(mapping: HashMap<String, P.ProxyProvider>, list: Array<String>): Array<P.ProxyProvider> {
    let ps = ArrayList<P.ProxyProvider>()
    for (name in list) {
        let pOpt = mapping.get(name)
        if (pOpt.isNone()) {
            throw IllegalArgumentException("'${name}' not found")
        }
        let p = pOpt.getOrThrow()

        if (p.VehicleType() == P.VehicleType.Compatible) {
            throw IllegalArgumentException("proxy group ${name} can't contains in `use`")
        }
        ps.add(p)
    }
    return ps.toArray()
}

func addTestUrlToProviders(providers: Array<P.ProxyProvider>, url: String,
        expectedStatus: utils.IntRanges<UInt16>, filter: String, interval: UInt64): Unit {
    if (providers.size == 0 || url.size == 0) {
        return
    }

    for (pd in providers) {
        pd.RegisterHealthCheckTask(url, expectedStatus, filter, interval)
    }
}

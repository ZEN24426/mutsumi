package mutsumi_outbound.adapter.provider

// 对照 mihomo adapter/provider/parser.go。
// 差异：
//   - 错误契约：ParseProxyProvider 解码/校验失败 throw（本批统一 throw 风格）；
//   - [-] override-expr（override_expr.go，expr 引擎）：override 映射含
//     "override-expr" 键前置抛异常（静默丢弃用户配置不可接受）；
//   - [-] component/age：age-secret-key 非空由 NewProxiesParser 抛异常；
//   - Header map[string][]string → HTTPVehicle 单值头简化（取每键首值，
//     HTTPVehicle 本身 fail-fast [-]）。

import std.collection.{ArrayList, HashMap}

import mutsumi_schema.common.json.Tag
import mutsumi_schema.common.structure
import mutsumi_base.common.utils
import mutsumi_core.component.resource
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P

public class healthCheckSchema {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["url,omitempty"]
    public var URL: String = ""
    @Tag["interval,omitempty"]
    public var Interval: Int64 = 0
    @Tag["timeout,omitempty"]
    public var TestTimeout: Int64 = 0
    @Tag["lazy,omitempty"]
    public var Lazy: Bool = false
    @Tag["expected-status,omitempty"]
    public var ExpectedStatus: String = ""

    public init() {
    }
}

public class proxyProviderSchema {
    @Tag["type"]
    public var Type: String = ""
    @Tag["path,omitempty"]
    public var Path: String = ""
    @Tag["url,omitempty"]
    public var URL: String = ""
    @Tag["proxy,omitempty"]
    public var Proxy: String = ""
    @Tag["interval,omitempty"]
    public var Interval: Int64 = 0
    @Tag["filter,omitempty"]
    public var Filter: String = ""
    @Tag["exclude-filter,omitempty"]
    public var ExcludeFilter: String = ""
    @Tag["exclude-type,omitempty"]
    public var ExcludeType: String = ""
    @Tag["dialer-proxy,omitempty"]
    public var DialerProxy: String = ""
    @Tag["size-limit,omitempty"]
    public var SizeLimit: Int64 = 0
    @Tag["payload,omitempty"]
    public var Payload: ArrayList<HashMap<String, Any>> = ArrayList<HashMap<String, Any>>()
    @Tag["age-secret-key,omitempty"]
    public var AgeSecretKey: String = ""

    @Tag["health-check,omitempty"]
    public var HealthCheck: healthCheckSchema = healthCheckSchema()
    @Tag["override,omitempty"]
    public var Override: overrideSchema = overrideSchema()
    @Tag["header,omitempty"]
    public var Header: HashMap<String, ArrayList<String>> = HashMap<String, ArrayList<String>>()

    public init() {
    }
}

// ParseProxyProvider：解析 proxy-provider 映射（对照 Go；失败 throw）。
public func ParseProxyProvider(name: String, mapping: HashMap<String, Any>, tunnel: Option<constant.Tunnel>): P.ProxyProvider {
    // override-expr：[-] expr 引擎未移植，前置拦截（静默丢弃用户配置不可接受）。
    // 真 YAML 路径下嵌套块是 OrderedMap（UnmarshalOrderedWithPos 保序产物），硬 `is HashMap`
    // 恒 false ⇒ 拦截从不触发，override-expr 被 overrideSchema 当未知键静默忽略（#36 同根第二缺口）。
    let ovRaw = mapping.get("override")
    if (ovRaw.isSome() && utils.IsAnyMap(ovRaw.getOrThrow()) &&
        utils.AnyMapContains(ovRaw.getOrThrow(), "override-expr")) {
        throw UnsupportedException("override-expr not supported (expr engine not ported [-])")
    }

    let decoder = structure.NewDecoder(structure.Option(TagName: "provider", WeaklyTypedInput: true))
    let schema = proxyProviderSchema()
    // 对照 Go schema.HealthCheck.Lazy 预设 true（decode 缺省时不覆盖）
    schema.HealthCheck.Lazy = true
    decoder.Decode(mapping, schema)

    let expectedStatus = utils.NewUInt16Ranges(schema.HealthCheck.ExpectedStatus)

    var hcInterval: UInt64 = UInt64(0)
    if (schema.HealthCheck.Enable) {
        if (schema.HealthCheck.Interval == 0) {
            schema.HealthCheck.Interval = 300
        }
        hcInterval = UInt64(schema.HealthCheck.Interval)
    }
    let hc = NewHealthCheck(ArrayList<constant.Proxy>().toArray(), schema.HealthCheck.URL,
        UInt64(schema.HealthCheck.TestTimeout), hcInterval, schema.HealthCheck.Lazy, expectedStatus)

    let parser = NewProxiesParser(name, tunnel, schema.Filter, schema.ExcludeFilter, schema.ExcludeType,
        schema.DialerProxy, schema.Override, schema.AgeSecretKey)

    if (schema.Type == "inline") {
        return NewInlineProvider(name, schema.Payload, parser, hc)
    }

    let vehicle: P.Vehicle = if (schema.Type == "http") {
        var path = constant.Path.GetPathByHash("proxies", schema.URL)
        if (schema.Path != "") {
            path = constant.Path.Resolve(schema.Path)
            if (!constant.Path.IsSafePath(path)) {
                throw constant.Path.ErrNotSafePath(path)
            }
        }
        // map[string][]string → 单值头简化（取每键首值；HTTPVehicle fail-fast [-]）
        let header = HashMap<String, String>()
        for ((k, vs) in schema.Header) {
            let v0 = vs.get(0)
            if (v0.isSome()) {
                header.add(k, v0.getOrThrow())
            }
        }
        resource.HTTPVehicle(schema.URL, path, schema.Proxy, header, resource.DefaultHttpTimeout, schema.SizeLimit)
    } else {
        if (schema.Type != "file") {
            throw IllegalArgumentException("unsupport vehicle type: ${schema.Type}")
        }
        let path = constant.Path.Resolve(schema.Path)
        if (!constant.Path.IsSafePath(path)) {
            throw constant.Path.ErrNotSafePath(path)
        }
        resource.FileVehicle(path)
    }

    let interval = Duration.second * schema.Interval

    return NewProxySetProvider(name, interval, schema.Payload, parser, vehicle, hc)
}

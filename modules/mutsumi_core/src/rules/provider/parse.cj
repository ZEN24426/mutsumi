package mutsumi_core.rules.provider

// 对齐 mihomo rules/provider/parse.go。
// 差异：bundle（7z）未移植：无 makeBundleFile 参数，RuleSetProvider 不接收 BundleFile。
// 字段映射用 structure.Decoder + @Tag 注解（对齐 Go provider tag）。

import std.collection.{ArrayList, HashMap}

import mutsumi_schema.common.json.Tag
import mutsumi_schema.common.structure
import mutsumi_core.component.resource.{DefaultHttpTimeout, FileVehicle, HTTPVehicle}
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_core.rules.common

class RuleProviderSchema {
    @Tag["type"]
    public var Type: String = ""
    @Tag["behavior,omitempty"]
    public var Behavior: String = ""
    @Tag["path,omitempty"]
    public var Path: String = ""
    @Tag["url,omitempty"]
    public var Url: String = ""
    @Tag["proxy,omitempty"]
    public var Proxy: String = ""
    @Tag["format,omitempty"]
    public var Format: String = ""
    @Tag["interval,omitempty"]
    public var Interval: Int64 = 0
    @Tag["size-limit,omitempty"]
    public var SizeLimit: Int64 = 0
    @Tag["payload,omitempty"]
    public var Payload: ArrayList<String> = ArrayList<String>()
    @Tag["header,omitempty"]
    public var Header: HashMap<String, ArrayList<String>> = HashMap<String, ArrayList<String>>()
}

// ParseRuleProvider 解析 rule-provider 配置映射为 RuleProvider。
public func ParseRuleProvider(name: String, mapping: HashMap<String, Any>,
    parse: common.ParseRuleFunc): P.RuleProvider {
    let schema = RuleProviderSchema()
    let dec = structure.NewDecoder(structure.Option(TagName: "provider", WeaklyTypedInput: true))
    dec.Decode(mapping, schema)
    let behavior = P.ParseBehavior(schema.Behavior)
    let format = P.ParseRuleFormat(schema.Format)

    let vehicle: P.Vehicle = match (schema.Type) {
        case "file" =>
            let path = constant.Path.Resolve(schema.Path)
            if (!constant.Path.IsSafePath(path)) {
                throw constant.Path.ErrNotSafePath(path)
            }
            FileVehicle(path)
        case "http" =>
            var path = constant.Path.GetPathByHash("rules", schema.Url)
            if (schema.Path != "") {
                path = constant.Path.Resolve(schema.Path)
                if (!constant.Path.IsSafePath(path)) {
                    throw constant.Path.ErrNotSafePath(path)
                }
            }
            HTTPVehicle(schema.Url, path, schema.Proxy, flattenHeader(schema.Header),
                DefaultHttpTimeout, schema.SizeLimit)
        case "inline" =>
            return InlineProvider(name, behavior, schema.Payload.toArray(), parse)
        case _ =>
            throw IllegalArgumentException("unsupported vehicle type: ${schema.Type}")
    }

    // Go: time.Duration(uint(schema.Interval)) * time.Second；负数按 0 处理（uint 回绕语义不可取）
    var intervalSec = schema.Interval
    if (intervalSec < 0) {
        intervalSec = 0
    }
    let interval = Duration.second * intervalSec

    return RuleSetProvider(name, behavior, format, interval, vehicle, schema.Payload.toArray(), parse)
}

// flattenHeader：Go header 为 map[string][]string → HTTPVehicle 简化为单值头（取每键首值）。
func flattenHeader(header: HashMap<String, ArrayList<String>>): HashMap<String, String> {
    let out = HashMap<String, String>()
    for ((k, vs) in header) {
        if (vs.size > 0) {
            out.add(k, (vs.get(0)).getOrThrow())
        }
    }
    return out
}

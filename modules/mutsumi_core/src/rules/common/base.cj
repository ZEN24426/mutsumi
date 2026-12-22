package mutsumi_core.rules.common

// 对齐 mihomo rules/common/base.go + final.go：
// ParseRulePayload 规则串拆解（`tp,payload,target(,params...)`）、ParseParams（src/no-resolve）、
// Match（MATCH 兜底规则）。ParseRuleFunc 为解析回调类型（parser.cj 实现，解耦循环依赖）。

import std.collection.{ArrayList, HashMap}

import mutsumi_contract.constant
import mutsumi_base.common.utils.ToUpper

// 参数常量
public let NoResolve: String = "no-resolve"
public let Src: String = "src"

// ParseRuleFunc 对齐 Go common.ParseRuleFunc；解析失败抛异常。
public type ParseRuleFunc = (String, String, String, Array<String>, HashMap<String, Array<constant.Rule>>) -> constant.Rule

// ParseParams 解析规则附加参数（src 蕴含 no-resolve）。
public func ParseParams(params: Array<String>): (Bool, Bool) {
    let isSrc = containsStr(params, Src)
    if (isSrc) {
        return (true, true)
    }
    return (false, containsStr(params, NoResolve))
}

func containsStr(arr: Array<String>, s: String): Bool {
    for (e in arr) {
        if (e == s) {
            return true
        }
    }
    return false
}

func trimArr(arr: Array<String>): ArrayList<String> {
    let r = ArrayList<String>()
    for (e in arr) {
        r.add(trimSpaces(e))
    }
    return r
}

func trimSpaces(s: String): String {
    let a = s.toRuneArray()
    var start: Int64 = 0
    var end: Int64 = a.size
    while (start < end && a[start] == r' ') {
        start += 1
    }
    while (end > start && a[end - 1] == r' ') {
        end -= 1
    }
    if (start == 0 && end == a.size) {
        return s
    }
    let out = Array<Rune>(end - start, repeat: r' ')
    var i = start
    while (i < end) {
        out[i - start] = a[i]
        i += 1
    }
    return String(out)
}

public class ParsedRulePayload {
    public let tp: String
    public let payload: String
    public let target: String
    public let params: Array<String>

    public init(tp: String, payload: String, target: String, params: Array<String>) {
        this.tp = tp
        this.payload = payload
        this.target = target
        this.params = params
    }
}

// ParseRulePayload 拆解规则串；needTarget 控制是否包含 target 段。
// `tp,payload,target(,params...)` 或 `tp,payload(,params...)`。
public func ParseRulePayload(ruleRaw: String, needTarget: Bool): ParsedRulePayload {
    let item = trimArr(ruleRaw.split(","))
    var tp = ""
    var payload = ""
    var target = ""
    var params = Array<String>(0, repeat: "")
    if (item.size > 0) {
        tp = ToUpper(item[0])
    }
    if (item.size > 1) {
        // 逗号含 payload 且无参数的类型
        let commaTypes = ["MATCH", "NOT", "OR", "AND", "SUB-RULE", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"]
        if (tp == "MATCH") {
            // MATCH 不含 payload 与参数
            target = item[1]
        } else if (containsStr(commaTypes, tp)) {
            if (needTarget) {
                let l = item.size
                target = item[l - 1]
                payload = joinRange(item, 1, l - 1)
            } else {
                payload = joinRange(item, 1, item.size)
            }
        } else {
            payload = item[1]
            if (item.size > 2) {
                if (needTarget) {
                    target = item[2]
                    if (item.size > 3) {
                        params = toArrayRange(item, 3, item.size)
                    }
                } else {
                    params = toArrayRange(item, 2, item.size)
                }
            }
        }
    }
    return ParsedRulePayload(tp, payload, target, params)
}

func joinRange(arr: ArrayList<String>, from: Int64, to: Int64): String {
    let sb = StringBuilder()
    var i = from
    while (i < to) {
        if (i > from) {
            sb.append(",")
        }
        sb.append(arr[i])
        i += 1
    }
    return sb.toString()
}

func toArrayRange(arr: ArrayList<String>, from: Int64, to: Int64): Array<String> {
    let out = Array<String>(to - from, repeat: "")
    var i = from
    while (i < to) {
        out[i - from] = arr[i]
        i += 1
    }
    return out
}

// === Match（final 规则） ===

public class MatchRule <: constant.Rule {
    private let adapterV: String

    public init(adapter: String) {
        this.adapterV = adapter
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.MATCH
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        return (true, adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return ""
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

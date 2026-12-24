package mutsumi_core.rules.logic

// 对齐 mihomo rules/logic/logic.go。
// 差异：
// 1. Go sync.Once 惰性 Payload 改为 init 时急切计算（Cangjie 无 Once 原语，语义等价——payload 构造后不变）。
// 2. Range 结构改名 PayloadRange，避开 std.core 内置 Range<T> 类型名。

import std.collection.{ArrayList, HashMap}
import std.sort.sort

import mutsumi_contract.constant
import mutsumi_core.rules.common

struct PayloadRange {
    let start: Int64
    let end: Int64

    init(start: Int64, end: Int64) {
        this.start = start
        this.end = end
    }

    func containRange(preStart: Int64, preEnd: Int64): Bool {
        return preStart < start && preEnd > end
    }
}

public class Logic <: constant.Rule {
    private let payloadV: String
    private let payloadComputed: String
    private let adapterV: String
    private let ruleTypeV: constant.RuleType
    private let rules: Array<constant.Rule>
    private let subRules: Option<HashMap<String, Array<constant.Rule>>>

    init(payload: String, adapter: String, ruleType: constant.RuleType,
        subRules: Option<HashMap<String, Array<constant.Rule>>>, parseRule: common.ParseRuleFunc,
        wrapPayload: Bool) {
        this.payloadV = payload
        this.adapterV = adapter
        this.ruleTypeV = ruleType
        this.subRules = subRules

        var raw = payload
        if (wrapPayload) {
            raw = "(${payload})"
        }
        this.rules = Logic.parsePayload(raw, parseRule)
        // 对齐 Go sync.Once：Payload 构造后不变，init 时一次计算
        this.payloadComputed = buildPayload(ruleType, this.rules)
    }

    // NewSubRule 对齐 Go NewSubRule：payload 需包一层括号。
    public static func NewSubRule(payload: String, adapter: String,
        subRules: HashMap<String, Array<constant.Rule>>, parseRule: common.ParseRuleFunc): Logic {
        let logic = Logic(payload, adapter, constant.RuleType.SubRules, Some(subRules), parseRule, true)
        if (logic.rules.size != 1) {
            throw IllegalArgumentException("Sub-Rule rule must contain one rule")
        }
        return logic
    }

    public static func NewNOT(payload: String, adapter: String, parseRule: common.ParseRuleFunc): Logic {
        let logic = Logic(payload, adapter, constant.RuleType.NOT, None, parseRule, false)
        if (logic.rules.size != 1) {
            throw IllegalArgumentException("not rule must contain one rule")
        }
        return logic
    }

    public static func NewOR(payload: String, adapter: String, parseRule: common.ParseRuleFunc): Logic {
        return Logic(payload, adapter, constant.RuleType.OR, None, parseRule, false)
    }

    public static func NewAND(payload: String, adapter: String, parseRule: common.ParseRuleFunc): Logic {
        return Logic(payload, adapter, constant.RuleType.AND, None, parseRule, false)
    }

    static func payloadToRule(subPayload: String, parseRule: common.ParseRuleFunc): constant.Rule {
        let parsed = common.ParseRulePayload(subPayload, false)
        match (parsed.tp) {
            case "MATCH" | "SUB-RULE" =>
                throw IllegalArgumentException("unsupported rule type [${parsed.tp}] on logic rule")
            case "" =>
                throw IllegalArgumentException("[${subPayload}] format is error")
            case _ =>
                return parseRule(parsed.tp, parsed.payload, parsed.target, parsed.params, HashMap<String, Array<constant.Rule>>())
        }
    }

    static func format(payload: String): Array<PayloadRange> {
        let stack = ArrayList<Int64>()
        let subRanges = ArrayList<PayloadRange>()
        var i: Int64 = 0
        while (i < payload.size) {
            let c = payload[i]
            if (c == b'(') {
                stack.add(i) // push
            } else if (c == b')') {
                if (stack.size == 0) {
                    throw IllegalArgumentException("missing '('")
                }
                let start = stack.remove(at: stack.size - 1) // pop
                subRanges.add(PayloadRange(start, i))
            }
            i += 1
        }

        if (stack.size != 0) {
            throw IllegalArgumentException("format error is missing )")
        }

        let arr = subRanges.toArray()
        sort(arr, by: { a, b =>
            if (a.start < b.start) {
                return Ordering.LT
            }
            if (a.start > b.start) {
                return Ordering.GT
            }
            return Ordering.EQ
        }, stable: true)
        return arr
    }

    static func findSubRuleRange(payload: String, ruleRanges: Array<PayloadRange>): Array<PayloadRange> {
        let payloadLen = payload.size
        let subRuleRange = ArrayList<PayloadRange>()
        for (rr in ruleRanges) {
            if (rr.start == 0 && rr.end == payloadLen - 1) {
                // 最大范围跳过
                continue
            }

            var containInSub = false
            for (r in subRuleRange) {
                if (rr.containRange(r.start, r.end)) {
                    // subRuleRange 中存在被 rr 包含的范围：rr 是下一层节点
                    containInSub = true
                    break
                }
            }

            if (!containInSub) {
                subRuleRange.add(rr)
            }
        }
        return subRuleRange.toArray()
    }

    static func parsePayload(payload: String, parseRule: common.ParseRuleFunc): Array<constant.Rule> {
        // payload 必须为 "(xxx)" 格式
        if (!(payload.size > 0 && payload[0] == b'(' && payload[payload.size - 1] == b')')) {
            throw IllegalArgumentException("payload format error")
        }

        let subAllRanges = format(payload)

        let subRanges = findSubRuleRange(payload, subAllRanges)
        let rules = ArrayList<constant.Rule>()
        for (subRange in subRanges) {
            let subPayload = payload[subRange.start + 1..subRange.end]
            rules.add(payloadToRule(subPayload, parseRule))
        }
        return rules.toArray()
    }

    static func matchSubRules(metadata: constant.Metadata, name: String,
        subRules: HashMap<String, Array<constant.Rule>>, helper: constant.RuleMatchHelper): (Bool, String) {
        let ruleListOpt = subRules.get(name)
        if (ruleListOpt.isSome()) {
            for (rule in ruleListOpt.getOrThrow()) {
                let r = rule.Match(metadata, helper)
                if (r[0]) {
                    var m = r[0]
                    var a = r[1]
                    if (rule.RuleType() == constant.RuleType.SubRules) {
                        let sr = matchSubRules(metadata, rule.Adapter(), subRules, helper)
                        m = sr[0]
                        a = sr[1]
                    }
                    if (m && (a == "PASS-RULE" || (helper.CheckPassRule.isSome() && helper.CheckPassRule.getOrThrow()(a)))) {
                        continue
                    }
                    return (m, a)
                }
            }
        }
        return (false, "")
    }

    public func RuleType(): constant.RuleType {
        return ruleTypeV
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        match (ruleTypeV) {
            case constant.RuleType.SubRules =>
                let r = rules[0].Match(metadata, helper)
                if (r[0]) {
                    return matchSubRules(metadata, adapterV, subRules.getOrThrow(), helper)
                }
                return (false, "")
            case constant.RuleType.NOT =>
                let r = rules[0].Match(metadata, helper)
                if (!r[0]) {
                    return (true, adapterV)
                }
                return (false, "")
            case constant.RuleType.OR =>
                for (rule in rules) {
                    let r = rule.Match(metadata, helper)
                    if (r[0]) {
                        return (true, adapterV)
                    }
                }
                return (false, "")
            case constant.RuleType.AND =>
                for (rule in rules) {
                    let r = rule.Match(metadata, helper)
                    if (!r[0]) {
                        return (false, adapterV)
                    }
                }
                return (true, adapterV)
            case _ =>
                return (false, "")
        }
    }

    public func Adapter(): String {
        return adapterV
    }

    // buildPayload 在构造时计算一次（对齐 Go sync.Once 单次计算语义）。
    static func buildPayload(ruleType: constant.RuleType, rules: Array<constant.Rule>): String {
        match (ruleType) {
            case constant.RuleType.NOT =>
                return "(!(${rules[0].RuleType().toString()},${rules[0].Payload()}))"
            case constant.RuleType.OR =>
                let payloads = ArrayList<String>()
                for (rule in rules) {
                    payloads.add("(${rule.RuleType().toString()},${rule.Payload()})")
                }
                return "(${String.join(payloads.toArray(), delimiter: " || ")})"
            case constant.RuleType.AND =>
                let payloads = ArrayList<String>()
                for (rule in rules) {
                    payloads.add("(${rule.RuleType().toString()},${rule.Payload()})")
                }
                return "(${String.join(payloads.toArray(), delimiter: " && ")})"
            case _ =>
                return ""
        }
    }

    public func Payload(): String {
        if (ruleTypeV == constant.RuleType.SubRules) {
            return payloadV
        }
        return payloadComputed
    }

    public func ProviderNames(): Array<String> {
        let names = ArrayList<String>()
        for (rule in rules) {
            for (n in rule.ProviderNames()) {
                names.add(n)
            }
        }
        return names.toArray()
    }
}

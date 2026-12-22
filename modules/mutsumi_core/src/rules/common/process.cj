package mutsumi_core.rules.common

// 对齐 mihomo rules/common/process.go。
// 差异：regexp2 替换为 std.regex（PCRE2 后端），IgnoreCase 语义一致。

import std.regex.{Regex, RegexFlag}

import mutsumi_base.common.utils.{EqualsFold, ToLower}
import mutsumi_core.component.wildcard
import mutsumi_contract.constant

public class Process <: constant.Rule {
    private let patternV: String
    private let adapterV: String
    private let ruleTypeV: constant.RuleType
    private let regexp: Option<Regex>

    public init(pattern: String, adapter: String, ruleType: constant.RuleType) {
        this.patternV = pattern
        this.adapterV = adapter
        this.ruleTypeV = ruleType
        match (ruleType) {
            case constant.RuleType.ProcessNameRegex | constant.RuleType.ProcessPathRegex =>
                this.regexp = Some(Regex(pattern, RegexFlag.IgnoreCase))
            case _ =>
                this.regexp = None
        }
    }

    public func Payload(): String {
        return patternV
    }

    public func Adapter(): String {
        return adapterV
    }

    public func RuleType(): constant.RuleType {
        return ruleTypeV
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        if (helper.FindProcess.isSome()) {
            helper.FindProcess.getOrThrow()()
        }
        var target = ""
        match (ruleTypeV) {
            case constant.RuleType.ProcessName | constant.RuleType.ProcessNameRegex |
                constant.RuleType.ProcessNameWildcard =>
                target = metadata.Process
            case _ =>
                target = metadata.ProcessPath
        }

        match (ruleTypeV) {
            case constant.RuleType.ProcessNameRegex | constant.RuleType.ProcessPathRegex =>
                return (regexp.getOrThrow().matches(target), adapterV)
            case constant.RuleType.ProcessNameWildcard | constant.RuleType.ProcessPathWildcard =>
                return (wildcard.Match(ToLower(patternV), ToLower(target)), adapterV)
            case _ =>
                return (EqualsFold(target, patternV), adapterV)
        }
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

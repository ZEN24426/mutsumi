package mutsumi_core.rules.common

// 对齐 mihomo rules/common/domain*.go：Domain/DomainSuffix/DomainKeyword/DomainRegex/DomainWildcard。
// DomainRegex 的 regexp2（.NET 风格）以 std.regex（PCRE2 后端）等价替代，IgnoreCase 一致。

import std.regex.{Regex, RegexFlag}

import mutsumi_base.common.utils.ToLower
import mutsumi_core.component.wildcard
import mutsumi_contract.constant

public class Domain <: constant.Rule {
    private let domainV: String
    private let adapterV: String

    public init(domain: String, adapter: String) {
        this.domainV = ToLower(domain)
        this.adapterV = adapter
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.Domain
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        return (ToLower(metadata.RuleHost()) == domainV, adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return domainV
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

public class DomainSuffix <: constant.Rule {
    private let suffixV: String
    private let adapterV: String

    public init(suffix: String, adapter: String) {
        this.suffixV = ToLower(suffix)
        this.adapterV = adapter
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.DomainSuffix
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        let domain = ToLower(metadata.RuleHost())
        return (hasSuffixStr(domain, "." + suffixV) || domain == suffixV, adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return suffixV
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

public class DomainKeyword <: constant.Rule {
    private let keywordV: String
    private let adapterV: String

    public init(keyword: String, adapter: String) {
        this.keywordV = ToLower(keyword)
        this.adapterV = adapter
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.DomainKeyword
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        return (ToLower(metadata.RuleHost()).contains(keywordV), adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return keywordV
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

public class DomainRegex <: constant.Rule {
    private let patternV: String
    private let regexV: Regex
    private let adapterV: String

    public init(regex: String, adapter: String) {
        // regexp2.Compile(regex, regexp2.IgnoreCase) → std.regex PCRE2 + ignoreCase（构造失败抛 RegexException）
        this.patternV = regex
        this.regexV = Regex(regex, RegexFlag.IgnoreCase)
        this.adapterV = adapter
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.DomainRegex
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        return (regexV.matches(ToLower(metadata.RuleHost())), adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return patternV
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

public class DomainWildcard <: constant.Rule {
    private let patternV: String
    private let adapterV: String

    public init(pattern: String, adapter: String) {
        this.patternV = ToLower(pattern)
        this.adapterV = adapter
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.DomainWildcard
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        return (wildcard.Match(patternV, ToLower(metadata.RuleHost())), adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return patternV
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

func hasSuffixStr(s: String, suffix: String): Bool {
    if (s.size < suffix.size) {
        return false
    }
    return s[s.size - suffix.size..] == suffix
}

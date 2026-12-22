package mutsumi_core.component.geodata.strmatcher

// 对齐 mihomo component/geodata/strmatcher/strmatcher.go + matchers.go：
// Matcher 接口、Type 枚举与 Full/Substr/Domain/Regex 四类匹配器。
// 差异：Go regexp（RE2 语义）→ std.regex（PCRE2 后端），仅匹配能力
// （MatchString）等价；strmatcher 的 regex 匹配保持大小写敏感（无 IgnoreCase）。

import std.regex.Regex

// Matcher 对齐 strmatcher.Matcher。
public interface Matcher {
    func Match(s: String): Bool
}

// Type 对齐 strmatcher.Type。
public enum Type {
    | Full
    | Substr
    | Domain
    | Regex
}

// New 对齐 strmatcher.Type.New：按类型构造 Matcher（regex 编译失败返回错误）。
public func New(t: Type, pattern: String): (Option<Matcher>, Option<Exception>) {
    match (t) {
        case Type.Full =>
            return (Some(FullMatcher(pattern)), None)
        case Type.Substr =>
            return (Some(SubstrMatcher(pattern)), None)
        case Type.Domain =>
            return (Some(DomainMatcher(pattern)), None)
        case Type.Regex =>
            try {
                return (Some(RegexMatcher(pattern, Regex(pattern))), None)
            } catch (e: Exception) {
                return (None, Some(e))
            }
    }
}

// IndexMatcher 对齐 strmatcher.IndexMatcher。
public interface IndexMatcher {
    func Match(input: String): Array<UInt32>
}

// FullMatcher 对齐 fullMatcher（全等）。
public class FullMatcher <: Matcher {
    private let pattern: String

    public init(pattern: String) {
        this.pattern = pattern
    }

    public func Match(s: String): Bool {
        return pattern == s
    }
}

// SubstrMatcher 对齐 substrMatcher（包含子串）。
public class SubstrMatcher <: Matcher {
    private let pattern: String

    public init(pattern: String) {
        this.pattern = pattern
    }

    public func Match(s: String): Bool {
        return s.contains(pattern)
    }
}

// DomainMatcher 对齐 domainMatcher（同域或子域：后缀 + 边界点）。
public class DomainMatcher <: Matcher {
    private let pattern: String

    public init(pattern: String) {
        this.pattern = pattern
    }

    public func Match(s: String): Bool {
        if (!s.endsWith(pattern)) {
            return false
        }
        return s.size == pattern.size || s[s.size - pattern.size - 1] == 46 // '.'
    }
}

// RegexMatcher 对齐 regexMatcher（大小写敏感）。
public class RegexMatcher <: Matcher {
    private let patternStr: String
    private let regex: Regex

    public init(patternStr: String, regex: Regex) {
        this.patternStr = patternStr
        this.regex = regex
    }

    public func Match(s: String): Bool {
        return regex.matches(s)
    }
}

package mutsumi_core.component.geodata

// 对齐 mihomo component/geodata/attr.go：AttributeList/BooleanMatcher/parseAttrs。

import std.collection.ArrayList

import mutsumi_base.common.utils.{EqualsFold, ToLower, TrimSpace}
import mutsumi_core.component.geodata.router

// BooleanMatcher 对齐 attr.go BooleanMatcher（属性名等值匹配，大小写不敏感）。
public class BooleanMatcher {
    public let Value: String

    public init(value: String) {
        this.Value = value
    }

    public func Match(domain: router.Domain): Bool {
        for (attr in domain.Attribute) {
            if (EqualsFold(attr.Key, Value)) {
                return true
            }
        }
        return false
    }
}

// AttributeMatcher 对齐 attr.go AttributeMatcher。
public interface AttributeMatcher {
    func Match(domain: router.Domain): Bool
}

// AttributeList 对齐 attr.go AttributeList（全部 matcher 命中才通过）。
public class AttributeList <: AttributeMatcher {
    private let matchers: Array<BooleanMatcher>

    init(matchers: Array<BooleanMatcher>) {
        this.matchers = matchers
    }

    public func Match(domain: router.Domain): Bool {
        for (matcher in matchers) {
            if (!matcher.Match(domain)) {
                return false
            }
        }
        return true
    }

    public func IsEmpty(): Bool {
        return matchers.size == 0
    }

    // Go 上游为 String()；Cangjie 中方法名 String 会遮蔽类型名，故实现 ToString。
    public func ToString(): String {
        return String.join(Array<String>(matchers.size, { i => matchers[i].Value }), delimiter: ",")
    }
}

// ParseAttrs 对齐 parseAttrs。
public func ParseAttrs(attrs: Array<String>): AttributeList {
    let matchers = ArrayList<BooleanMatcher>()
    for (attr in attrs) {
        let trimmed = ToLower(TrimSpace(attr))
        if (trimmed.size == 0) {
            continue
        }
        matchers.add(BooleanMatcher(trimmed))
    }
    return AttributeList(matchers.toArray())
}

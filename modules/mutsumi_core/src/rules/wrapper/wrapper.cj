package mutsumi_core.rules.wrapper

// 对齐 mihomo rules/wrapper/wrapper.go。
// 差异：
// 1. Go 结构体嵌入 C.Rule 接口 → Cangjie 无嵌入，平铺委托全部 Rule 方法。
// 2. atomicTime 存 unixNano → AtomicInt64 存 unix 毫秒（HitAt/MissAt 接口返回 Int64，
//    对齐 time.Time 的 Unix 语义，精度降为毫秒）。

import std.sync.{AtomicBool, AtomicInt64, AtomicUInt64}
import std.time.DateTime

import mutsumi_contract.constant

public class RuleWrapper <: constant.RuleWrapper {
    private let rule: constant.Rule
    private let disabled = AtomicBool(false)
    private let hitCount = AtomicUInt64(0)
    private let hitAt = AtomicInt64(0)
    private let missCount = AtomicUInt64(0)
    private let missAt = AtomicInt64(0)

    public init(rule: constant.Rule) {
        this.rule = rule
    }

    public func IsDisabled(): Bool {
        return disabled.load()
    }

    public func SetDisabled(v: Bool): Unit {
        disabled.store(v)
    }

    public func HitCount(): UInt64 {
        return hitCount.load()
    }

    public func HitAt(): Int64 {
        return hitAt.load()
    }

    public func MissCount(): UInt64 {
        return missCount.load()
    }

    public func MissAt(): Int64 {
        return missAt.load()
    }

    public func Unwrap(): constant.Rule {
        return rule
    }

    public func Hit() {
        hitCount.fetchAdd(1)
        hitAt.store(nowMs())
    }

    public func Miss() {
        missCount.fetchAdd(1)
        missAt.store(nowMs())
    }

    public func RuleType(): constant.RuleType {
        return rule.RuleType()
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        if (IsDisabled()) {
            return (false, "")
        }
        let r = rule.Match(metadata, helper)
        if (r[0]) {
            Hit()
        } else {
            Miss()
        }
        return r
    }

    public func Adapter(): String {
        return rule.Adapter()
    }

    public func Payload(): String {
        return rule.Payload()
    }

    public func ProviderNames(): Array<String> {
        return rule.ProviderNames()
    }
}

public func NewRuleWrapper(rule: constant.Rule): constant.RuleWrapper {
    return RuleWrapper(rule)
}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

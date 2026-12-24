package mutsumi_core.rules.provider

// 对齐 mihomo rules/provider/{classical,domain,ipcidr}_strategy.go。
// RuleStrategy/MrsRuleStrategy 接口 + 三策略 + NewStrategy 工厂。

import std.collection.{ArrayList, HashMap}
import std.sort.sort

import mutsumi_base.common.io
import mutsumi_base.common.mmap.MMapRegion
import mutsumi_base.common.utils.ToLower
import mutsumi_core.component.cidr
import mutsumi_core.component.trie.{DomainSet, DomainSetBuilder, ReadDomainSetBin}
import mutsumi_core.rules.mrule.{MRuleImage, RegionBacked}
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_log.log.Warnln
import mutsumi_core.rules.common

// ruleStrategy 对齐 Go ruleStrategy 接口。
public interface RuleStrategy {
    func Behavior(): P.RuleBehavior
    func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): Bool
    func Count(): Int64
    func Reset(): Unit
    func Insert(rule: String): Unit
    func FinishInsert(): Unit
}

// mrsRuleStrategy 对齐 Go mrsRuleStrategy 接口（实现方异常抛出契约）。
public interface MrsRuleStrategy <: RuleStrategy {
    func FromMrs(r: io.Reader, count: Int64): Unit
    func WriteMrs(w: io.Writer): Unit
    func DumpMrs(f: (String) -> Bool): Unit
}

// === DomainStrategy ===

public class DomainStrategy <: MrsRuleStrategy {
    private var countV: Int64 = 0
    private let domainSetBuilder = DomainSetBuilder()
    private var domainSetV: Option<DomainSet> = None

    public init() {
    }

    public func Behavior(): P.RuleBehavior {
        return P.RuleBehavior.Domain
    }

    public func Match(metadata: constant.Metadata, _: constant.RuleMatchHelper): Bool {
        if (let Some(ds) <- domainSetV) {
            return ds.Has(ToLower(metadata.RuleHost()))
        }
        return false
    }

    public func Count(): Int64 {
        return countV
    }

    public func Reset(): Unit {
        domainSetBuilder.Reset()
        domainSetV = None
        countV = 0
    }

    public func Insert(rule: String): Unit {
        if (rule.contains("/")) {
            Warnln("skip invalid domain from rule provider: invalid domain \"${rule}\": slash is not allowed")
            return
        }
        let err = domainSetBuilder.Insert(rule)
        if (err.isSome()) {
            Warnln("skip invalid domain from rule provider: ${err.getOrThrow().message}")
        } else {
            countV += 1
        }
    }

    public func FinishInsert(): Unit {
        domainSetV = Some(domainSetBuilder.Build())
    }

    public func FromMrs(r: io.Reader, count: Int64): Unit {
        let (ds, err) = ReadDomainSetBin(r)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        countV = count
        domainSetV = Some(ds)
    }

    public func WriteMrs(w: io.Writer): Unit {
        if (domainSetV.isNone()) {
            throw IllegalArgumentException("nil domainSet")
        }
        let err = domainSetV.getOrThrow().WriteBin(w)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
    }

    // DumpMrs 依字典序输出紧凑域名规则表：
    // "domain" 与 ".domain" 同时存在时合并为一条 "+.domain"；单独存在则原样输出。
    // f 返回 false 时终止遍历。
    public func DumpMrs(f: (String) -> Bool): Unit {
        if (let Some(ds) <- domainSetV) {
            let keys = ArrayList<String>()
            ds.Foreach({ key =>
                keys.add(key)
                true
            })

            let arr = keys.toArray()
            sort(arr, by: { l, r =>
                compareStr(trimPrefixStr(l, "."), trimPrefixStr(r, "."))
            }, stable: true)
            var index: Int64 = 0
            while (index + 1 < arr.size) {
                let domain = trimPrefixStr(arr[index], ".")
                if (domain == trimPrefixStr(arr[index + 1], ".")) {
                    // 域名本体与其子域由一条 "+." 规则同时覆盖
                    arr[index] = "+." + domain
                    arr[index + 1] = ""
                    index += 1
                }
                index += 1
            }
            let out = ArrayList<String>()
            for (k in arr) {
                if (k != "") {
                    out.add(k)
                }
            }
            // 含通配前缀的完整文本排序
            let arr2 = out.toArray()
            sort(arr2, by: { l, r => compareStr(l, r) }, stable: true)
            for (key in arr2) {
                if (!f(key)) {
                    return
                }
            }
        }
    }
}

// === IPCidrStrategy ===

public class IPCidrStrategy <: MrsRuleStrategy {
    private var countV: Int64 = 0
    private var cidrSetV: Option<cidr.IpCidrSet> = None

    public init() {
    }

    public func Behavior(): P.RuleBehavior {
        return P.RuleBehavior.IPCIDR
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): Bool {
        if (helper.ResolveIP.isSome()) {
            helper.ResolveIP.getOrThrow()()
        }
        if (let Some(cs) <- cidrSetV) {
            return cs.IsContain(metadata.DstIP)
        }
        return false
    }

    public func Count(): Int64 {
        return countV
    }

    public func Reset(): Unit {
        cidrSetV = Some(cidr.IpCidrSet())
        countV = 0
    }

    public func Insert(rule: String): Unit {
        if (cidrSetV.isNone()) {
            // 防御：未先 Reset（对齐 Go 依赖 Reset 初始化的契约）
            cidrSetV = Some(cidr.IpCidrSet())
        }
        let err = cidrSetV.getOrThrow().AddIpCidrForString(rule)
        if (err.isSome()) {
            Warnln("invalid Ipcidr:[${rule}]")
        } else {
            countV += 1
        }
    }

    public func FinishInsert(): Unit {
        if (let Some(cs) <- cidrSetV) {
            cs.Merge()
        }
    }

    public func FromMrs(r: io.Reader, count: Int64): Unit {
        let (cs, err) = cidr.ReadIpCidrSet(r)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        let mergeErr = cs.Merge()
        if (mergeErr.isSome()) {
            throw mergeErr.getOrThrow()
        }
        countV = count
        cidrSetV = Some(cs)
    }

    public func WriteMrs(w: io.Writer): Unit {
        if (cidrSetV.isNone()) {
            throw IllegalArgumentException("nil cidrSet")
        }
        let err = cidrSetV.getOrThrow().WriteBin(w)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
    }

    public func DumpMrs(f: (String) -> Bool): Unit {
        if (let Some(cs) <- cidrSetV) {
            cs.Foreach({ prefix =>
                f(prefix.toString())
            })
        }
    }
}

// === 镜像后端策略（.mrule mmap 零 GC 只读视图） ===

public class DomainImageStrategy <: RuleStrategy & RegionBacked {
    private let imageV: MRuleImage

    public init(image: MRuleImage) {
        this.imageV = image
    }

    public func Behavior(): P.RuleBehavior {
        return P.RuleBehavior.Domain
    }

    public func Match(metadata: constant.Metadata, _: constant.RuleMatchHelper): Bool {
        return imageV.DomainContains(ToLower(metadata.RuleHost()))
    }

    public func Count(): Int64 {
        return imageV.ruleCount
    }

    public func Reset(): Unit {
    }

    public func Insert(_: String): Unit {
    }

    public func FinishInsert(): Unit {
    }

    public func ImageRegion(): Option<MMapRegion> {
        return Some(imageV.region)
    }
}

public class IPCidrImageStrategy <: RuleStrategy & RegionBacked {
    private let imageV: MRuleImage

    public init(image: MRuleImage) {
        this.imageV = image
    }

    public func Behavior(): P.RuleBehavior {
        return P.RuleBehavior.IPCIDR
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): Bool {
        if (helper.ResolveIP.isSome()) {
            helper.ResolveIP.getOrThrow()()
        }
        return imageV.IpContains(metadata.DstIP)
    }

    public func Count(): Int64 {
        return imageV.ruleCount
    }

    public func Reset(): Unit {
    }

    public func Insert(_: String): Unit {
    }

    public func FinishInsert(): Unit {
    }

    public func ImageRegion(): Option<MMapRegion> {
        return Some(imageV.region)
    }
}

// === ClassicalStrategy ===

public class ClassicalStrategy <: RuleStrategy {
    private var rulesV: ArrayList<constant.Rule> = ArrayList<constant.Rule>()
    private var countV: Int64 = 0
    private let parseV: common.ParseRuleFunc

    public init(parse: common.ParseRuleFunc) {
        this.parseV = parse
    }

    public func Behavior(): P.RuleBehavior {
        return P.RuleBehavior.Classical
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): Bool {
        for (rule in rulesV) {
            let r = rule.Match(metadata, helper)
            if (r[0]) {
                return true
            }
        }
        return false
    }

    public func Count(): Int64 {
        return countV
    }

    public func Reset(): Unit {
        rulesV = ArrayList<constant.Rule>()
        countV = 0
    }

    public func Insert(rule: String): Unit {
        try {
            let r = payloadToRule(rule)
            rulesV.add(r)
            countV += 1
        } catch (e: Exception) {
            Warnln("parse classical rule [${rule}] error: ${e.message}")
        }
    }

    func payloadToRule(rule: String): constant.Rule {
        let parsed = common.ParseRulePayload(rule, false)
        match (parsed.tp) {
            case "MATCH" | "RULE-SET" | "SUB-RULE" =>
                throw IllegalArgumentException("unsupported rule type on classical rule-set: ${parsed.tp}")
            case _ =>
                return parseV(parsed.tp, parsed.payload, parsed.target, parsed.params,
                    HashMap<String, Array<constant.Rule>>())
        }
    }

    public func FinishInsert(): Unit {
    }
}

// NewStrategy 对齐 Go newStrategy。
public func NewStrategy(behavior: P.RuleBehavior, parse: common.ParseRuleFunc): RuleStrategy {
    match (behavior) {
        case P.RuleBehavior.Domain =>
            return DomainStrategy()
        case P.RuleBehavior.IPCIDR =>
            return IPCidrStrategy()
        case P.RuleBehavior.Classical =>
            return ClassicalStrategy(parse)
    }
}

// === 内部工具 ===

func trimPrefixStr(s: String, prefix: String): String {
    if (s.startsWith(prefix)) {
        return s[prefix.size..]
    }
    return s
}

func compareStr(a: String, b: String): Ordering {
    if (a < b) {
        return Ordering.LT
    }
    if (a > b) {
        return Ordering.GT
    }
    return Ordering.EQ
}

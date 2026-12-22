package mutsumi_core.rules.provider

// 对齐 mihomo rules/provider/rule_set.go。
// 差异：Go 直接置 helper.ResolveIP = nil → Cangjie RuleMatchHelper 为 let 字段 struct，
// 构造修改副本（值拷贝语义恰好等价）。

import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P

public class RuleSet <: constant.Rule & constant.DomainMatcher & constant.IpMatcher {
    private let ruleProviderName: String
    private let adapterV: String
    private let isSrc: Bool
    private let noResolveIP: Bool

    public init(ruleProviderName: String, adapter: String, isSrc: Bool, noResolveIP: Bool) {
        this.ruleProviderName = ruleProviderName
        this.adapterV = adapter
        this.isSrc = isSrc
        this.noResolveIP = noResolveIP
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.RuleSet
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        let providerOpt = getProvider()
        if (providerOpt.isNone()) {
            return (false, "")
        }
        let provider = providerOpt.getOrThrow()
        var h = helper
        if (isSrc) {
            metadata.SwapSrcDst()
            h = constant.RuleMatchHelper(None, helper.FindProcess, helper.CheckPassRule) // src 模式不解析 IP
        } else if (noResolveIP) {
            h = constant.RuleMatchHelper(None, helper.FindProcess, helper.CheckPassRule)
        }
        let m = provider.Match(metadata, h)
        if (isSrc) {
            metadata.SwapSrcDst() // 对齐 Go defer SwapSrcDst
        }
        return (m, adapterV)
    }

    // MatchDomain 实现 C.DomainMatcher
    public func MatchDomain(domain: String): Bool {
        let metadata = constant.Metadata()
        metadata.Host = domain
        let r = Match(metadata, constant.RuleMatchHelper(None, None, None))
        return r[0]
    }

    // MatchIp 实现 C.IpMatcher
    public func MatchIp(ip: netip.Addr): Bool {
        let metadata = constant.Metadata()
        metadata.DstIP = ip
        let r = Match(metadata, constant.RuleMatchHelper(None, None, None))
        return r[0]
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return ruleProviderName
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(1, repeat: ruleProviderName)
    }

    private func getProvider(): Option<P.RuleProvider> {
        return LookupRuleProvider(ruleProviderName)
    }
}

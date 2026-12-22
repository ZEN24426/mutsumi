// Skipper：fake-ip 跳过规则（对照 mihomo component/fakeip/skipper.go）
package mutsumi_core.component.fakeip

import mutsumi_contract.constant

public let UseFakeIP: String = "fake-ip"
public let UseRealIP: String = "real-ip"

public class Skipper {
    public let Rules: Array<constant.Rule>
    public let Host: Array<constant.DomainMatcher>
    public let Mode: constant.FilterMode

    public init(rules: Array<constant.Rule>, host: Array<constant.DomainMatcher>, mode: constant.FilterMode) {
        Rules = rules
        Host = host
        Mode = mode
    }

    // ShouldSkipped 判断域名是否应跳过 fake-ip
    public func ShouldSkipped(domain: String): Bool {
        if (Rules.size > 0) {
            let metadata = constant.Metadata()
            metadata.Host = domain
            for (rule in Rules) {
                let (matched, action) = rule.Match(metadata, constant.RuleMatchHelper(None, None, None))
                if (matched) {
                    return action == UseRealIP
                }
            }
            return false
        }

        let should = shouldSkipped(domain)
        if (Mode == constant.FilterMode.FilterWhiteList) {
            return !should
        }
        return should
    }

    private func shouldSkipped(domain: String): Bool {
        for (matcher in Host) {
            if (matcher.MatchDomain(domain)) {
                return true
            }
        }
        return false
    }
}

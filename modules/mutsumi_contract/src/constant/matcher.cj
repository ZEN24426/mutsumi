package mutsumi_contract.constant

import mutsumi_base.common.netip

public interface DomainMatcher {
    func MatchDomain(domain: String): Bool
}

public interface IpMatcher {
    func MatchIp(ip: netip.Addr): Bool
}

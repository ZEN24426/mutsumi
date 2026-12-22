// DNS 策略（对照 mihomo dns/policy.go）
package mutsumi_core.dns

import mutsumi_core.component.trie
import mutsumi_contract.constant

// DnsPolicy 策略接口（对照 Go dnsPolicy）
public interface DnsPolicy {
    func Match(domain: String): Option<Array<DnsClient>>
}

// DomainTriePolicy 域名 Trie 策略
public class DomainTriePolicy <: DnsPolicy {
    public let domainTrie: trie.DomainTrie<Array<DnsClient>>

    public init(domainTrie: trie.DomainTrie<Array<DnsClient>>) {
        this.domainTrie = domainTrie
    }

    public func Match(domain: String): Option<Array<DnsClient>> {
        match (domainTrie.Search(domain)) {
            case Some(node) =>
                return Some(node.Data())
            case None =>
                return None
        }
    }
}

// DomainMatcherPolicy 自定义匹配器策略
public class DomainMatcherPolicy <: DnsPolicy {
    public let matcher: constant.DomainMatcher
    public let dnsClients: Array<DnsClient>

    public init(matcher: constant.DomainMatcher, dnsClients: Array<DnsClient>) {
        this.matcher = matcher
        this.dnsClients = dnsClients
    }

    public func Match(domain: String): Option<Array<DnsClient>> {
        if (matcher.MatchDomain(domain)) {
            return Some(dnsClients)
        }
        return None
    }
}

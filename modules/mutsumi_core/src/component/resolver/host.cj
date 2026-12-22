package mutsumi_core.component.resolver

// 对照 mihomo component/resolver/host.go。
// 差异：
//   - Go Hosts 以嵌入方式持有 *trie.DomainTrie[HostValue]；Cangjie 组合为
//     public let DomainTrie 字段，调用方经 h.DomainTrie.* 访问。
//   - Go 的 Search 双返回 (node, ok)；Cangjie 返回 (Option<HostValue>, Bool)。
//   - DisableSystemHosts 读环境变量 DISABLE_SYSTEM_HOSTS
//     （Go strconv.ParseBool 语义：1/t/T/true/TRUE/True 为真）。

import std.collection.ArrayList
import std.env

import mutsumi_base.common.netip
import mutsumi_core.component.resolver.hosts
import mutsumi_core.component.trie

// Go strconv.ParseBool 语义解析布尔环境变量
func parseBoolEnv(v: Option<String>): Bool {
    match (v) {
        case Some(s) =>
            match (s) {
                case "1" | "t" | "T" | "true" | "TRUE" | "True" =>
                    return true
                case _ =>
                    return false
            }
        case None =>
            return false
    }
}

// DisableSystemHosts 为 true 时不回退系统 hosts
public let DisableSystemHosts: Bool = parseBoolEnv(env.getVariable("DISABLE_SYSTEM_HOSTS"))

// UseSystemHosts 由 dns 模块初始化（hosts 文件存在时置 true）
public var UseSystemHosts: Bool = false

// Hosts 包装域名 Trie，用于 hosts 解析
public class Hosts {
    public let DomainTrie: trie.DomainTrie<HostValue>

    public init(hosts: trie.DomainTrie<HostValue>) {
        DomainTrie = hosts
    }

    // Search 返回搜索结果与是否匹配参数 isDomain。
    // 域名值沿 Trie 链双向循环展开（对照 Go Search 的 for 循环）。
    public func Search(domain: String, isDomain: Bool): (Option<HostValue>, Bool) {
        match (DomainTrie.Search(domain)) {
            case Some(node) =>
                var hostValue = node.Data()
                while (true) {
                    if (isDomain && hostValue.IsDomain) {
                        return (Some(hostValue), true)
                    } else {
                        match (DomainTrie.Search(hostValue.Domain)) {
                            case Some(n) =>
                                hostValue = n.Data()
                            case None =>
                                break
                        }
                    }
                }
                if (isDomain == hostValue.IsDomain) {
                    return (Some(hostValue), true)
                }

                return (Some(hostValue), false)
            case None =>
                ()
        }

        if (!isDomain && !DisableSystemHosts && UseSystemHosts) {
            let (addr, _) = hosts.LookupStaticHost(domain)
            let (hostValue, err) = NewHostValue(addr)
            if (err.isNone()) {
                return (Some(hostValue), true)
            }
            return (None, false)
        }
        return (None, false)
    }
}

public func NewHosts(hosts: trie.DomainTrie<HostValue>): Hosts {
    return Hosts(hosts)
}

// HostValue 是 hosts 表项值：IP 列表或指向另一个域名
public class HostValue {
    public var IsDomain: Bool = false
    public var IPs: Array<netip.Addr> = Array<netip.Addr>()
    public var Domain: String = ""

    public init() {}

    public init(isDomain: Bool, ips: Array<netip.Addr>, domain: String) {
        IsDomain = isDomain
        IPs = ips
        Domain = domain
    }
}

// NewHostValue 由字符串列表构造 HostValue：
// 空 → 错误；单元素 → IP 或域名；多元素 → 全部须为 IP
public func NewHostValue(value: Array<String>): (HostValue, Option<Exception>) {
    var isDomain = true
    let ips = ArrayList<netip.Addr>()
    var domain = ""
    if (value.size == 0) {
        return (HostValue(), Some(Exception("value is empty")))
    }
    if (value.size == 1) {
        let host = value[0]
        match (netip.ParseAddr(host)) {
            case Some(ip) =>
                ips.add(ip.Unmap())
                isDomain = false
            case None =>
                domain = host
        }
    } else { // > 1
        isDomain = false
        for (str in value) {
            match (netip.ParseAddr(str)) {
                case Some(ip) =>
                    ips.add(ip.Unmap())
                case None =>
                    return (HostValue(), Some(Exception("ParseAddr(${str}): unable to parse IP")))
            }
        }
    }
    if (isDomain) {
        return NewHostValueByDomain(domain)
    }
    return NewHostValueByIPs(ips.toArray())
}

// NewHostValueByIPs 由 IP 列表构造 HostValue
public func NewHostValueByIPs(ips: Array<netip.Addr>): (HostValue, Option<Exception>) {
    if (ips.size == 0) {
        return (HostValue(), Some(Exception("ip list is empty")))
    }
    return (HostValue(false, ips, ""), None)
}

// NewHostValueByDomain 由域名构造 HostValue（去首尾点、至少两段）
public func NewHostValueByDomain(domain: String): (HostValue, Option<Exception>) {
    let d = trimDots(domain)
    let items = d.split(".")
    if (items.size < 2) {
        return (HostValue(), Some(Exception("invalid domain")))
    }
    return (HostValue(true, Array<netip.Addr>(), d), None)
}

// 域名值随机取一个 IP（IsDomain 为 true 时报错）
public func RandIP(hv: HostValue): (netip.Addr, Option<Exception>) {
    if (hv.IsDomain) {
        return (netip.Addr(), Some(Exception("value type is error")))
    }
    return (hv.IPs[randIntN(hv.IPs.size)], None)
}

// 对照 Go strings.Trim(domain, ".")：去首尾的点
func trimDots(s: String): String {
    var start = 0
    var end = s.size
    while (start < end && s[start] == 0x2E) {
        start += 1
    }
    while (end > start && s[end - 1] == 0x2E) {
        end -= 1
    }
    return s[start..end]
}

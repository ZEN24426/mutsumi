package mutsumi_core.component.trie

// 对齐 mihomo component/trie/ipcidr_trie.go + ipcidr_node.go：
// IP CIDR 前缀 Trie（IPv4/IPv6 分树，按字节/组值分叉）。
// 注意：上游 addIpv6Cidr 在遇到全零组时提前 Mark（疑似 bug 但被行为锁定），
// 本实现忠实移植该 quirk（行为对齐优先）。

import std.collection.HashMap
import std.collection.ArrayList
import mutsumi_base.common.netip

let ipv4GroupMaxValue: UInt32 = 0xFF
let ipv6GroupMaxValue: UInt32 = 0xFFFF

// ErrorOverMaxValue 对齐 trie.ErrorOverMaxValue。
public let ErrorOverMaxValue: Exception = Exception("the value don't over max value")

public class IpCidrNode {
    public var mark: Bool = false
    let child: HashMap<UInt32, IpCidrNode>
    let maxValue: UInt32

    public init(mark: Bool, maxValue: UInt32) {
        this.mark = mark
        this.child = HashMap<UInt32, IpCidrNode>()
        this.maxValue = maxValue
    }

    public func addChild(value: UInt32): Option<Exception> {
        if (value > maxValue) {
            return Some(ErrorOverMaxValue)
        }
        child.add(value, IpCidrNode(false, maxValue))
        return None
    }

    public func hasChild(value: UInt32): Bool {
        return getChild(value).isSome()
    }

    public func getChild(value: UInt32): Option<IpCidrNode> {
        if (value <= maxValue) {
            return child.get(value)
        }
        return None
    }
}

public class IpCidrTrie {
    private let ipv4Trie: IpCidrNode
    private let ipv6Trie: IpCidrNode

    public init() {
        ipv4Trie = IpCidrNode(false, ipv4GroupMaxValue)
        ipv6Trie = IpCidrNode(false, ipv6GroupMaxValue)
    }

    // AddIpCidr 加入 CIDR 前缀（内部统一 Masked，幂等安全）。
    public func AddIpCidr(prefix: netip.Prefix): Option<Exception> {
        return addIpCidrWithMask(prefix.Masked())
    }

    public func AddIpCidrForString(ipCidr: String): Option<Exception> {
        match (netip.ParsePrefix(ipCidr)) {
            case Some(p) => return AddIpCidr(p)
            case None => return Some(Exception("invalid CIDR address: ${ipCidr}"))
        }
    }

    private func addIpCidrWithMask(prefix: netip.Prefix): Option<Exception> {
        let addr = prefix.addr
        let maskSize = prefix.Bits()
        // Go: isIpv4 = len(ipNet.IP) == net.IPv4len（纯 v4；4in6 走 v6 路径）
        let isIpv4 = addr.Is4()
        let ip: Array<Byte> = if (isIpv4) { addr.As4() } else { addr.As16() }
        let (subIpCidrList, subCidr) = subIpCidr(ip, maskSize, isIpv4)
        for (sub in subIpCidrList) {
            if (isIpv4) {
                addIpv4Cidr(ipv4Trie, sub, subCidr / 8)
            } else {
                addIpv6Cidr(ipv6Trie, sub, subCidr / 8)
            }
        }
        return None
    }

    // IsContain 按 Addr 家族分流（对齐 Go len(ip)==IPv4len）：
    // 纯 v4 走 v4 树；4in6/纯 v6 走 v6 树（As16 保留映射形式）。
    public func IsContain(ip: netip.Addr): Bool {
        if (ip.Is4()) {
            let b = ip.As4()
            let groupValues = Array<UInt32>(4, repeat: 0)
            for (i in 0..4) {
                groupValues[i] = UInt32(b[i])
            }
            return search(ipv4Trie, groupValues).isSome()
        }
        let b = ip.As16()
        let groupValues = Array<UInt32>(8, repeat: 0)
        for (i in 0..8) {
            groupValues[i] = getIpv6GroupValue(b[i * 2], b[i * 2 + 1])
        }
        return search(ipv6Trie, groupValues).isSome()
    }

    public func IsContainForString(ipString: String): Bool {
        match (netip.ParseAddr(ipString)) {
            case Some(ip) =>
                // deal with 4in6（对齐 Go ip.To4()）
                var a = ip
                if (a.Is4In6()) {
                    a = a.Unmap()
                }
                return IsContain(a)
            case None => return false
        }
    }
}

// subIpCidr 将非组对齐的 CIDR 展开为组对齐子 CIDR 列表（返回 ip 列表与新掩码位数）。
func subIpCidr(ip: Array<Byte>, maskSize: Int64, isIpv4: Bool): (Array<Array<Byte>>, Int64) {
    let groupSize = if (isIpv4) { 8 } else { 16 }
    if (maskSize % groupSize == 0) {
        return ([ip], maskSize)
    }
    let lastByteMaskSize = maskSize % 8
    let lastByteMaskIndex = maskSize / 8
    let subIpCidrNum = Int64(0xFF) >> lastByteMaskSize
    let list = ArrayList<ArrayList<Byte>>()
    var i: Int64 = 0
    while (i <= subIpCidrNum) {
        let sub = ArrayList<Byte>()
        for (j in 0..ip.size) {
            sub.add(ip[j])
        }
        sub[lastByteMaskIndex] = sub[lastByteMaskIndex] + UInt8(i)
        list.add(sub)
        i += 1
    }
    let out = Array<Array<Byte>>(list.size, repeat: Array<Byte>(0, repeat: 0))
    for (j in 0..list.size) {
        out[j] = list[j].toArray()
    }
    var newMaskSize = (lastByteMaskIndex + 1) * 8
    if (!isIpv4) {
        newMaskSize = (lastByteMaskIndex / 2 + 1) * 16
    }
    return (out, newMaskSize)
}

func addIpv4Cidr(trieRoot: IpCidrNode, ip: Array<Byte>, groupSize: Int64): Unit {
    var nodeOpt = trieRoot.getChild(UInt32(ip[0]))
    if (nodeOpt.isNone()) {
        trieRoot.addChild(UInt32(ip[0]))
        nodeOpt = trieRoot.getChild(UInt32(ip[0]))
    }
    var node = nodeOpt.getOrThrow()
    var preNode = trieRoot
    var i: Int64 = 1
    while (i < groupSize) {
        if (node.mark) {
            return
        }
        let groupValue = UInt32(ip[i])
        if (!node.hasChild(groupValue)) {
            node.addChild(groupValue)
        }
        preNode = node
        let childOpt = node.getChild(groupValue)
        if (childOpt.isNone()) {
            // 防御分支（不可达：addChild 刚成功）：对齐 Go 原样保留
            preNode.addChild(UInt32(ip[i - 1]))
            node = preNode.getChild(UInt32(ip[i - 1])).getOrThrow()
        } else {
            node = childOpt.getOrThrow()
        }
        i += 1
    }
    node.mark = true
    cleanChild(node)
}

func addIpv6Cidr(trieRoot: IpCidrNode, ip: Array<Byte>, groupSize: Int64): Unit {
    var nodeOpt = trieRoot.getChild(getIpv6GroupValue(ip[0], ip[1]))
    if (nodeOpt.isNone()) {
        trieRoot.addChild(getIpv6GroupValue(ip[0], ip[1]))
        nodeOpt = trieRoot.getChild(getIpv6GroupValue(ip[0], ip[1]))
    }
    var node = nodeOpt.getOrThrow()
    var preNode = trieRoot
    var i: Int64 = 2
    while (i < groupSize) {
        if (ip[i] == 0 && ip[i + 1] == 0) {
            // mihomo 兼容 quirk：全零组提前 Mark（如 2001:db8::/48 实际按 /32 匹配），
            // 上游疑似 bug 但被行为锁定，忠实移植
            node.mark = true
        }
        if (node.mark) {
            return
        }
        let groupValue = getIpv6GroupValue(ip[i], ip[i + 1])
        if (!node.hasChild(groupValue)) {
            node.addChild(groupValue)
        }
        preNode = node
        let childOpt = node.getChild(groupValue)
        if (childOpt.isNone()) {
            // 防御分支（不可达）：对齐 Go 原样保留
            preNode.addChild(getIpv6GroupValue(ip[i - 2], ip[i - 1]))
            node = preNode.getChild(getIpv6GroupValue(ip[i - 2], ip[i - 1])).getOrThrow()
        } else {
            node = childOpt.getOrThrow()
        }
        i += 2
    }
    node.mark = true
    cleanChild(node)
}

func getIpv6GroupValue(high: Byte, low: Byte): UInt32 {
    return (UInt32(high) << 8) | UInt32(low)
}

func cleanChild(node: IpCidrNode): Unit {
    node.child.clear()
}

func search(root: IpCidrNode, groupValues: Array<UInt32>): Option<IpCidrNode> {
    var nodeOpt = root.getChild(groupValues[0])
    if (nodeOpt.isNone()) {
        return None
    }
    var node = nodeOpt.getOrThrow()
    if (node.mark) {
        return Some(node)
    }
    for (i in 1..groupValues.size) {
        let value = groupValues[i]
        if (!node.hasChild(value)) {
            return None
        }
        nodeOpt = node.getChild(value)
        if (nodeOpt.isNone()) {
            return None
        }
        node = nodeOpt.getOrThrow()
        if (node.mark) {
            return Some(node)
        }
    }
    return None
}

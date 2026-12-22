package mutsumi_core.component.tun

// TunPolicy（批 149）：把上游 TUN 选项语义集中为纯函数/纯状态，便于单测与复用。
// 对照来源：
//   - mihomo listener/sing_tun/server.go（dns-mode 校验 7907040f、dnsAdds、
//     parseRange/uidToRange、CalculateInterfaceName、checkTunName、addrStr）
//   - mihomo listener/sing_tun/dns.go（ShouldHijackDns）
//   - mihomo listener/sing_tun/prepare.go（DisableICMPForwarding / skipPingForwardingByAddr）
//   - sing-tun tun_rules.go（BuildAutoRouteRanges）与 tun_linux.go rules()
//     （exclude-uid / exclude-*-port / include|exclude-interface / strict-route 的策略路由表达）
// 组件层不依赖 listener/config，由 tun_impl 把 LC.Tun 映射到 TunPolicyOptions。

import std.collection.ArrayList

import mutsumi_base.common.netip

public let DnsModeDisabled: String = "disabled"
public let DnsModeNative: String = "native"
public let DnsModeHijack: String = "hijack"

// sing UDPTimeout=5min / ICMPTimeout=10s（listener/sing/sing.go:32-33）
public let DefaultUdpTimeoutSec: Int64 = 300
public let DefaultIcmpTimeoutSec: Int64 = 10
public let DefaultTunMTU: Int64 = 9000
public let DefaultInterfacePrefix: String = "Meta"

// PlanAutoRoute 内部占位动作（分配 pref 后展开为 goto <nop>）
let GOTO_NOP: String = "@goto-nop"

public struct IntRange {
    public let start: Int64
    public let end: Int64

    public init(start: Int64, end: Int64) {
        this.start = start
        this.end = end
    }
}

public func SingleRange(v: Int64): IntRange {
    return IntRange(v, v)
}

// ParseBase0：对照 Go strconv.ParseUint(s, 0, 32)（支持 0x/0b/0o/前导 0 八进制）。
public func ParseBase0(s: String): Option<Int64> {
    let b = s.toArray()
    if (b.size == 0) {
        return None
    }
    var radix: Int64 = 10
    var i: Int64 = 0
    if (b.size > 2 && b[0] == 48) {
        let c = b[1]
        if (c == 120 || c == 88) {
            radix = 16
            i = 2
        } else if (c == 98 || c == 66) {
            radix = 2
            i = 2
        } else if (c == 111 || c == 79) {
            radix = 8
            i = 2
        } else {
            radix = 8
            i = 1
        }
    }
    var v: Int64 = 0
    var seen = false
    while (i < b.size) {
        let c = b[i]
        var d: Int64 = -1
        if (c >= 48 && c <= 57) {
            d = Int64(c - 48)
        } else if (c >= 97 && c <= 122) {
            d = Int64(c - 97) + 10
        } else if (c >= 65 && c <= 90) {
            d = Int64(c - 65) + 10
        }
        if (d < 0 || d >= radix) {
            return None
        }
        v = v * radix + d
        seen = true
        i += 1
    }
    if (!seen) {
        return None
    }
    return Some(v)
}

// ParseIntRangeExpr：对照 sing_tun.parseRange —— 必须含 ':'，且首尾不能为空。
public func ParseIntRangeExpr(s: String): (Option<IntRange>, Option<String>) {
    var colon: Int64 = -1
    let b = s.toArray()
    var i: Int64 = 0
    while (i < b.size && colon < 0) {
        if (b[i] == 58) {
            colon = i
        }
        i += 1
    }
    if (colon < 0) {
        return (None, Some("missing ':' in range: ${s}"))
    }
    if (colon == 0) {
        return (None, Some("missing range start: ${s}"))
    }
    if (colon == b.size - 1) {
        return (None, Some("missing range end: ${s}"))
    }
    let (lo, hi) = (s[0..colon], s[(colon + 1)..b.size])
    let start = ParseBase0(lo)
    if (start.isNone()) {
        return (None, Some("parse range start: ${lo}"))
    }
    let end = ParseBase0(hi)
    if (end.isNone()) {
        return (None, Some("parse range end: ${hi}"))
    }
    return (Some(IntRange(start.getOrThrow(), end.getOrThrow())), None)
}

// ParseRanges：对照 uidToRange + parseRange（单值列表先入，再追加区间）。
public func ParseRanges(singles: ArrayList<Int64>, rangeStrs: ArrayList<String>): (ArrayList<IntRange>, Option<String>) {
    let out = ArrayList<IntRange>()
    for (v in singles) {
        out.add(SingleRange(v))
    }
    for (r in rangeStrs) {
        let (ir, err) = ParseIntRangeExpr(r)
        if (let Some(e) <- err) {
            return (out, Some(e))
        }
        if (let Some(x) <- ir) {
            out.add(x)
        }
    }
    return (out, None)
}

public func InRanges(ranges: ArrayList<IntRange>, v: Int64): Bool {
    for (r in ranges) {
        if (v >= r.start && v <= r.end) {
            return true
        }
    }
    return false
}

// IsValidDnsMode：上游 7907040f 白名单（非法值 warn 后按 "" 处理，不再报错退出）。
public func IsValidDnsMode(mode: String): Bool {
    return mode == "" || mode == DnsModeDisabled || mode == DnsModeNative || mode == DnsModeHijack
}

// NormalizeHijackTarget：对照 server.go —— 去掉 scheme 前缀，首个 "any" 替换为 "0.0.0.0"。
public func NormalizeHijackTarget(s: String): String {
    var d = s
    if (let Some(sep) <- indexOfStr(d, "://")) {
        d = d[(sep + 3)..d.size]
    }
    if (let Some(at) <- indexOfStr(d, "any")) {
        d = d[0..at] + "0.0.0.0" + d[(at + 3)..d.size]
    }
    return d
}

func indexOfStr(s: String, sub: String): Option<Int64> {
    let a = s.toArray()
    let b = sub.toArray()
    if (b.size == 0 || a.size < b.size) {
        return None
    }
    var i: Int64 = 0
    while (i + b.size <= a.size) {
        var ok = true
        var j: Int64 = 0
        while (j < b.size) {
            if (a[i + j] != b[j]) {
                ok = false
                break
            }
            j += 1
        }
        if (ok) {
            return Some(i)
        }
        i += 1
    }
    return None
}

// ParseDnsHijack：对照 server.go dnsAdds —— dns-hijack 条目 + inet4/inet6 下一跳 :53。
public func ParseDnsHijack(hijack: ArrayList<String>, inet4: ArrayList<netip.Prefix>,
    inet6: ArrayList<netip.Prefix>): (ArrayList<netip.AddrPort>, Option<String>) {
    let adds = ArrayList<netip.AddrPort>()
    for (raw in hijack) {
        let norm = NormalizeHijackTarget(raw)
        let (ap, ok) = parseAddrPortSafe(norm)
        if (!ok) {
            return (adds, Some("parse dns-hijack url error: ${raw}"))
        }
        adds.add(ap)
    }
    for (p in inet4) {
        adds.add(netip.AddrPortFrom(p.addr.Next(), 53))
    }
    for (p in inet6) {
        adds.add(netip.AddrPortFrom(p.addr.Next(), 53))
    }
    return (adds, None)
}

func parseAddrPortSafe(s: String): (netip.AddrPort, Bool) {
    let opt = netip.ParseAddrPort(s)
    if (let Some(ap) <- opt) {
        return (ap, true)
    }
    return (netip.AddrPortFrom(netip.IPv4Unspecified(), 0), false)
}

// ShouldHijackDns：对照 sing_tun/dns.go —— 精确匹配，或未指定地址且目标端口 53。
public func ShouldHijackDns(adds: ArrayList<netip.AddrPort>, target: netip.AddrPort): Bool {
    for (a in adds) {
        if (a == target) {
            return true
        }
        if (a.addr.IsUnspecified() && Int64(target.Port()) == 53) {
            return true
        }
    }
    return false
}

public func ShouldHijackDnsBytes(adds: ArrayList<netip.AddrPort>, dstIP: Array<Byte>, dstPort: Int64): Bool {
    let opt = netip.AddrFromSlice(dstIP)
    if (let Some(addr) <- opt) {
        return ShouldHijackDns(adds, netip.AddrPortFrom(addr, UInt16(dstPort)))
    }
    return false
}

// DnsServerIps：对照 server.go dnsServerIp（inet4/inet6 下一跳），用于 system DNS 黑名单。
public func DnsServerIps(inet4: ArrayList<netip.Prefix>, inet6: ArrayList<netip.Prefix>): ArrayList<String> {
    let out = ArrayList<String>()
    for (p in inet4) {
        out.add(p.addr.Next().toString())
    }
    for (p in inet6) {
        out.add(p.addr.Next().toString())
    }
    return out
}

// SplitRouteAddress：对照 server.go —— route-address 与 inet4/inet6-route-address 合并后按族过滤。
public func SplitRouteAddress(base: ArrayList<netip.Prefix>, inet4: ArrayList<netip.Prefix>,
    inet6: ArrayList<netip.Prefix>): (ArrayList<netip.Prefix>, ArrayList<netip.Prefix>) {
    let v4 = ArrayList<netip.Prefix>()
    let v6 = ArrayList<netip.Prefix>()
    for (p in base) {
        if (p.addr.Is4()) {
            v4.add(p)
        } else if (p.addr.Is6()) {
            v6.add(p)
        }
    }
    for (p in inet4) {
        v4.add(p)
    }
    for (p in inet6) {
        v6.add(p)
    }
    return (v4, v6)
}

// SplitAddrs：loopback-address 按族过滤（对照 common.Filter(LoopbackAddress, Is4/Is6)）。
public func SplitAddrs(addrs: ArrayList<netip.Addr>): (ArrayList<netip.Addr>, ArrayList<netip.Addr>) {
    let v4 = ArrayList<netip.Addr>()
    let v6 = ArrayList<netip.Addr>()
    for (a in addrs) {
        if (a.Is4()) {
            v4.add(a)
        } else if (a.Is6()) {
            v6.add(a)
        }
    }
    return (v4, v6)
}

// PrefixChildren：把前缀拆成两个等长子前缀；已到单地址则返回空。
func PrefixChildren(p: netip.Prefix): ArrayList<netip.Prefix> {
    let out = ArrayList<netip.Prefix>()
    let bits = p.Bits()
    let max = p.addr.BitLen()
    if (bits >= max || !p.IsValid()) {
        return out
    }
    let masked = p.Masked()
    out.add(netip.PrefixFrom(masked.addr, bits + 1))
    out.add(netip.PrefixFrom(setBit(masked.addr, bits), bits + 1))
    return out
}

func setBit(addr: netip.Addr, bitIndex: Int64): netip.Addr {
    let is4 = addr.Is4()
    let bytes = addr.AsSlice()
    let byteIdx = bitIndex / 8
    let mask = UInt8(1) << UInt8(7 - (bitIndex % 8))
    if (byteIdx >= 0 && byteIdx < bytes.size) {
        bytes[byteIdx] = bytes[byteIdx] | mask
    }
    return if (is4) { netip.AddrFrom4(bytes) } else { netip.AddrFrom16(bytes) }
}

// SubtractPrefixes：对照 netipx IPSet 差集——把 base 中落在 minus 里的部分剔除，
// 结果是最小前缀集合（顺序按拆分深度稳定，不做合并，与 ipset.Prefixes() 行为近似）。
public func SubtractPrefixes(base: ArrayList<netip.Prefix>, minus: ArrayList<netip.Prefix>): ArrayList<netip.Prefix> {
    let out = ArrayList<netip.Prefix>()
    for (p in base) {
        subtractOne(p, minus, out, 0)
    }
    return out
}

func subtractOne(p: netip.Prefix, minus: ArrayList<netip.Prefix>, out: ArrayList<netip.Prefix>, depth: Int64): Unit {
    if (depth > 130) {
        return
    }
    var overlapped: Option<netip.Prefix> = None
    for (m in minus) {
        if (m.Overlaps(p)) {
            if (m.Bits() <= p.Bits() && m.Contains(p.addr)) {
                // p 完全落在 m 内，整块剔除
                return
            }
            overlapped = Some(m)
            break
        }
    }
    if (overlapped.isNone()) {
        out.add(p)
        return
    }
    for (c in PrefixChildren(p)) {
        subtractOne(c, minus, out, depth + 1)
    }
}

// BuildAutoRouteRanges：对照 sing-tun tun_rules.go BuildAutoRouteRanges（Linux：无子网拆分）。
// 注意上游 quirk：v4 需 auto-route 且配置了 inet4-address；v6 只要配置了 inet6-address 即生效。
public func BuildAutoRouteRanges(autoRoute: Bool, inet4: ArrayList<netip.Prefix>,
    inet6: ArrayList<netip.Prefix>, routeAddress4: ArrayList<netip.Prefix>,
    routeAddress6: ArrayList<netip.Prefix>, routeExclude4: ArrayList<netip.Prefix>,
    routeExclude6: ArrayList<netip.Prefix>): ArrayList<netip.Prefix> {
    let out = ArrayList<netip.Prefix>()
    if (autoRoute && inet4.size > 0) {
        let base = ArrayList<netip.Prefix>()
        if (routeAddress4.size > 0) {
            for (p in routeAddress4) {
                base.add(p)
            }
        } else {
            base.add(netip.PrefixFrom(netip.IPv4Unspecified(), 0))
        }
        if (routeExclude4.size == 0) {
            for (p in base) {
                out.add(p)
            }
        } else {
            for (p in SubtractPrefixes(base, routeExclude4)) {
                out.add(p)
            }
        }
    }
    if (inet6.size > 0) {
        let base = ArrayList<netip.Prefix>()
        if (routeAddress6.size > 0) {
            for (p in routeAddress6) {
                base.add(p)
            }
        } else {
            base.add(netip.PrefixFrom(netip.IPv6Unspecified(), 0))
        }
        if (routeExclude6.size == 0) {
            for (p in base) {
                out.add(p)
            }
        } else {
            for (p in SubtractPrefixes(base, routeExclude6)) {
                out.add(p)
            }
        }
    }
    return out
}

// ValidIfaceName：可安全拼进 iproute2 命令的接口名。
public func ValidIfaceName(s: String): Bool {
    if (s.size == 0 || s.size > 15) {
        return false
    }
    for (b in s.toArray()) {
        let ok = (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) ||
            b == 95 || b == 45 || b == 46
        if (!ok) {
            return false
        }
    }
    return true
}

// CheckTunName：对照 sing_tun.checkTunName —— Linux/鸿蒙不限前缀，darwin 仅 utun%d。
public func CheckTunName(name: String, goos: String): Bool {
    if (name.size == 0) {
        return false
    }
    if (goos == "darwin") {
        if (name.size <= 4) {
            return false
        }
        if (!name.startsWith("utun")) {
            return false
        }
        return ParseBase0(name[4..name.size]).isSome()
    }
    return true
}

// CalculateInterfaceName：对照 sing_tun.CalculateInterfaceName —— 取未被占用的最小序号。
public func CalculateInterfaceName(existing: ArrayList<String>, name: String): String {
    var prefix = name
    if (prefix.size == 0) {
        prefix = "tun"
    }
    let used = ArrayList<Int64>()
    for (n in existing) {
        if (n.startsWith(prefix) && n.size > prefix.size) {
            if (let Some(idx) <- ParseBase0(n[prefix.size..n.size])) {
                used.add(idx)
            }
        }
    }
    var want: Int64 = 0
    var stepped = true
    while (stepped) {
        stepped = false
        for (idx in used) {
            if (idx == want) {
                want += 1
                stepped = true
            }
        }
    }
    return "${prefix}${want}"
}

// TunAddrStr：对照 server.go l.addrStr 日志/状态格式。
public func TunAddrStr(name: String, inet4: ArrayList<netip.Prefix>, inet6: ArrayList<netip.Prefix>,
    mtu: Int64, autoRoute: Bool, autoRedirect: Bool, stack: String, dnsMode: String): String {
    let v4 = joinPrefixes(inet4)
    let v6 = joinPrefixes(inet6)
    return "${name}(${v4},${v6}), mtu: ${mtu}, auto route: ${autoRoute}, auto redir: ${autoRedirect}, ip stack: ${stack}, dns mode: ${dnsMode}"
}

func joinPrefixes(list: ArrayList<netip.Prefix>): String {
    var s = "["
    var first = true
    for (p in list) {
        if (!first) {
            s = s + " "
        }
        s = s + p.toString()
        first = false
    }
    return s + "]"
}

// ===== 策略聚合 =====

public class TunPolicyOptions {
    public var DNSMode: String = ""
    public let DNSHijack: ArrayList<String> = ArrayList<String>()
    public let Inet4Address: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public let Inet6Address: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public let ExcludeUID: ArrayList<Int64> = ArrayList<Int64>()
    public let ExcludeUIDRange: ArrayList<String> = ArrayList<String>()
    public let IncludeUID: ArrayList<Int64> = ArrayList<Int64>()
    public let IncludeUIDRange: ArrayList<String> = ArrayList<String>()
    public let ExcludeSrcPort: ArrayList<Int64> = ArrayList<Int64>()
    public let ExcludeSrcPortRange: ArrayList<String> = ArrayList<String>()
    public let ExcludeDstPort: ArrayList<Int64> = ArrayList<Int64>()
    public let ExcludeDstPortRange: ArrayList<String> = ArrayList<String>()
    public let IncludeInterface: ArrayList<String> = ArrayList<String>()
    public let ExcludeInterface: ArrayList<String> = ArrayList<String>()
    public var DisableICMPForwarding: Bool = false
    public var UDPTimeout: Int64 = 0
    public var ICMPTimeout: Int64 = 0
    public var AutoRoute: Bool = false
    public var StrictRoute: Bool = false
    public let RouteAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public let RouteExcludeAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public let Inet4RouteAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public let Inet6RouteAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public let Inet4RouteExcludeAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public let Inet6RouteExcludeAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
}

public class TunPolicy {
    public var DnsMode: String = ""
    public var DnsModeIgnored: Bool = false
    public let HijackAdds = ArrayList<netip.AddrPort>()
    public let ExcludeSrcPorts = ArrayList<IntRange>()
    public let ExcludeDstPorts = ArrayList<IntRange>()
    public let ExcludeUidRanges = ArrayList<IntRange>()
    public let IncludeUidRanges = ArrayList<IntRange>()
    public let IncludeInterfaces = ArrayList<String>()
    public let ExcludeInterfaces = ArrayList<String>()
    public var DisableIcmpForwarding = false
    public var UdpTimeoutMs = DefaultUdpTimeoutSec * 1000
    public var IcmpTimeoutMs = DefaultIcmpTimeoutSec * 1000
    public var AutoRoute = false
    public var StrictRoute = false
    public let Inet4 = ArrayList<netip.Prefix>()
    public let Inet6 = ArrayList<netip.Prefix>()
    public let RouteRanges = ArrayList<netip.Prefix>()

    public func MatchDnsBytes(dstIP: Array<Byte>, dstPort: Int64): Bool {
        return ShouldHijackDnsBytes(HijackAdds, dstIP, dstPort)
    }

    public func MatchDns(target: netip.AddrPort): Bool {
        return ShouldHijackDns(HijackAdds, target)
    }

    public func IsPortExcluded(srcPort: Int64, dstPort: Int64): Bool {
        return InRanges(ExcludeSrcPorts, srcPort) || InRanges(ExcludeDstPorts, dstPort)
    }

    public func IsUidExcluded(uid: Int64): Bool {
        let inInclude = InRanges(IncludeUidRanges, uid)
        if (IncludeUidRanges.size > 0) {
            return !inInclude || InRanges(ExcludeUidRanges, uid)
        }
        return InRanges(ExcludeUidRanges, uid)
    }

    // SkipPingForwarding：对照 prepare.go skipPingForwardingByAddr —— TUN 网段内或 fake-ip 不转发。
    public func SkipPingForwarding(dstIP: Array<Byte>, isFakeIp: Bool): Bool {
        if (let Some(addr) <- netip.AddrFromSlice(dstIP)) {
            for (p in Inet4) {
                if (p.Contains(addr)) {
                    return true
                }
            }
            for (p in Inet6) {
                if (p.Contains(addr)) {
                    return true
                }
            }
        }
        return isFakeIp
    }

    // IcmpEchoLocal：该 ICMP 请求是否本地伪回显（上游 disable-icmp-forwarding 或命中跳过条件）。
    public func IcmpEchoLocal(dstIP: Array<Byte>, isFakeIp: Bool): Bool {
        return DisableIcmpForwarding || SkipPingForwarding(dstIP, isFakeIp)
    }
}

// BuildTunPolicy：把选项编译成策略；返回 (policy, error)。错误对照上游构造期失败语义。
public func BuildTunPolicy(o: TunPolicyOptions): (Option<TunPolicy>, Option<String>) {
    let p = TunPolicy()
    p.DnsMode = o.DNSMode
    if (!IsValidDnsMode(o.DNSMode)) {
        p.DnsMode = ""
        p.DnsModeIgnored = true
    }
    let (adds, herr) = ParseDnsHijack(o.DNSHijack, o.Inet4Address, o.Inet6Address)
    if (let Some(e) <- herr) {
        return (None, Some(e))
    }
    for (a in adds) {
        p.HijackAdds.add(a)
    }
    let (espd, e1) = ParseRanges(o.ExcludeSrcPort, o.ExcludeSrcPortRange)
    if (let Some(e) <- e1) {
        return (None, Some("parse exclude_src_port_range: ${e}"))
    }
    for (x in espd) {
        p.ExcludeSrcPorts.add(x)
    }
    let (edpd, e2) = ParseRanges(o.ExcludeDstPort, o.ExcludeDstPortRange)
    if (let Some(e) <- e2) {
        return (None, Some("parse exclude_dst_port_range: ${e}"))
    }
    for (x in edpd) {
        p.ExcludeDstPorts.add(x)
    }
    let (euid, e3) = ParseRanges(o.ExcludeUID, o.ExcludeUIDRange)
    if (let Some(e) <- e3) {
        return (None, Some("parse exclude_uid_range: ${e}"))
    }
    for (x in euid) {
        p.ExcludeUidRanges.add(x)
    }
    let (iuid, e4) = ParseRanges(o.IncludeUID, o.IncludeUIDRange)
    if (let Some(e) <- e4) {
        return (None, Some("parse include_uid_range: ${e}"))
    }
    for (x in iuid) {
        p.IncludeUidRanges.add(x)
    }
    for (i in o.IncludeInterface) {
        if (!ValidIfaceName(i)) {
            return (None, Some("invalid include-interface name: ${i}"))
        }
        p.IncludeInterfaces.add(i)
    }
    for (i in o.ExcludeInterface) {
        if (!ValidIfaceName(i)) {
            return (None, Some("invalid exclude-interface name: ${i}"))
        }
        p.ExcludeInterfaces.add(i)
    }
    for (a in o.Inet4Address) {
        p.Inet4.add(a)
    }
    for (a in o.Inet6Address) {
        p.Inet6.add(a)
    }
    p.DisableIcmpForwarding = o.DisableICMPForwarding
    p.UdpTimeoutMs = (if (o.UDPTimeout > 0) { o.UDPTimeout * 1000 } else { DefaultUdpTimeoutSec * 1000 })
    p.IcmpTimeoutMs = (if (o.ICMPTimeout > 0) { o.ICMPTimeout * 1000 } else { DefaultIcmpTimeoutSec * 1000 })
    p.AutoRoute = o.AutoRoute
    p.StrictRoute = o.StrictRoute
    let (ra4, ra6) = SplitRouteAddress(o.RouteAddress, o.Inet4RouteAddress, o.Inet6RouteAddress)
    let (rx4, rx6) = SplitRouteAddress(o.RouteExcludeAddress, o.Inet4RouteExcludeAddress, o.Inet6RouteExcludeAddress)
    for (r in BuildAutoRouteRanges(o.AutoRoute, o.Inet4Address, o.Inet6Address, ra4, ra6, rx4, rx6)) {
        p.RouteRanges.add(r)
    }
    return (Some(p), None)
}

// ===== iproute2 命令生成（auto-route）=====
// 对照 sing-tun tun_linux.go rules()：exclude-uid / exclude-*-port / include|exclude-interface
// 均以「命中即绕过 TUN 表」的策略路由表达；strict-route 为未启用地址族补 unreachable；
// DNS(:53) 强制进表，其余先查 main 的具体路由（suppress_prefixlength 0 抑制默认路由）。

public class RouteCmdOptions {
    public var Table: Int64 = 2022
    public var BasePref: Int64 = 9000
    public var Mark: Int64 = 0x2024
    public var Device: String = ""
    public var Mtu: Int64 = DefaultTunMTU
    public var Addr4: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public var Addr6: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public var HasV4: Bool = true
    public var HasV6: Bool = false
    public var Policy: Option<TunPolicy> = None
}

public class AutoRoutePlan {
    public let Setup = ArrayList<String>()
    public let Teardown = ArrayList<String>()
    public let RuleCmds = ArrayList<String>()
    public let RouteCmds = ArrayList<String>()
    public var Err: Option<String> = None
}

// 上游 sing-tun 的 auto-route 窗口：清理时删除 [ruleStart, ruleStart+10] 的全部规则。
public let AutoRouteRuleWindow: Int64 = 10

// RuleCounter：IPv4/IPv6 各自独立的 pref 计数器（iproute2 goto 只在同族内解析）。
class RuleCounter {
    var p4: Int64
    var p6: Int64

    init(base: Int64) {
        this.p4 = base
        this.p6 = base
    }

    func pref(fam: Int64): Int64 {
        return if (fam == 6) { this.p6 } else { this.p4 }
    }

    func next(fam: Int64): Unit {
        if (fam == 6) {
            this.p6 += 1
        } else {
            this.p4 += 1
        }
    }
}

class RuleBlock {
    let fam: Int64
    let act: String
    let sels = ArrayList<String>()

    init(fam: Int64, act: String) {
        this.fam = fam
        this.act = act
    }
}

func ipCmd(family: Int64): String {
    return if (family == 6) { "ip -6" } else { "ip" }
}

// drainRuleCmd：彻底抽干某个 pref。上游同一 pref 可能挂多条规则（块内共享 priority），
// 而 `ip rule del pref N` 一次只删一条，残留会变成 goto [unresolved] 的死规则；
// 删除失败（无匹配）返回非 0，循环自然结束。
func drainRuleCmd(family: Int64, pref: Int64): String {
    return "while ${ipCmd(family)} rule del pref ${pref} 2>/dev/null; do :; done"
}

func familiesOf(o: RouteCmdOptions): ArrayList<Int64> {
    let out = ArrayList<Int64>()
    if (o.HasV4) {
        out.add(4)
    }
    if (o.HasV6) {
        out.add(6)
    }
    if (out.size == 0) {
        out.add(4)
    }
    return out
}

func routeText(p: netip.Prefix): String {
    return p.Masked().toString()
}

func routeCmdList(o: RouteCmdOptions, add: Bool, dev: String): ArrayList<String> {
    let out = ArrayList<String>()
    let verb = if (add) { "replace" } else { "del" }
    let tail = if (add) { "" } else { " 2>/dev/null" }
    if (let Some(p) <- o.Policy) {
        for (r in p.RouteRanges) {
            let text = routeText(r)
            let famCmd = ipCmd(if (r.addr.Is6()) { 6 } else { 4 })
            let dest = if (text == "0.0.0.0/0" || text == "::/0") { "default" } else { text }
            out.add("${famCmd} route ${verb} ${dest} dev ${dev} table ${o.Table}${tail}")
        }
    } else {
        out.add("ip route ${verb} default dev ${dev} table ${o.Table}${tail}")
    }
    return out
}

// PlanAutoRoute：产出幂等的 setup/teardown 命令序列（对照 sing-tun tun_linux.go rules()）。
// 关键点：
//   - IPv4/IPv6 各自维护 pref 计数器——iproute2 的 goto 目标只在同族规则表内解析；
//   - 同一“块”内的多条规则共享一个 pref（上游即如此），因此窗口很小；
//   - NOP 规则真实存在（无选择器 + lookup main = 走系统路由 = 绕过 TUN），所有排除项
//     （exclude-src/dst-port、exclude-uid、exclude-interface、iif <tun>）都 goto 到它；
//   - 预清理与 teardown 均覆盖整个窗口 [BasePref, nopPref]，对照 unsetRules()。
// 所有动态字段都已类型化或白名单校验，避免把配置内容直接拼进 shell。
public func PlanAutoRoute(o: RouteCmdOptions): AutoRoutePlan {
    let plan = AutoRoutePlan()
    if (!ValidIfaceName(o.Device)) {
        plan.Err = Some("invalid device name: ${o.Device}")
        return plan
    }
    let dev = o.Device
    let fams = familiesOf(o)
    let blocks = ArrayList<RuleBlock>()
    func addBlock(fam: Int64, act: String): RuleBlock {
        let b = RuleBlock(fam, act)
        blocks.add(b)
        return b
    }
    if (o.Mark > 0) {
        for (f in fams) {
            addBlock(f, "lookup main").sels.add("fwmark ${o.Mark}/0xffffffff")
        }
    }
    if (let Some(p) <- o.Policy) {
        for (f in fams) {
            let b = RuleBlock(f, GOTO_NOP)
            for (r in p.ExcludeSrcPorts) {
                b.sels.add("sport ${r.start}-${r.end}")
            }
            for (r in p.ExcludeDstPorts) {
                b.sels.add("dport ${r.start}-${r.end}")
            }
            for (r in p.ExcludeUidRanges) {
                b.sels.add("uidrange ${r.start}-${r.end}")
            }
            if (b.sels.size > 0) {
                blocks.add(b)
            }
        }
        if (p.IncludeInterfaces.size > 0) {
            // include-interface：命中进表，其余绕过（两块：匹配 + fallthrough goto）
            for (f in fams) {
                let m = RuleBlock(f, "lookup ${o.Table}")
                for (i in p.IncludeInterfaces) {
                    if (!ValidIfaceName(i)) {
                        plan.Err = Some("invalid include-interface name: ${i}")
                        return plan
                    }
                    m.sels.add("iif ${i}")
                }
                blocks.add(m)
                addBlock(f, GOTO_NOP).sels.add("")
            }
        } else {
            for (f in fams) {
                let b = RuleBlock(f, GOTO_NOP)
                for (i in p.ExcludeInterfaces) {
                    if (!ValidIfaceName(i)) {
                        plan.Err = Some("invalid exclude-interface name: ${i}")
                        return plan
                    }
                    b.sels.add("iif ${i}")
                }
                if (b.sels.size > 0) {
                    blocks.add(b)
                }
            }
        }
        if (p.StrictRoute) {
            if (!o.HasV4) {
                addBlock(4, "unreachable").sels.add("")
            }
            if (!o.HasV6) {
                addBlock(6, "unreachable").sels.add("")
            }
        }
        let b4 = RuleBlock(4, "lookup ${o.Table}")
        for (a in p.Inet4) {
            b4.sels.add("to ${routeText(a)}")
        }
        if (b4.sels.size > 0) {
            blocks.add(b4)
        }
        let b6 = RuleBlock(6, "lookup ${o.Table}")
        for (a in p.Inet6) {
            b6.sels.add("to ${routeText(a)}")
        }
        if (b6.sels.size > 0) {
            blocks.add(b6)
        }
        for (f in fams) {
            addBlock(f, "lookup ${o.Table}").sels.add("dport 53")
            addBlock(f, "lookup main suppress_prefixlength 0").sels.add("")
        }
    }
    for (f in fams) {
        addBlock(f, GOTO_NOP).sels.add("iif ${dev}")
    }
    for (f in fams) {
        addBlock(f, "lookup ${o.Table}").sels.add("")
    }
    var n4: Int64 = 0
    var n6: Int64 = 0
    for (b in blocks) {
        if (b.fam == 6) {
            n6 += 1
        } else {
            n4 += 1
        }
    }
    let used = if (n4 > n6) { n4 } else { n6 }
    let nopPref = o.BasePref +
        if (used + 1 > AutoRouteRuleWindow) { used + 1 } else { AutoRouteRuleWindow }

    // 预清理：删除上一次可能残留的整个 pref 窗口（双族）
    var sweep = o.BasePref
    while (sweep <= nopPref) {
        for (f in fams) {
            plan.Setup.add(drainRuleCmd(f, sweep))
        }
        sweep += 1
    }
    if (o.Mtu > 0) {
        plan.Setup.add("ip link set dev ${dev} up mtu ${o.Mtu}")
    } else {
        plan.Setup.add("ip link set dev ${dev} up")
    }
    for (a in o.Addr4) {
        plan.Setup.add("ip addr replace ${a.addr.toString()}/${a.Bits()} dev ${dev}")
    }
    for (a in o.Addr6) {
        plan.Setup.add("ip -6 addr replace ${a.addr.toString()}/${a.Bits()} dev ${dev}")
    }

    let cnt = RuleCounter(o.BasePref)
    for (b in blocks) {
        let act = if (b.act == GOTO_NOP) { "goto ${nopPref}" } else { b.act }
        for (sel in b.sels) {
            let selPart = if (sel.size > 0) { "${sel} " } else { "" }
            let cmd = "${ipCmd(b.fam)} rule add pref ${cnt.pref(b.fam)} ${selPart}${act}"
            plan.Setup.add(cmd)
            plan.RuleCmds.add(cmd)
        }
        cnt.next(b.fam)
    }
    // NOP：goto 目标必须存在（lookup main = 常规路由）
    for (f in fams) {
        let cmd = "${ipCmd(f)} rule add pref ${nopPref} lookup main"
        plan.Setup.add(cmd)
        plan.RuleCmds.add(cmd)
    }

    // 表内路由（对照 BuildAutoRouteRanges 产物；/0 即 default）
    for (cmd in routeCmdList(o, true, dev)) {
        plan.Setup.add(cmd)
        plan.RouteCmds.add(cmd)
    }
    // teardown：整窗删除规则，再删表内路由
    var j = nopPref
    while (j >= o.BasePref) {
        for (f in fams) {
            plan.Teardown.add(drainRuleCmd(f, j))
        }
        j -= 1
    }
    for (cmd in routeCmdList(o, false, dev)) {
        plan.Teardown.add(cmd)
    }
    return plan
}


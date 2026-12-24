package mutsumi_base.common.netip

// 对齐 go4.org/netipx 的 IPRange / IPSet / IPSetBuilder（mihomo component/cidr 依赖面）：
// IPRange：同族地址闭区间；IPSet：排序且互不重叠的 ranges（二分查询）；
// IPSetBuilder：累积 + normalize（按 From 排序、丢弃非法、重叠/相邻合并）。
// 4in6 语义与 Go netip 一致：BitLen 128、与纯 v4 不相等，排序在 v6 空间。

import std.collection.ArrayList
import std.sort.sort

// === IPRange ===

public struct IPRange <: Equatable<IPRange> & ToString {
    public let from: Addr
    public let to: Addr

    public init(from: Addr, to: Addr) {
        this.from = from
        this.to = to
    }

    public func From(): Addr {
        return from
    }

    public func To(): Addr {
        return to
    }

    public func IsValid(): Bool {
        return from.IsValid() && from.Zone() == "" && to.IsValid() && to.Zone() == "" &&
            from.BitLen() == to.BitLen() && from.Compare(to) <= 0
    }

    public func Contains(ip: Addr): Bool {
        return IsValid() && ip.Zone() == "" && from.Compare(ip) <= 0 && to.Compare(ip) >= 0
    }

    // Prefixes 将区间分解为最小前缀集合（对齐 netipx AppendPrefixes 递归算法：
    // 先判整段是否单一前缀（公共位后 from 全 0 且 to 全 1），
    // 否则在公共位+1 处二分递归）。
    public func Prefixes(): Array<Prefix> {
        if (!IsValid()) {
            return Array<Prefix>()
        }
        let out = ArrayList<Prefix>()
        appendRangePrefixes(out, from.As16(), to.As16(), from.BitLen() == 32)
        return out.toArray()
    }

    public operator func ==(other: IPRange): Bool {
        return from == other.from && to == other.to
    }

    public operator func !=(other: IPRange): Bool {
        return !(this == other)
    }

    public func toString(): String {
        return "${from}-${to}"
    }
}

public func IPRangeFrom(from: Addr, to: Addr): IPRange {
    return IPRange(from, to)
}

// RangeOfPrefix 返回前缀覆盖的地址区间（from=网络地址，to=广播地址）。
public func RangeOfPrefix(p: Prefix): IPRange {
    if (!p.IsValid()) {
        return IPRange(Addr(), Addr())
    }
    let masked = p.Masked()
    return IPRange(masked.addr, prefixLastAddr(masked))
}

// === 128 位 4in6 空间位运算辅助（As16 字节数组级） ===

// comparePrefixes16 返回 a/b 的公共前缀位数（MSB 起），
// 以及公共位之后 a 是否全 0 且 b 是否全 1（整段恰为单一前缀）。
func comparePrefixes16(a: Array<UInt8>, b: Array<UInt8>): (Int64, Bool) {
    var common: Int64 = 0
    while (common < 128) {
        let mask = UInt8(1 << (7 - common % 8))
        if ((a[common / 8] & mask) != (b[common / 8] & mask)) {
            break
        }
        common += 1
    }
    if (common == 128) {
        return (common, true)
    }
    var aZero = true
    var bSet = true
    var i: Int64 = common
    while (i < 128) {
        let mask = UInt8(1 << (7 - i % 8))
        if ((a[i / 8] & mask) != 0) {
            aZero = false
        }
        if ((b[i / 8] & mask) == 0) {
            bSet = false
        }
        i += 1
    }
    return (common, aZero && bSet)
}

// bitsSetFrom 返回 a 自 bit 位（MSB 0 基）起主机位全置 1 的副本。
func bitsSetFrom(a: Array<UInt8>, bit: Int64): Array<UInt8> {
    let r = Array<UInt8>(a.size, { i: Int64 => a[i] })
    var i: Int64 = bit
    while (i < 128) {
        let byteIdx = i / 8
        r[byteIdx] = r[byteIdx] | UInt8(1 << (7 - i % 8))
        i += 1
    }
    return r
}

// bitsClearedFrom 返回 b 自 bit 位起主机位全清 0 的副本。
func bitsClearedFrom(b: Array<UInt8>, bit: Int64): Array<UInt8> {
    let r = Array<UInt8>(b.size, { i: Int64 => b[i] })
    var i: Int64 = bit
    while (i < 128) {
        let byteIdx = i / 8
        r[byteIdx] = r[byteIdx] & (UInt8(255) ^ UInt8(1 << (7 - i % 8)))
        i += 1
    }
    return r
}

// prefixFrom128AndBits 将 128 位 4in6 空间的 (a, bits) 转回本族前缀（v4 减 96 位）。
func prefixFrom128AndBits(a: Array<UInt8>, bits: Int64, isV4: Bool): Prefix {
    if (isV4) {
        return PrefixFrom(AddrFrom16(a).Unmap(), bits - 96)
    }
    return PrefixFrom(AddrFrom16(a), bits)
}

// appendRangePrefixes 递归分解 128 位空间区间 [a, b] 为最小前缀集合。
func appendRangePrefixes(out: ArrayList<Prefix>, a: Array<UInt8>, b: Array<UInt8>, isV4: Bool): Unit {
    let (common, ok) = comparePrefixes16(a, b)
    if (ok) {
        out.add(prefixFrom128AndBits(a, common, isV4))
        return
    }
    appendRangePrefixes(out, a, bitsSetFrom(a, common + 1), isV4)
    appendRangePrefixes(out, bitsClearedFrom(b, common + 1), b, isV4)
}

// prefixLastAddr 返回前缀的最后一个地址（主机位全 1）。
// 主机位从绝对位 (128-bitLen)+bits 起（v4 在 As16 布局中占高 32 位，前 12 字节为 0）。
func prefixLastAddr(p: Prefix): Addr {
    let a = p.addr.As16()
    let bits = p.Bits()
    let hostStart = 128 - p.addr.BitLen() + bits
    var i: Int64 = 0
    while (i < 128) {
        if (i >= hostStart) {
            let byteIdx = i / 8
            let bitPos = 7 - i % 8
            a[byteIdx] = a[byteIdx] | UInt8(1 << bitPos)
        }
        i += 1
    }
    return AddrFrom16(a).Unmap()
}

// === IPSet ===

public class IPSet {
    private let rr: Array<IPRange> // 已排序、互不重叠

    public init(ranges: Array<IPRange>) {
        this.rr = ranges
    }

    public func Ranges(): Array<IPRange> {
        return rr
    }

    public func IsEmpty(): Bool {
        return rr.size == 0
    }

    public func Contains(ip: Addr): Bool {
        let z = ip.WithZone("")
        // 二分找第一个 To() >= ip 的 range，检查 From() <= ip
        var lo: Int64 = 0
        var hi: Int64 = rr.size
        while (lo < hi) {
            let mid = lo + (hi - lo) / 2
            if (rr[mid].To().Compare(z) < 0) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        if (lo >= rr.size) {
            return false
        }
        return rr[lo].From().Compare(z) <= 0
    }

    public func Prefixes(): Array<Prefix> {
        let out = ArrayList<Prefix>()
        for (r in rr) {
            for (p in r.Prefixes()) {
                out.add(p)
            }
        }
        return out.toArray()
    }

    public func toString(): String {
        let sb = StringBuilder()
        sb.append("[")
        for (i in 0..rr.size) {
            if (i > 0) {
                sb.append(" ")
            }
            sb.append(rr[i].toString())
        }
        sb.append("]")
        return sb.toString()
    }
}

// === IPSetBuilder ===

public class IPSetBuilder {
    private let rr = ArrayList<IPRange>()

    public init() {}

    public func Add(ip: Addr): Unit {
        rr.add(IPRange(ip, ip))
    }

    public func AddPrefix(p: Prefix): Unit {
        rr.add(RangeOfPrefix(p))
    }

    public func AddRange(r: IPRange): Unit {
        rr.add(r)
    }

    public func AddSet(s: IPSet): Unit {
        for (r in s.Ranges()) {
            rr.add(r)
        }
    }

    // Ranges 返回未归一的原始累积（对齐 netipx Ranges()）。
    public func Ranges(): Array<IPRange> {
        return rr.toArray()
    }

    // Build 归一化构建 IPSet：按 From 排序、丢弃非法区间、重叠/相邻合并（To 取大者）。
    // （Go netipx 方法名 IPSet() 与类型同名，Cangjie 不允许，改 Build()）
    public func Build(): IPSet {
        let arr = rr.toArray()
        sort(arr, by: { a, b =>
            orderingFrom(a.From().Compare(b.From()))
        }, stable: true)
        let out = ArrayList<IPRange>()
        for (r in arr) {
            if (!r.IsValid()) {
                continue
            }
            if (!out.isEmpty()) {
                let last = out[out.size - 1]
                // 重叠或相邻（last.To 的下一个地址 == r.From）则合并
                let adjacent = last.To().Next().IsValid() && last.To().Next() == r.From()
                if (last.To().Compare(r.From()) >= 0 || adjacent) {
                    if (r.To().Compare(last.To()) > 0) {
                        out.remove(at: out.size - 1)
                        out.add(IPRange(last.From(), r.To()))
                    }
                    continue
                }
            }
            out.add(r)
        }
        return IPSet(out.toArray())
    }
}

// Ordering.from：Int64 比较结果转 Ordering。
func orderingFrom(c: Int64): Ordering {
    if (c < 0) {
        return Ordering.LT
    }
    if (c > 0) {
        return Ordering.GT
    }
    return Ordering.EQ
}

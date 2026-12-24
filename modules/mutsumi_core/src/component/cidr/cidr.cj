package mutsumi_core.component.cidr

// 对齐 mihomo component/cidr：IpCidrSet 基于 netipx.IPRange 的 CIDR 集合。
// Merge 后缓存归一化 IPSet（二分查询）；未 Merge 时线性遍历。
// 二进制序列化对齐 ipcidr_set_bin.go：version 1 + int64 数量 + 每 range From/To 的 As16。

import std.collection.ArrayList

import mutsumi_base.common.io.{Reader, Writer, ReadFull}
import mutsumi_base.common.netip.{Addr, Prefix, IPRange, IPRangeFrom, IPSet, IPSetBuilder, RangeOfPrefix, ParsePrefix, ParseAddr, AddrFrom16}
import mutsumi_contract.constant

public class IpCidrSet <: constant.IpMatcher {
    private var rr: ArrayList<IPRange> = ArrayList<IPRange>()
    private var cachedSet: Option<IPSet> = None // Merge 后的归一化缓存

    public init() {}

    public func AddIpCidrForString(ipCidr: String): Option<Exception> {
        let p = ParsePrefix(ipCidr)
        if (p.isNone()) {
            return Some(IllegalArgumentException("netip.ParsePrefix(\"${ipCidr}\"): invalid prefix"))
        }
        return AddIpCidr(p.getOrThrow())
    }

    public func AddIpCidr(ipCidr: Prefix): Option<Exception> {
        let r = RangeOfPrefix(ipCidr)
        if (!r.IsValid()) {
            return Some(IllegalArgumentException("not valid ipcidr range: ${ipCidr}"))
        }
        materializeLocked()
        rr.add(r)
        return None
    }

    // AddRange 供二进制读入路径（ReadIpCidrSet）添加原始区间；Go 侧无对应导出面。
    public func AddRange(r: IPRange): Unit {
        materializeLocked()
        rr.add(r)
    }

    // Merge 后只保留归一化 IPSet 一份常驻；继续 Add 时再按需回填。
    private func materializeLocked(): Unit {
        if (let Some(s) <- cachedSet) {
            for (r in s.Ranges()) {
                rr.add(r)
            }
            cachedSet = None
        }
    }

    public func IsContainForString(ipString: String): Bool {
        let ip = ParseAddr(ipString)
        if (ip.isNone()) {
            return false
        }
        return IsContain(ip.getOrThrow())
    }

    public func IsContain(ip: Addr): Bool {
        let z = ip.WithZone("")
        if (let Some(s) <- cachedSet) {
            return s.Contains(z)
        }
        for (r in rr) {
            if (r.Contains(z)) {
                return true
            }
        }
        return false
    }

    // MatchIp 对齐 C.IpMatcher：空集恒 false。
    public func MatchIp(ip: Addr): Bool {
        if (IsEmpty()) {
            return false
        }
        return IsContain(ip)
    }

    // Merge 归一化（排序 + 合并重叠/相邻）并缓存二分查询集合。
    public func Merge(): Option<Exception> {
        if (cachedSet.isSome()) {
            return None
        }
        let builder = IPSetBuilder()
        for (r in rr) {
            builder.AddRange(r)
        }
        let s = builder.Build()
        cachedSet = Some(s)
        rr = ArrayList<IPRange>()
        return None
    }

    public func IsEmpty(): Bool {
        if (let Some(s) <- cachedSet) {
            return s.IsEmpty()
        }
        return rr.size == 0
    }

    // Foreach 遍历集合覆盖的所有前缀；f 返回 false 提前终止。
    public func Foreach(f: (Prefix) -> Bool): Unit {
        let ranges: Array<IPRange> = match (cachedSet) {
            case Some(s) => s.Ranges()
            case None => rr.toArray()
        }
        for (r in ranges) {
            for (p in r.Prefixes()) {
                if (!f(p)) {
                    return
                }
            }
        }
    }

    // Ranges 暴露底层区间（Mrs 写入/调试用）。
    public func Ranges(): Array<IPRange> {
        match (cachedSet) {
            case Some(s) => return s.Ranges()
            case None => return rr.toArray()
        }
        return rr.toArray()
    }

    // === 二进制序列化（mrs）===

    public func WriteBin(w: Writer): Option<Exception> {
        let ranges: Array<IPRange> = Ranges()
        // version
        let e0 = w.Write([1], 0, 1)
        if (e0[1].isSome()) {
            return e0[1]
        }
        // rr 数量
        let cnt = putInt64be(ranges.size)
        let e1 = w.Write(cnt, 0, 8)
        if (e1[1].isSome()) {
            return e1[1]
        }
        for (r in ranges) {
            let f = r.From().As16()
            let e2 = w.Write(f, 0, 16)
            if (e2[1].isSome()) {
                return e2[1]
            }
            let t = r.To().As16()
            let e3 = w.Write(t, 0, 16)
            if (e3[1].isSome()) {
                return e3[1]
            }
        }
        return None
    }
}

public func ReadIpCidrSet(r: Reader): (IpCidrSet, Option<Exception>) {
    // version
    let version = Array<Byte>(1, repeat: 0)
    let (_, e0) = ReadFull(r, version, 0, 1)
    if (e0.isSome()) {
        return (IpCidrSet(), e0)
    }
    if (version[0] != 1) {
        return (IpCidrSet(), Some(IllegalArgumentException("version is invalid")))
    }
    let ss = IpCidrSet()
    // length
    let lb = Array<Byte>(8, repeat: 0)
    let (_, e1) = ReadFull(r, lb, 0, 8)
    if (e1.isSome()) {
        return (IpCidrSet(), e1)
    }
    let length = getInt64be(lb)
    if (length < 1) {
        return (IpCidrSet(), Some(IllegalArgumentException("length is invalid")))
    }
    var i: Int64 = 0
    while (i < length) {
        let a16 = Array<Byte>(16, repeat: 0)
        let (_, e2) = ReadFull(r, a16, 0, 16)
        if (e2.isSome()) {
            return (IpCidrSet(), e2)
        }
        let from = AddrFrom16Unmap(a16)
        let b16 = Array<Byte>(16, repeat: 0)
        let (_, e3) = ReadFull(r, b16, 0, 16)
        if (e3.isSome()) {
            return (IpCidrSet(), e3)
        }
        let to = AddrFrom16Unmap(b16)
        ss.AddRange(IPRangeFrom(from, to))
        i += 1
    }
    return (ss, None)
}

private func putInt64be(v: Int64): Array<Byte> {
    let b = Array<Byte>(8, repeat: 0)
    let u = UInt64(v)
    for (i in 0..8) {
        b[i] = UInt8((u >> UInt64((7 - i) * 8)) & 0xFF)
    }
    return b
}

private func getInt64be(b: Array<Byte>): Int64 {
    var u: UInt64 = 0
    for (i in 0..8) {
        u = (u << 8) | UInt64(b[i])
    }
    return Int64(u)
}

// AddrFrom16 + Unmap（mrs 读入的 4in6 映射还原为 v4，对齐 Go AddrFrom16(a16).Unmap()）
func AddrFrom16Unmap(b: Array<Byte>): Addr {
    return AddrFrom16(b).Unmap()
}

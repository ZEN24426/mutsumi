package mutsumi_core.component.cidr

// IP 区间段的零分配只读视图：记录为排序合并后的扁平闭区间。
// IPv4：每记录 2×u32（from,to），8 字节；IPv6：每记录 4×u64（fromHi,fromLo,toHi,toLo），32 字节。
// 头部分别为 8 字节 count 与 16 字节 (count, v4_count)。

public class Ip4RangeView {
    private let recs: CPointer<UInt32>
    private let countV: Int64
    private let validV: Bool

    public init(base: CPointer<UInt8>, size: Int64) {
        if (size < 8) {
            this.recs = CPointer<UInt32>()
            this.countV = 0
            this.validV = false
            return
        }
        let cnt = readI64(base, 0)
        if (cnt < 0 || cnt > (size - 8) / 8) {
            this.recs = CPointer<UInt32>()
            this.countV = 0
            this.validV = false
            return
        }
        unsafe {
            this.recs = CPointer<UInt32>(base + 8)
        }
        this.countV = cnt
        this.validV = true
    }

    public func Valid(): Bool {
        return validV
    }

    public func Count(): Int64 {
        return countV
    }

    public func Contains(ip: UInt32): Bool {
        if (!validV || countV == 0) {
            return false
        }
        var lo: Int64 = 0
        var hi: Int64 = countV
        unsafe {
            while (lo < hi) {
                let mid = lo + (hi - lo) / 2
                let to = (recs + mid * 2 + 1).read()
                if (to < ip) {
                    lo = mid + 1
                } else {
                    hi = mid
                }
            }
            if (lo >= countV) {
                return false
            }
            let frm = (recs + lo * 2).read()
            return frm <= ip
        }
    }
}

public class Ip6RangeView {
    private let recs: CPointer<UInt64>
    private let countV: Int64
    private let validV: Bool

    public init(base: CPointer<UInt8>, size: Int64) {
        if (size < 16) {
            this.recs = CPointer<UInt64>()
            this.countV = 0
            this.validV = false
            return
        }
        let cnt = readI64(base, 0)
        if (cnt < 0 || cnt > (size - 16) / 32) {
            this.recs = CPointer<UInt64>()
            this.countV = 0
            this.validV = false
            return
        }
        unsafe {
            this.recs = CPointer<UInt64>(base + 16)
        }
        this.countV = cnt
        this.validV = true
    }

    public func Valid(): Bool {
        return validV
    }

    public func Count(): Int64 {
        return countV
    }

    public func Contains(hi: UInt64, lo: UInt64): Bool {
        if (!validV || countV == 0) {
            return false
        }
        var l: Int64 = 0
        var r: Int64 = countV
        unsafe {
            while (l < r) {
                let mid = l + (r - l) / 2
                let baseIdx = mid * 4
                let toHi = (recs + baseIdx + 2).read()
                let toLo = (recs + baseIdx + 3).read()
                if (toHi < hi || (toHi == hi && toLo < lo)) {
                    l = mid + 1
                } else {
                    r = mid
                }
            }
            if (l >= countV) {
                return false
            }
            let baseIdx = l * 4
            let fromHi = (recs + baseIdx).read()
            let fromLo = (recs + baseIdx + 1).read()
            return fromHi < hi || (fromHi == hi && fromLo <= lo)
        }
    }
}

private func readI64(p: CPointer<UInt8>, off: Int64): Int64 {
    unsafe {
        var u: UInt64 = 0
        var i: Int64 = 0
        while (i < 8) {
            u = u | (UInt64((p + off + i).read()) << UInt64(i * 8))
            i += 1
        }
        return Int64(u)
    }
}

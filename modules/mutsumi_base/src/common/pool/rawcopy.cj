package mutsumi_base.common.pool

// 托管 Array<Byte> 与堆外裸块之间的批量搬运。
//
// 为什么不用逐字节循环：仓颉 1.2.1 里托管数组拿不到裸指针（唯一入口
// acquireArrayRawData 正是 1.2.1 移动 GC "Invalid object" 崩溃的源头，本分支
// 明令禁用），所以数组一侧只能逐元素读写；但堆外一侧可以按 8 字节宽访存。
// 把每字节的「指针算术 + 一次窄访存」换成每 8 字节一次宽访存 + 移位，
// -O2 实测（/home/zen/slice1/probe/p4.cj，32KB 块 x 20000 轮，逐字节对照
// diff=0 已验）：
//   Array->堆外  0.80 GB/s -> 5.12 GB/s（6.4 倍）
//   堆外->Array  0.82 GB/s -> 2.95 GB/s（3.6 倍）
//
// 对齐前提：raw 侧入参必须是 8 字节对齐的块首地址（本仓所有调用点传的都是
// std.unsafe.malloc 返回的 RawSlab.ptr，16 字节对齐）；数组侧的偏移任意，
// 因为数组访问本身按字节。

public func CopyArrayToRaw(src: Array<Byte>, srcOff: Int64, dst: CPointer<UInt8>, n: Int64): Unit {
    if (n <= 0) {
        return
    }
    let wide = n - (n & 7)
    let d = unsafe { CPointer<Int64>(dst) }
    var i: Int64 = 0
    var w: Int64 = 0
    while (i < wide) {
        var v: Int64 = 0
        v |= Int64(src[srcOff + i])
        v |= Int64(src[srcOff + i + 1]) << 8
        v |= Int64(src[srcOff + i + 2]) << 16
        v |= Int64(src[srcOff + i + 3]) << 24
        v |= Int64(src[srcOff + i + 4]) << 32
        v |= Int64(src[srcOff + i + 5]) << 40
        v |= Int64(src[srcOff + i + 6]) << 48
        v |= Int64(src[srcOff + i + 7]) << 56
        unsafe { (d + w).write(v) }
        i += 8
        w += 1
    }
    while (i < n) {
        unsafe { (dst + i).write(src[srcOff + i]) }
        i += 1
    }
}

public func CopyRawToArray(src: CPointer<UInt8>, dst: Array<Byte>, dstOff: Int64, n: Int64): Unit {
    if (n <= 0) {
        return
    }
    let wide = n - (n & 7)
    let s = unsafe { CPointer<Int64>(src) }
    var i: Int64 = 0
    var w: Int64 = 0
    while (i < wide) {
        let v = unsafe { (s + w).read() }
        dst[dstOff + i] = UInt8(v & 0xff)
        dst[dstOff + i + 1] = UInt8((v >> 8) & 0xff)
        dst[dstOff + i + 2] = UInt8((v >> 16) & 0xff)
        dst[dstOff + i + 3] = UInt8((v >> 24) & 0xff)
        dst[dstOff + i + 4] = UInt8((v >> 32) & 0xff)
        dst[dstOff + i + 5] = UInt8((v >> 40) & 0xff)
        dst[dstOff + i + 6] = UInt8((v >> 48) & 0xff)
        dst[dstOff + i + 7] = UInt8((v >> 56) & 0xff)
        i += 8
        w += 1
    }
    while (i < n) {
        dst[dstOff + i] = unsafe { (src + i).read() }
        i += 1
    }
}

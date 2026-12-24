package mutsumi_core.component.trie

// 指针版 rank/select 原语：语义与 bitmap.cj 完全一致，数据直接来自 mmap 只读镜像。
// 所有指针访问都先做边界判定，畸形输入不会越界读。

import std.math.countOnes

func rank64View(bm: CPointer<UInt64>, bmWords: Int64, ranks: CPointer<Int32>,
    rankBlocks: Int64, i: Int64): Int64 {
    unsafe {
        if (i >= bmWords * 64) {
            var total: Int64 = 0
            var w: Int64 = 0
            while (w < bmWords) {
                total += countOnes((bm + w).read())
                w += 1
            }
            return total
        }
        if (i < 0 || bmWords <= 0) {
            return 0
        }
        let block = i >> 9
        var a: Int64 = 0
        if (block >= 0 && block < rankBlocks) {
            a = Int64((ranks + block).read())
        }
        var w = block << 3
        let targetWord = i >> 6
        while (w < targetWord) {
            if (w >= 0 && w < bmWords) {
                a += countOnes((bm + w).read())
            }
            w += 1
        }
        if (targetWord >= 0 && targetWord < bmWords) {
            let mask = (UInt64(1) << UInt64(i & 63)) - UInt64(1)
            a += countOnes((bm + targetWord).read() & mask)
        }
        return a
    }
}

func select32R64View(bm: CPointer<UInt64>, bmWords: Int64, selects: CPointer<Int32>,
    selectLen: Int64, i: Int64): Int64 {
    unsafe {
        if (i < 0 || bmWords <= 0) {
            return 0
        }
        let q = i >> 5
        if (q < 0 || q >= selectLen) {
            return 0
        }
        let pos = Int64((selects + q).read())
        if (pos < 0 || (pos >> 6) >= bmWords) {
            return 0
        }
        var remaining = i - q * 32
        var w = pos >> 6
        var off = pos & 63
        var word = (bm + w).read() >> UInt64(off)
        while (true) {
            let c = countOnes(word)
            if (remaining < c) {
                var ww = word
                var k: Int64 = 0
                while (k < remaining) {
                    ww &= ww - 1
                    k += 1
                }
                return (w << 6) + off + trailingZeros64(ww)
            }
            remaining -= c
            w += 1
            if (w < 0 || w >= bmWords) {
                return 0
            }
            off = 0
            word = (bm + w).read()
        }
    }
    return 0
}

package mutsumi_core.component.trie

// 对齐 openacid/low/bitmap 所需的 rank/select 原语子集
// （mihomo component/trie/domain_set.go 依赖的三个函数）。
// rank64: bm[0..i) 中 1 的个数（不含第 i 位）
// select32R64: 第 i 个（0-based）1 的位置
// bin 格式不落盘 ranks/selects（init() 重建），内部实现自由。

import std.math.countOnes

// 每 512 位（8 word）一个前缀和条目：ranks[j] = 前 j*512 位中 1 的个数
func indexRank64(bm: Array<UInt64>): Array<Int32> {
    let blocks = (bm.size + 7) / 8
    let ranks = Array<Int32>(blocks, repeat: 0)
    var sum: Int64 = 0
    for (b in 0..blocks) {
        ranks[b] = Int32(sum)
        var w = b * 8
        let end = if (w + 8 <= bm.size) { w + 8 } else { bm.size }
        while (w < end) {
            sum += countOnes(bm[w])
            w += 1
        }
    }
    return ranks
}

// bm[0..i) 中 1 的个数（不含第 i 位）
func rank64(bm: Array<UInt64>, ranks: Array<Int32>, i: Int64): Int64 {
    if (i >= bm.size * 64) {
        var total: Int64 = 0
        for (w in bm) {
            total += countOnes(w)
        }
        return total
    }
    var a = Int64(ranks[i >> 9])
    var w = (i >> 9) << 3
    while (w < (i >> 6)) {
        a += countOnes(bm[w])
        w += 1
    }
    a += countOnes(bm[i >> 6] & ((UInt64(1) << UInt64(i & 63)) - UInt64(1)))
    return a
}

// trailing zeros（x != 0；x == 0 返回 64）
func trailingZeros64(x: UInt64): Int64 {
    if (x == 0) {
        return 64
    }
    return countOnes(x ^ (x - 1)) - 1
}

// selects[j] = 第 (32*j) 个（0-based）1 的位置；ranks 同 indexRank64
func indexSelect32R64(bm: Array<UInt64>): (Array<Int32>, Array<Int32>) {
    let ranks = indexRank64(bm)
    var total: Int64 = 0
    for (w in bm) {
        total += countOnes(w)
    }
    let selLen = if (total == 0) { 1 } else { (total + 31) / 32 }
    let selects = Array<Int32>(selLen, repeat: 0)
    var ones: Int64 = 0
    for (wIdx in 0..bm.size) {
        var w = bm[wIdx]
        while (w != 0) {
            if (ones % 32 == 0) {
                selects[ones >> 5] = Int32((wIdx << 6) + trailingZeros64(w))
            }
            w &= w - 1
            ones += 1
        }
    }
    return (selects, ranks)
}

// 第 i 个（0-based）1 的位置
func select32R64(bm: Array<UInt64>, selects: Array<Int32>, i: Int64): Int64 {
    let q = i >> 5
    let pos = Int64(selects[q]) // 第 (32q) 个 1 的位置（锚点）
    var remaining = i - q * 32  // 自锚点起还需数过的 1 个数（0 = 锚点本身）
    var w = pos >> 6
    var off = pos & 63
    var word = bm[w] >> UInt64(off)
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
        off = 0
        word = bm[w]
    }
    return 0
}

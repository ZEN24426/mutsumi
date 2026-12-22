package mutsumi_core.component.sniffer

// 对照 mihomo component/sniffer/bitmap.go。
// 可增长位图：QUIC CRYPTO 流覆盖位追踪（addCryptoData 置位 / tryAssemble 查询）。
// Go 的 bits.Len 容量取整改为翻倍循环；^uint64(0) 即 UInt64.Max；
// bits.TrailingZeros64 以手写 trailingZeros64 实现。
// （Go 测试与实现同包，MiaoMeng verify 测试跨包，故公开供测试直查。）

// trailingZeros64：最低置位比特索引；0 返回 64（对齐 Go bits.TrailingZeros64）。
public func trailingZeros64(v: UInt64): Int64 {
    if (v == 0) {
        return 64
    }
    var n: Int64 = 0
    var x = v
    while ((x & 1) == 0) {
        x >>= 1
        n += 1
    }
    return n
}

// Bitmap：半开区间 [start, end) 上的置位与首查；零值可用（words 为空）。
public class Bitmap {
    public var words: Array<UInt64> = Array<UInt64>(0, repeat: 0)

    public init() {
    }

    // setRange：置位 [start, end) 全部比特；start<0 或 end<start 抛异常。
    public func setRange(start: Int64, end: Int64): Unit {
        if (start < 0 || end < start) {
            throw IllegalArgumentException("invalid bitmap range")
        }
        if (start == end) {
            return
        }

        let wordCount = (end - 1) / 64 + 1
        if (wordCount > words.size) {
            // Go: newWordCount = 1 << bits.Len(wordCount-1)（不小于 wordCount 的最小 2 的幂）
            var newWordCount: Int64 = 1
            while (newWordCount < wordCount) {
                newWordCount *= 2
            }
            let newWords = Array<UInt64>(newWordCount, repeat: 0)
            for (i in 0..words.size) {
                newWords[i] = words[i]
            }
            words = newWords
        }

        let firstWord = start / 64
        let lastWord = (end - 1) / 64
        let firstMask = UInt64.Max << UInt64(start % 64)
        var lastMask = UInt64.Max
        let endBit = end % 64
        if (endBit != 0) {
            lastMask = (UInt64(1) << UInt64(endBit)) - 1
        }
        if (firstWord == lastWord) {
            words[firstWord] |= firstMask & lastMask
            return
        }

        words[firstWord] |= firstMask
        for (i in firstWord + 1..lastWord) {
            words[i] = UInt64.Max
        }
        words[lastWord] |= lastMask
    }

    // firstUnset：[start, end) 内首个未置位比特；全置位返回 end。
    public func firstUnset(start: Int64, end: Int64): Int64 {
        if (start < 0 || end < start) {
            throw IllegalArgumentException("invalid bitmap range")
        }
        if (start == end) {
            return end
        }

        var wordIndex = start / 64
        if (wordIndex >= words.size) {
            return start
        }
        var word = words[wordIndex] | ((UInt64(1) << UInt64(start % 64)) - 1)
        while (true) {
            if (word != UInt64.Max) {
                let unset = wordIndex * 64 + trailingZeros64(word ^ UInt64.Max)
                if (unset < end) {
                    return unset
                }
                return end
            }

            wordIndex += 1
            if (wordIndex * 64 >= end) {
                return end
            }
            if (wordIndex >= words.size) {
                return wordIndex * 64
            }
            word = words[wordIndex]
        }
        throw IllegalStateException("unreachable")
    }
}

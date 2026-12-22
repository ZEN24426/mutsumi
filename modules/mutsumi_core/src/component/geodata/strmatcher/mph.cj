package mutsumi_core.component.geodata.strmatcher

// 对齐 mihomo component/geodata/strmatcher/mph_matcher.go：
// MphMatcherGroup = Rabin-Karp 滚动哈希 + 最小完美哈希表（full/domain）+
// AC 自动机（substr）+ regex 顺序匹配。
// 差异：Go strhashFallback/memhashFallback（unsafe 手写哈希）等价移植；
// Cangjie 整数 +/* 溢出抛异常，故以 addW/mulW（位拆分回绕）实现自然回绕语义
// （实测对拍 Python 一致）；hashkey 固定 [1,1,1,1]（上游该文件同值）。

import std.collection.{ArrayList, HashMap}

import mutsumi_base.common.utils.ToLower

// PrimeRK 为 Rabin-Karp 素数基。
public let PRIME_RK: UInt64 = 16777619

// addW 回绕加（mod 2^64）。
private func addW(a: UInt64, b: UInt64): UInt64 {
    let lo = (a & 0xFFFFFFFF) + (b & 0xFFFFFFFF)
    let hi = (a >> 32) + (b >> 32) + (lo >> 32)
    return ((hi & 0xFFFFFFFF) << 32) | (lo & 0xFFFFFFFF)
}

// mulW 回绕乘（mod 2^64，32 位半字拆分）。
private func mulW(a: UInt64, b: UInt64): UInt64 {
    let aL = a & 0xFFFFFFFF
    let aH = a >> 32
    let bL = b & 0xFFFFFFFF
    let bH = b >> 32
    let pLL = aL * bL
    let cross = ((aL * bH) & 0xFFFFFFFF) + ((aH * bL) & 0xFFFFFFFF)
    let hi = ((pLL >> 32) + (cross & 0xFFFFFFFF)) & 0xFFFFFFFF
    return (hi << 32) | (pLL & 0xFFFFFFFF)
}

private func rotl64(x: UInt64, n: Int64): UInt64 {
    return (x << UInt64(n)) | (x >> UInt64(64 - n))
}

// memhash 常量（对齐 memhashFallback m1~m4）。
private let M1: UInt64 = 0xea38ec9079f01541
private let M2: UInt64 = 0x2723a30d96da1399
private let M3: UInt64 = 0x83cf8eadf876d2d7
private let M4: UInt64 = 0xdbcfc27b643df693

private func readU32(b: Array<UInt8>, p: Int64): UInt32 {
    return UInt32(b[p]) | (UInt32(b[p + 1]) << 8) | (UInt32(b[p + 2]) << 16) | (UInt32(b[p + 3]) << 24)
}

private func readU64(b: Array<UInt8>, p: Int64): UInt64 {
    var v = UInt64(0)
    var i = 7
    while (i >= 0) {
        v = (v << 8) | UInt64(b[p + i])
        i -= 1
    }
    return v
}

// strhash 对齐 strhashFallback（seed 混入 memhashFallback）。
private func strhash(s: String, seed: UInt64): UInt64 {
    return memhash(s.toArray(), seed)
}

// memhash 对齐 memhashFallback（hashkey = [1,1,1,1]）。
private func memhash(b: Array<UInt8>, seed: UInt64): UInt64 {
    let s = UInt64(b.size)
    var h = addW(seed, s)
    if (s == 0) {
        // no-op
    } else if (s < 4) {
        h ^= UInt64(b[0])
        h ^= UInt64(b[Int64(s >> 1)]) << 8
        h ^= UInt64(b[Int64(s - 1)]) << 16
        h = mulW(rotl64(mulW(h, M1), 31), M2)
    } else if (s <= 8) {
        h ^= UInt64(readU32(b, 0))
        h ^= UInt64(readU32(b, Int64(s - 4))) << 32
        h = mulW(rotl64(mulW(h, M1), 31), M2)
    } else if (s <= 16) {
        h ^= readU64(b, 0)
        h = mulW(rotl64(mulW(h, M1), 31), M2)
        h ^= readU64(b, Int64(s - 8))
        h = mulW(rotl64(mulW(h, M1), 31), M2)
    } else if (s <= 32) {
        h ^= readU64(b, 0)
        h = mulW(rotl64(mulW(h, M1), 31), M2)
        h ^= readU64(b, 8)
        h = mulW(rotl64(mulW(h, M1), 31), M2)
        h ^= readU64(b, Int64(s - 16))
        h = mulW(rotl64(mulW(h, M1), 31), M2)
        h ^= readU64(b, Int64(s - 8))
        h = mulW(rotl64(mulW(h, M1), 31), M2)
    } else {
        var v1 = h
        var v2 = seed
        var v3 = seed
        var v4 = seed
        var p = Int64(0)
        var rem = s
        while (rem >= 32) {
            v1 ^= readU64(b, p)
            v1 = mulW(rotl64(mulW(v1, M1), 31), M2)
            v2 ^= readU64(b, p + 8)
            v2 = mulW(rotl64(mulW(v2, M2), 31), M3)
            v3 ^= readU64(b, p + 16)
            v3 = mulW(rotl64(mulW(v3, M3), 31), M4)
            v4 ^= readU64(b, p + 24)
            v4 = mulW(rotl64(mulW(v4, M4), 31), M1)
            p += 32
            rem -= 32
        }
        h = v1 ^ v2 ^ v3 ^ v4
        if (rem == 0) {
            // no-op
        } else if (rem < 4) {
            h ^= UInt64(b[p])
            h ^= UInt64(b[p + Int64(rem >> 1)]) << 8
            h ^= UInt64(b[p + Int64(rem - 1)]) << 16
            h = mulW(rotl64(mulW(h, M1), 31), M2)
        } else if (rem <= 8) {
            h ^= UInt64(readU32(b, p))
            h ^= UInt64(readU32(b, p + Int64(rem - 4))) << 32
            h = mulW(rotl64(mulW(h, M1), 31), M2)
        } else if (rem <= 16) {
            h ^= readU64(b, p)
            h = mulW(rotl64(mulW(h, M1), 31), M2)
            h ^= readU64(b, p + Int64(rem - 8))
            h = mulW(rotl64(mulW(h, M1), 31), M2)
        } else {
            h ^= readU64(b, p)
            h = mulW(rotl64(mulW(h, M1), 31), M2)
            h ^= readU64(b, p + 8)
            h = mulW(rotl64(mulW(h, M1), 31), M2)
            h ^= readU64(b, p + Int64(rem - 16))
            h = mulW(rotl64(mulW(h, M1), 31), M2)
            h ^= readU64(b, p + Int64(rem - 8))
            h = mulW(rotl64(mulW(h, M1), 31), M2)
        }
    }
    h ^= h >> 29
    h = mulW(h, M3)
    h ^= h >> 32
    return h
}

// RollingHash 对齐 RollingHash：倒序滚动哈希（uint32 截断）。
public func RollingHash(s: String): UInt32 {
    let b = s.toArray()
    var h = UInt32(0)
    var i = b.size - 1
    while (i >= 0) {
        h = UInt32((UInt64(h) * PRIME_RK + UInt64(b[i])) & 0xFFFFFFFF)
        i -= 1
    }
    return h
}

private func nextPow2(v: Int64): Int64 {
    if (v <= 1) {
        return 1
    }
    var n = Int64(1)
    while (n < v) {
        n = n << 1
    }
    return n
}

private class MatcherEntry {
    let m: Matcher
    let id: UInt32

    init(m: Matcher, id: UInt32) {
        this.m = m
        this.id = id
    }
}

private class IndexBucket {
    let n: Int64
    let vals: ArrayList<Int64>

    init(n: Int64, vals: ArrayList<Int64>) {
        this.n = n
        this.vals = vals
    }
}

// MphMatcherGroup 对齐 MphMatcherGroup。
public class MphMatcherGroup <: IndexMatcher {
    private var ac: Option<ACAutomaton> = None
    private let otherMatchers: ArrayList<MatcherEntry> = ArrayList<MatcherEntry>()
    private var rules: Array<String> = Array<String>(0, { _ => "" })
    private var level0: Array<UInt32> = Array<UInt32>(1, { _ => 0 })
    private var level0Mask: Int64 = 0
    private var level1: Array<UInt32> = Array<UInt32>(1, { _ => 0 })
    private var level1Mask: Int64 = 0
    private var count: UInt32 = 1
    private var ruleMap: HashMap<String, UInt32> = HashMap<String, UInt32>()

    public init() {}

    public func Count(): UInt32 {
        return count
    }

    // AddPattern 对齐 AddPattern。
    public func AddPattern(pattern: String, t: Type): Option<Exception> {
        match (t) {
            case Type.Substr =>
                match (ac) {
                    case None =>
                        ac = Some(ACAutomaton())
                    case _ =>
                        ()
                }
                ac.getOrThrow().Add(pattern, t)
            case Type.Full | Type.Domain =>
                addFullOrDomain(ToLower(pattern), t)
            case Type.Regex =>
                let (m, err) = New(Type.Regex, pattern)
                if (err.isSome()) {
                    return err
                }
                otherMatchers.add(MatcherEntry(m.getOrThrow(), count))
        }
        return None
    }

    private func addFullOrDomain(pattern: String, t: Type): Unit {
        let h = RollingHash(pattern)
        match (t) {
            case Type.Domain =>
                ruleMap.add("." + pattern, UInt32((UInt64(h) * PRIME_RK + UInt64(46)) & 0xFFFFFFFF))
            case _ =>
                ()
        }
        ruleMap.add(pattern, h)
    }

    // Build 对齐 Build：构造最小完美哈希表（大桶优先播种）。
    public func Build(): Unit {
        match (ac) {
            case Some(a) =>
                a.Build()
            case None =>
                ()
        }
        var keyLen = ruleMap.size
        if (keyLen == 0) {
            keyLen = 1
            ruleMap.add("empty___", RollingHash("empty___"))
        }
        level0 = Array<UInt32>(nextPow2(keyLen / 4), { _ => 0 })
        level0Mask = level0.size - 1
        level1 = Array<UInt32>(nextPow2(keyLen), { _ => 0 })
        level1Mask = level1.size - 1
        let sparseBuckets = Array<ArrayList<Int64>>(level0.size, { _ => ArrayList<Int64>() })
        rules = Array<String>(ruleMap.size, { _ => "" })
        var ruleIdx = Int64(0)
        for ((rule, hash) in ruleMap) {
            let n = Int64(hash) & level0Mask
            rules[ruleIdx] = rule
            sparseBuckets[n].add(ruleIdx)
            ruleIdx += 1
        }
        ruleMap = HashMap<String, UInt32>()
        // 桶按大小降序（对齐 sort.Sort(bySize)）。
        let buckets = ArrayList<IndexBucket>()
        for (n in 0..sparseBuckets.size) {
            if (sparseBuckets[n].size > 0) {
                buckets.add(IndexBucket(n, sparseBuckets[n]))
            }
        }
        let bucketsArr = buckets.toArray()
        var i = 0
        while (i < bucketsArr.size) { // 选择排序（数据量小）
            var maxJ = i
            var j = i + 1
            while (j < bucketsArr.size) {
                if (bucketsArr[j].vals.size > bucketsArr[maxJ].vals.size) {
                    maxJ = j
                }
                j += 1
            }
            let tmp = bucketsArr[i]
            bucketsArr[i] = bucketsArr[maxJ]
            bucketsArr[maxJ] = tmp
            i += 1
        }
        let occ = Array<Bool>(level1.size, { _ => false })
        let tmpOcc = ArrayList<Int64>()
        for (bucket in bucketsArr) {
            var seed = UInt64(0)
            while (true) {
                var findSeed = true
                tmpOcc.clear()
                for (ri in bucket.vals) {
                    // 哈希为 UInt64：先在 UInt64 域取掩码再转 Int64（直接 Int64() 转换超 Int64.Max 会抛 OverflowException）
                    let n = Int64(strhash(rules[ri], seed) & UInt64(level1Mask))
                    if (occ[n]) {
                        for (n2 in tmpOcc) {
                            occ[n2] = false
                        }
                        seed += 1
                        findSeed = false
                        break
                    }
                    occ[n] = true
                    tmpOcc.add(n)
                    level1[n] = UInt32(ri & 0xFFFFFFFF)
                }
                if (findSeed) {
                    level0[bucket.n] = UInt32(seed & 0xFFFFFFFF)
                    break
                }
            }
        }
    }

    // Lookup 对齐 Lookup：两级哈希定位 + 字符串等值确认。
    public func Lookup(h: UInt32, s: String): Bool {
        let i0 = Int64(h) & level0Mask
        let seed = UInt64(level0[i0])
        // 同 Build：先 UInt64 域取掩码再转 Int64
        let i1 = Int64(strhash(s, seed) & UInt64(level1Mask))
        let n = Int64(level1[i1])
        return s == rules[n]
    }

    // Match 对齐 IndexMatcher.Match：'.' 边界滚动哈希查表 → 全串 → AC → regex。
    public func Match(pattern: String): Array<UInt32> {
        let b = pattern.toArray()
        var hash = UInt32(0)
        var i = b.size - 1
        while (i >= 0) {
            hash = UInt32((UInt64(hash) * PRIME_RK + UInt64(b[i])) & 0xFFFFFFFF)
            if (b[i] == 46) { // '.'
                let start = i // 闭包捕获中转（不可捕获 var）
                if (Lookup(hash, String.fromUtf8(Array<UInt8>(b.size - start, { k => b[start + k]})))) {
                    return [UInt32(1)]
                }
            }
            i -= 1
        }
        if (Lookup(hash, pattern)) {
            return [UInt32(1)]
        }
        match (ac) {
            case Some(a) =>
                if (a.Match(pattern)) {
                    return [UInt32(1)]
                }
            case None =>
                ()
        }
        for (e in otherMatchers) {
            if (e.m.Match(pattern)) {
                return [e.id]
            }
        }
        return Array<UInt32>(0, { _ => 0 })
    }
}

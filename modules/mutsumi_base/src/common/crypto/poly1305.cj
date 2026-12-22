package mutsumi_base.common.crypto

/// Poly1305 一次性 MAC（RFC 8439 §2.5，donna 26-bit limbs）。
/// tag = poly1305Sum(key[0:32], msg)，key = r(16B) || s(16B)。
public func poly1305Sum(key: Array<Byte>, msg: Array<Byte>): Array<Byte> {
    if (key.size != 32) {
        throw IllegalArgumentException("poly1305: bad key length")
    }
    // r clamp（26-bit limbs，小端）
    let r0 = UInt64(le32(key, 0)) & 0x3ffffff
    let r1 = (UInt64(le32(key, 3)) >> 2) & 0x3ffff03
    let r2 = (UInt64(le32(key, 6)) >> 4) & 0x3ffc0ff
    let r3 = (UInt64(le32(key, 9)) >> 6) & 0x3f03fff
    let r4 = (UInt64(le32(key, 12)) >> 8) & 0x00fffff
    // s
    let s0 = UInt64(le32(key, 16))
    let s1 = UInt64(le32(key, 20))
    let s2 = UInt64(le32(key, 24))
    let s3 = UInt64(le32(key, 28))
    // 累加器
    var h0: UInt64 = 0
    var h1: UInt64 = 0
    var h2: UInt64 = 0
    var h3: UInt64 = 0
    var h4: UInt64 = 0
    // 预计算 r*5
    let s1v = r1 * 5
    let s2v = r2 * 5
    let s3v = r3 * 5
    let s4v = r4 * 5
    let block = Array<Byte>(16, repeat: 0)
    var off = 0
    while (off < msg.size) {
        let rem = msg.size - off
        let full = rem >= 16
        let take = if (full) { 16 } else { rem }
        for (i in 0..16) {
            block[i] = 0
        }
        for (i in 0..take) {
            block[i] = msg[off + i]
        }
        let hibit: UInt64 = if (full) { 1 << 24 } else { 0 }
        if (!full) {
            block[take] = 1  // 2^(8*take) 标记
        }
        let t0 = UInt64(le32(block, 0))
        let t1 = UInt64(le32(block, 4))
        let t2 = UInt64(le32(block, 8))
        let t3 = UInt64(le32(block, 12))
        // h += block
        h0 += t0 & 0x3ffffff
        h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff
        h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff
        h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff
        h4 += ((t3 >> 8) & 0x3ffffff) | hibit
        off += take
        // h *= r（donna 展开，模 2^130-5 归约）
        let m0 = h0 * r0 + h1 * s4v + h2 * s3v + h3 * s2v + h4 * s1v
        let m1 = h0 * r1 + h1 * r0 + h2 * s4v + h3 * s3v + h4 * s2v
        let m2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4v + h4 * s3v
        let m3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4v
        let m4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0
        var c: UInt64
        h0 = m0 & 0x3ffffff
        c = m0 >> 26
        h1 = (m1 + c) & 0x3ffffff
        c = (m1 + c) >> 26
        h2 = (m2 + c) & 0x3ffffff
        c = (m2 + c) >> 26
        h3 = (m3 + c) & 0x3ffffff
        c = (m3 + c) >> 26
        h4 = (m4 + c) & 0x3ffffff
        c = (m4 + c) >> 26
        h0 += c * 5
        c = h0 >> 26
        h0 &= 0x3ffffff
        h1 += c
    }
    // finalize：完全归约 mod 2^130-5
    var c = h1 >> 26
    h1 &= 0x3ffffff
    h2 += c
    c = h2 >> 26
    h2 &= 0x3ffffff
    h3 += c
    c = h3 >> 26
    h3 &= 0x3ffffff
    h4 += c
    c = h4 >> 26
    h4 &= 0x3ffffff
    h0 += c * 5
    c = h0 >> 26
    h0 &= 0x3ffffff
    h1 += c
    // h + 5 与 2^130 比较，选 h 或 h-p
    var g0 = h0 + 5
    c = g0 >> 26
    g0 &= 0x3ffffff
    var g1 = h1 + c
    c = g1 >> 26
    g1 &= 0x3ffffff
    var g2 = h2 + c
    c = g2 >> 26
    g2 &= 0x3ffffff
    var g3 = h3 + c
    c = g3 >> 26
    g3 &= 0x3ffffff
    let g4 = h4 + c  // 比较 g4 与 2^26：g4 >= 2^26 表示 h >= p
    if ((g4 >> 26) != 0) {
        h0 = g0
        h1 = g1
        h2 = g2
        h3 = g3
    }
    // h += s（mod 2^128），小端输出
    let out = Array<Byte>(16, repeat: 0)
    let f0 = (h0 | (h1 << 26)) & 0xffffffff
    let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff
    let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff
    let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff
    let w0 = f0 + s0
    let w1 = f1 + s1 + (w0 >> 32)
    let w2 = f2 + s2 + (w1 >> 32)
    let w3 = f3 + s3 + (w2 >> 32)
    putLE32(out, 0, UInt32(w0 & 0xffffffff))
    putLE32(out, 4, UInt32(w1 & 0xffffffff))
    putLE32(out, 8, UInt32(w2 & 0xffffffff))
    putLE32(out, 12, UInt32(w3 & 0xffffffff))
    return out
}

private func le32(b: Array<Byte>, off: Int64): UInt32 {
    return UInt32(b[off]) | (UInt32(b[off + 1]) << 8) | (UInt32(b[off + 2]) << 16) | (UInt32(b[off + 3]) << 24)
}

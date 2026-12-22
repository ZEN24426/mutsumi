package mutsumi_base.common.crypto

import std.collection.ArrayList

// BLAKE2b（RFC 7693，无密钥单次摘要）与 Argon2 所需变长输出 H'。
// 参考 golang.org/x/crypto/blake2b 的 Generic 实现（本机 OpenSSL 4.1 无 ARGON2ID/KDF）。

let blake2bIV: Array<UInt64> = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
]

let blake2bSigma: Array<Array<Int64>> = [
    [0, 2, 4, 6, 1, 3, 5, 7, 8, 10, 12, 14, 9, 11, 13, 15],
    [14, 4, 9, 13, 10, 8, 15, 6, 1, 0, 11, 5, 12, 2, 7, 3],
    [11, 12, 5, 15, 8, 0, 2, 13, 10, 3, 7, 9, 14, 6, 1, 4],
    [7, 3, 13, 11, 9, 1, 12, 14, 2, 5, 4, 15, 6, 10, 0, 8],
    [9, 5, 2, 10, 0, 7, 4, 15, 14, 11, 6, 3, 1, 12, 8, 13],
    [2, 6, 0, 8, 12, 10, 11, 3, 4, 7, 15, 1, 13, 5, 14, 9],
    [12, 1, 14, 4, 5, 15, 13, 10, 0, 6, 9, 8, 7, 3, 2, 11],
    [13, 7, 12, 3, 11, 14, 1, 9, 5, 15, 8, 2, 0, 4, 6, 10],
    [6, 14, 11, 0, 15, 9, 3, 8, 12, 13, 1, 10, 2, 7, 4, 5],
    [10, 8, 7, 1, 2, 4, 6, 5, 15, 9, 3, 13, 11, 14, 12, 0],
    [0, 2, 4, 6, 1, 3, 5, 7, 8, 10, 12, 14, 9, 11, 13, 15],
    [14, 4, 9, 13, 10, 8, 15, 6, 1, 0, 11, 5, 12, 2, 7, 3]
]

func rotr64(x: UInt64, n: Int64): UInt64 {
    return (x >> UInt64(n)) | (x << UInt64(64 - n))
}

func leU64(b: Array<Byte>, off: Int64): UInt64 {
    var v: UInt64 = 0
    for (i in 0..8) {
        v |= UInt64(b[off + i]) << UInt64(8 * i)
    }
    return v
}

func putLeU64(b: Array<Byte>, off: Int64, v: UInt64): Unit {
    for (i in 0..8) {
        b[off + i] = UInt8((v >> UInt64(8 * i)) & 0xff)
    }
}

// blake2bG：BLAKE2b G 混合函数。
@OverflowWrapping
func blake2bG(v: Array<UInt64>, a: Int64, b: Int64, c: Int64, d: Int64,
    x: UInt64, y: UInt64): Unit {
    v[a] = v[a] + v[b] + x
    v[d] = rotr64(v[d] ^ v[a], 32)
    v[c] = v[c] + v[d]
    v[b] = rotr64(v[b] ^ v[c], 24)
    v[a] = v[a] + v[b] + y
    v[d] = rotr64(v[d] ^ v[a], 16)
    v[c] = v[c] + v[d]
    v[b] = rotr64(v[b] ^ v[c], 63)
}

func blake2bCompress(h: Array<UInt64>, block: Array<Byte>, t0: UInt64, t1: UInt64,
    last: Bool): Unit {
    let m = Array<UInt64>(16, repeat: 0)
    for (i in 0..16) {
        m[i] = leU64(block, i * 8)
    }
    let v = Array<UInt64>(16, repeat: 0)
    for (i in 0..8) {
        v[i] = h[i]
        v[i + 8] = blake2bIV[i]
    }
    v[12] ^= t0
    v[13] ^= t1
    if (last) {
        v[14] ^= 0xFFFFFFFFFFFFFFFF
    }
    for (r in 0..12) {
        let s = blake2bSigma[r]
        // 注：sigma 表为 Go blake2b_generic 的转置布局：
        // 每个 G 的两条消息 = s[列], s[列+4]/s[列+8]（非标准连续取对）
        blake2bG(v, 0, 4, 8, 12, m[s[0]], m[s[4]])
        blake2bG(v, 1, 5, 9, 13, m[s[1]], m[s[5]])
        blake2bG(v, 2, 6, 10, 14, m[s[2]], m[s[6]])
        blake2bG(v, 3, 7, 11, 15, m[s[3]], m[s[7]])
        blake2bG(v, 0, 5, 10, 15, m[s[8]], m[s[12]])
        blake2bG(v, 1, 6, 11, 12, m[s[9]], m[s[13]])
        blake2bG(v, 2, 7, 8, 13, m[s[10]], m[s[14]])
        blake2bG(v, 3, 4, 9, 14, m[s[11]], m[s[15]])
    }
    for (i in 0..8) {
        h[i] ^= v[i] ^ v[i + 8]
    }
}

// blake2b：单次 BLAKE2b（无密钥），outLen 1..64。
public func blake2b(data: Array<Byte>, outLen: Int64): Array<Byte> {
    if (outLen < 1 || outLen > 64) {
        throw IllegalArgumentException("blake2b: invalid hash size")
    }
    let h = Array<UInt64>(8, repeat: 0)
    for (i in 0..8) {
        h[i] = blake2bIV[i]
    }
    h[0] ^= UInt64(0x01010000) ^ UInt64(outLen)
    var off: Int64 = 0
    var total: UInt64 = 0
    while (data.size - off > 128) {
        total += 128
        blake2bCompress(h, data[off..(off + 128)], total, 0, false)
        off += 128
    }
    let rem = data.size - off
    let last = Array<Byte>(128, repeat: 0)
    last[0..rem] = data[off..data.size]
    total += UInt64(rem)
    blake2bCompress(h, last, total, 0, true)
    let out = Array<Byte>(outLen, repeat: 0)
    var i: Int64 = 0
    while (i < outLen) {
        let w = h[i / 8]
        var j: Int64 = 0
        while (j < 8 && i + j < outLen) {
            out[i + j] = UInt8((w >> UInt64(8 * j)) & 0xff)
            j += 1
        }
        i += 8
    }
    return out
}

// le32：小端 4 字节。
func le32(v: Int64): Array<Byte> {
    let b = Array<Byte>(4, repeat: 0)
    let u = UInt32(v)
    for (i in 0..4) {
        b[i] = UInt8((u >> UInt32(8 * i)) & 0xff)
    }
    return b
}

// blake2bLong：Argon2 H'（任意长度输出，RFC 9106 §3.3）。
public func blake2bLong(input: Array<Byte>, outLen: Int64): Array<Byte> {
    let prefix = le32(outLen)
    if (outLen <= 64) {
        let data = Array<Byte>(prefix.size + input.size, repeat: 0)
        data[0..4] = prefix[0..4]
        data[4..data.size] = input[0..input.size]
        return blake2b(data, outLen)
    }
    let data = Array<Byte>(prefix.size + input.size, repeat: 0)
    data[0..4] = prefix[0..4]
    data[4..data.size] = input[0..input.size]
    var v = blake2b(data, 64)
    let out = ArrayList<Byte>()
    for (i in 0..32) {
        out.add(v[i])
    }
    var produced: Int64 = 32
    while (outLen - produced > 64) {
        v = blake2b(v, 64)
        for (i in 0..32) {
            out.add(v[i])
        }
        produced += 32
    }
    let finalLen = outLen - produced
    let final = blake2b(v, finalLen)
    for (i in 0..final.size) {
        out.add(final[i])
    }
    return out.toArray()
}
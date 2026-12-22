package mutsumi_base.common.crypto

import std.crypto.digest.Digest

/// SHA-256 / SHA-224 摘要实现（FIPS 180-4）。
/// std.crypto.digest 仅接口无实现，参照 mutsumi_base.common.sha1 风格手写。
public open class SHA256 <: Digest {
    static let k: Array<UInt32> = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]

    protected var state: Array<UInt32>
    protected var buffer: Array<Byte>
    protected var bufLen: Int64
    protected var totalLen: UInt64
    protected let digestLen: Int64
    protected let initVec: Array<UInt32>

    public init() {
        digestLen = 32
        initVec = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]
        state = SHA256.copyVec(initVec)
        buffer = Array<Byte>(64, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    protected init(len!: Int64, iv!: Array<UInt32>) {
        digestLen = len
        initVec = iv
        state = SHA256.copyVec(iv)
        buffer = Array<Byte>(64, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    private static func copyVec(v: Array<UInt32>): Array<UInt32> {
        let out = Array<UInt32>(v.size, repeat: 0)
        for (i in 0..v.size) {
            out[i] = v[i]
        }
        return out
    }

    public prop size: Int64 {
        get() {
            digestLen
        }
    }

    public prop blockSize: Int64 {
        get() {
            64
        }
    }

    public open prop algorithm: String {
        get() {
            "SHA256"
        }
    }

    public func write(data: Array<Byte>): Unit {
        var offset = 0
        if (bufLen > 0) {
            let need = 64 - bufLen
            var take = data.size
            if (take > need) {
                take = need
            }
            for (i in 0..take) {
                buffer[bufLen + i] = data[i]
            }
            bufLen += take
            offset = take
            if (bufLen < 64) {
                totalLen += UInt64(data.size)
                return
            }
            process(buffer, 0, state)
            bufLen = 0
        }
        while (offset + 64 <= data.size) {
            process(data, offset, state)
            offset += 64
        }
        if (offset < data.size) {
            for (i in offset..data.size) {
                buffer[bufLen + i - offset] = data[i]
            }
            bufLen = data.size - offset
        }
        totalLen += UInt64(data.size)
    }

    public func finish(): Array<Byte> {
        let bitLen = totalLen * 8
        let tail = Array<Byte>(128, repeat: 0)
        for (i in 0..bufLen) {
            tail[i] = buffer[i]
        }
        tail[bufLen] = 0x80
        var pos = bufLen + 1
        while (pos % 64 != 56) {
            pos += 1
        }
        // SHA-2 长度字段为大端
        for (i in 0..8) {
            tail[pos + i] = UInt8((bitLen >> UInt64(56 - i * 8)) & 0xff)
        }
        pos += 8
        let st = Array<UInt32>(8, repeat: 0)
        for (i in 0..8) {
            st[i] = state[i]
        }
        var off = 0
        while (off < pos) {
            process(tail, off, st)
            off += 64
        }
        let out = Array<Byte>(digestLen, repeat: 0)
        let words = if (digestLen == 32) { 8 } else { 7 }
        for (i in 0..words) {
            out[i * 4] = UInt8(st[i] >> 24)
            out[i * 4 + 1] = UInt8((st[i] >> 16) & 0xff)
            out[i * 4 + 2] = UInt8((st[i] >> 8) & 0xff)
            out[i * 4 + 3] = UInt8(st[i] & 0xff)
        }
        return out
    }

    public func finish(to!: Array<Byte>): Unit {
        let d = finish()
        for (i in 0..d.size) {
            to[i] = d[i]
        }
    }

    public func reset(): Unit {
        state = copyVec(initVec)
        buffer = Array<Byte>(64, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    private func rotr(x: UInt32, n: UInt32): UInt32 {
        (x >> n) | (x << UInt32(32 - Int64(n)))
    }

    private func process(block: Array<Byte>, from: Int64, st: Array<UInt32>): Unit {
        let w = Array<UInt32>(64, repeat: 0)
        for (i in 0..16) {
            let j = from + i * 4
            w[i] = (UInt32(block[j]) << 24) | (UInt32(block[j + 1]) << 16) | (UInt32(block[j + 2]) << 8) | UInt32(block[j + 3])
        }
        for (i in 16..64) {
            let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w[i] = add32(add32(add32(w[i - 16], s0), w[i - 7]), s1)
        }
        var a = st[0]
        var b = st[1]
        var c = st[2]
        var d = st[3]
        var e = st[4]
        var f = st[5]
        var g = st[6]
        var h = st[7]
        for (i in 0..64) {
            let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            let ch = (e & f) ^ ((e ^ 0xffffffff) & g)
            let t1 = add32(add32(add32(add32(h, s1), ch), SHA256.k[i]), w[i])
            let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = add32(s0, maj)
            h = g
            g = f
            f = e
            e = add32(d, t1)
            d = c
            c = b
            b = a
            a = add32(t1, t2)
        }
        st[0] = add32(st[0], a)
        st[1] = add32(st[1], b)
        st[2] = add32(st[2], c)
        st[3] = add32(st[3], d)
        st[4] = add32(st[4], e)
        st[5] = add32(st[5], f)
        st[6] = add32(st[6], g)
        st[7] = add32(st[7], h)
    }

    private static func add32(a: UInt32, b: UInt32): UInt32 {
        return UInt32((UInt64(a) + UInt64(b)) & 0xffffffff)
    }
}

/// SHA-224（FIPS 180-4）：SHA-256 截断变体，输出 28 字节。
public class SHA224 <: SHA256 {
    static let iv224: Array<UInt32> = [
        0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
        0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4
    ]

    public init() {
        super(len: 28, iv: SHA224.iv224)
    }

    public prop algorithm: String {
        get() {
            "SHA224"
        }
    }
}

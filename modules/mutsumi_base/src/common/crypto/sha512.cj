package mutsumi_base.common.crypto

import std.crypto.digest.Digest

/// SHA-512 / SHA-384 摘要实现（FIPS 180-4 §5.3.6/§5.3.8，128 字节块、80 轮、64 位字）。
/// TLS 1.3 的 SHA-384 密码套件与 REALITY 的 HMAC-SHA512 认证均依赖本文件。
public open class SHA512 <: Digest {
    static let k: Array<UInt64> = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
    ]

    static let iv512: Array<UInt64> = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
    ]

    static let iv384: Array<UInt64> = [
        0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
        0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4
    ]

    static let iv256: Array<UInt64> = [
        0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
        0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2
    ]

    static let iv224: Array<UInt64> = [
        0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82, 0x679dd514582f9fcf,
        0x0f6d2b697bd44da8, 0x77e36f7304c48942, 0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1
    ]

    protected var state: Array<UInt64>
    protected var buffer: Array<Byte>
    protected var bufLen: Int64
    protected var totalLen: UInt64
    protected let digestLen: Int64
    protected let initVec: Array<UInt64>

    public init() {
        digestLen = 64
        initVec = SHA512.iv512
        state = SHA512.copyVec(initVec)
        buffer = Array<Byte>(128, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    protected init(len!: Int64, iv!: Array<UInt64>) {
        digestLen = len
        initVec = iv
        state = SHA512.copyVec(iv)
        buffer = Array<Byte>(128, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    private static func copyVec(v: Array<UInt64>): Array<UInt64> {
        let out = Array<UInt64>(v.size, repeat: 0)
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
            128
        }
    }

    public open prop algorithm: String {
        get() {
            "SHA512"
        }
    }

    public func write(data: Array<Byte>): Unit {
        var offset = 0
        if (bufLen > 0) {
            let need = 128 - bufLen
            var take = data.size
            if (take > need) {
                take = need
            }
            for (i in 0..take) {
                buffer[bufLen + i] = data[i]
            }
            bufLen += take
            offset = take
            if (bufLen < 128) {
                totalLen += UInt64(data.size)
                return
            }
            process(buffer, 0, state)
            bufLen = 0
        }
        while (offset + 128 <= data.size) {
            process(data, offset, state)
            offset += 128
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
        // 长度域是 128 位大端，占尾块 112..127；本实现按 UInt64 跟踪字节数，
        // 高 64 位恒为 0（等价于 Go crypto/sha512 的 lenLo/lenHi）。
        let bitLen = totalLen * 8
        let tail = Array<Byte>(256, repeat: 0)
        for (i in 0..bufLen) {
            tail[i] = buffer[i]
        }
        tail[bufLen] = 0x80
        var pos = bufLen + 1
        while (pos % 128 != 112) {
            pos += 1
        }
        for (i in 0..8) {
            tail[pos + 8 + i] = UInt8((bitLen >> UInt64(56 - i * 8)) & 0xff)
        }
        pos += 16
        let st = Array<UInt64>(8, repeat: 0)
        for (i in 0..8) {
            st[i] = state[i]
        }
        var off = 0
        while (off < pos) {
            process(tail, off, st)
            off += 128
        }
        let out = Array<Byte>(digestLen, repeat: 0)
        // 逐字节取字：SHA-512/224 截断到 28 字节 = 3.5 个字，按字循环会丢最后半字。
        for (i in 0..digestLen) {
            out[i] = UInt8((st[i / 8] >> UInt64(56 - (i % 8) * 8)) & 0xff)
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
        state = SHA512.copyVec(initVec)
        buffer = Array<Byte>(128, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    private func process(block: Array<Byte>, from: Int64, st: Array<UInt64>): Unit {
        let w = Array<UInt64>(80, repeat: 0)
        for (i in 0..16) {
            let j = from + i * 8
            var v: UInt64 = 0
            for (b in 0..8) {
                v = (v << UInt64(8)) | UInt64(block[j + b])
            }
            w[i] = v
        }
        for (i in 16..80) {
            let x = w[i - 15]
            let y = w[i - 2]
            let s0 = rotr64(x, 1) ^ rotr64(x, 8) ^ (x >> UInt64(7))
            let s1 = rotr64(y, 19) ^ rotr64(y, 61) ^ (y >> UInt64(6))
            w[i] = add64(add64(add64(w[i - 16], s0), w[i - 7]), s1)
        }
        var a = st[0]
        var b = st[1]
        var c = st[2]
        var d = st[3]
        var e = st[4]
        var f = st[5]
        var g = st[6]
        var h = st[7]
        let all: UInt64 = 0xffffffffffffffff
        for (i in 0..80) {
            let s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)
            let ch = (e & f) ^ ((e ^ all) & g)
            let t1 = add64(add64(add64(add64(h, s1), ch), SHA512.k[i]), w[i])
            let s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = add64(s0, maj)
            h = g
            g = f
            f = e
            e = add64(d, t1)
            d = c
            c = b
            b = a
            a = add64(t1, t2)
        }
        st[0] = add64(st[0], a)
        st[1] = add64(st[1], b)
        st[2] = add64(st[2], c)
        st[3] = add64(st[3], d)
        st[4] = add64(st[4], e)
        st[5] = add64(st[5], f)
        st[6] = add64(st[6], g)
        st[7] = add64(st[7], h)
    }

    // 64 位环绕加法：Cangjie 的 UInt64 '+' 溢出会抛 OverflowException（实测），
    // 而 SHA-512 的轮函数与字扩展按模 2^64 运算，故必须拆成 32 位半字手动进位。
    private func add64(a: UInt64, b: UInt64): UInt64 {
        let al = a & 0xffffffff
        let bl = b & 0xffffffff
        let lo = al + bl
        let ah = a >> UInt64(32)
        let bh = b >> UInt64(32)
        let hi = (ah + bh + (lo >> UInt64(32))) & 0xffffffff
        return (hi << UInt64(32)) | (lo & 0xffffffff)
    }
}

/// SHA-384（FIPS 180-4）：SHA-512 截断变体，输出 48 字节。
public class SHA384 <: SHA512 {
    public init() {
        super(len: 48, iv: SHA512.iv384)
    }

    public override prop algorithm: String {
        get() {
            "SHA384"
        }
    }
}

/// SHA-512/256（FIPS 180-4）：截断变体，输出 32 字节。
public class SHA512_256 <: SHA512 {
    public init() {
        super(len: 32, iv: SHA512.iv256)
    }

    public override prop algorithm: String {
        get() {
            "SHA512-256"
        }
    }
}

/// SHA-512/224（FIPS 180-4）：截断变体，输出 28 字节。
public class SHA512_224 <: SHA512 {
    public init() {
        super(len: 28, iv: SHA512.iv224)
    }

    public override prop algorithm: String {
        get() {
            "SHA512-224"
        }
    }
}

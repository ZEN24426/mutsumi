package mutsumi_base.common.md5

import std.crypto.digest.Digest

public class MD5 <: Digest {
    private static let k: Array<UInt32> = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    ]
    private static let s: Array<UInt32> = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    ]

    private var state: Array<UInt32>
    private var buffer: Array<Byte>
    private var bufLen: Int64
    private var totalLen: UInt64

    public init() {
        state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
        buffer = Array<Byte>(64, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    public prop size: Int64 {
        get() {
            16
        }
    }

    public prop blockSize: Int64 {
        get() {
            64
        }
    }

    public prop algorithm: String {
        get() {
            "MD5"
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
        for (i in 0..8) {
            tail[pos + i] = UInt8((bitLen >> UInt64(i * 8)) & 0xff)
        }
        pos += 8
        let st = copyState()
        var off = 0
        while (off < pos) {
            process(tail, off, st)
            off += 64
        }
        let out = Array<Byte>(16, repeat: 0)
        for (i in 0..4) {
            out[i * 4] = UInt8(st[i] & 0xff)
            out[i * 4 + 1] = UInt8((st[i] >> 8) & 0xff)
            out[i * 4 + 2] = UInt8((st[i] >> 16) & 0xff)
            out[i * 4 + 3] = UInt8((st[i] >> 24) & 0xff)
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
        state[0] = 0x67452301
        state[1] = 0xefcdab89
        state[2] = 0x98badcfe
        state[3] = 0x10325476
        buffer = Array<Byte>(64, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    private func copyState(): Array<UInt32> {
        let st = Array<UInt32>(4, repeat: 0)
        for (i in 0..4) {
            st[i] = state[i]
        }
        return st
    }

    private func process(block: Array<Byte>, from: Int64, st: Array<UInt32>): Unit {
        let m = Array<UInt32>(16, repeat: 0)
        for (i in 0..16) {
            let j = from + i * 4
            m[i] = UInt32(block[j]) | (UInt32(block[j + 1]) << 8) | (UInt32(block[j + 2]) << 16) |
                (UInt32(block[j + 3]) << 24)
        }
        var a = st[0]
        var b = st[1]
        var c = st[2]
        var d = st[3]
        for (i in 0..16) {
            let f = add32(add32(a, f1(b, c, d)), add32(MD5.k[i], m[i]))
            a = d
            d = c
            c = b
            b = add32(b, rotl32(f, MD5.s[i]))
        }
        for (i in 0..16) {
            let idx = (5 * i + 1) % 16
            let f = add32(add32(a, f2(b, c, d)), add32(MD5.k[16 + i], m[idx]))
            a = d
            d = c
            c = b
            b = add32(b, rotl32(f, MD5.s[16 + i]))
        }
        for (i in 0..16) {
            let idx = (3 * i + 5) % 16
            let f = add32(add32(a, f3(b, c, d)), add32(MD5.k[32 + i], m[idx]))
            a = d
            d = c
            c = b
            b = add32(b, rotl32(f, MD5.s[32 + i]))
        }
        for (i in 0..16) {
            let idx = (7 * i) % 16
            let f = add32(add32(a, f4(b, c, d)), add32(MD5.k[48 + i], m[idx]))
            a = d
            d = c
            c = b
            b = add32(b, rotl32(f, MD5.s[48 + i]))
        }
        st[0] = add32(st[0], a)
        st[1] = add32(st[1], b)
        st[2] = add32(st[2], c)
        st[3] = add32(st[3], d)
    }

    private static func f1(x: UInt32, y: UInt32, z: UInt32): UInt32 {
        return (x & y) | ((x ^ 0xffffffff) & z)
    }

    private static func f2(x: UInt32, y: UInt32, z: UInt32): UInt32 {
        return (z & x) | ((z ^ 0xffffffff) & y)
    }

    private static func f3(x: UInt32, y: UInt32, z: UInt32): UInt32 {
        return x ^ y ^ z
    }

    private static func f4(x: UInt32, y: UInt32, z: UInt32): UInt32 {
        return y ^ (x | (z ^ 0xffffffff))
    }

    private static func add32(a: UInt32, b: UInt32): UInt32 {
        return UInt32((UInt64(a) + UInt64(b)) & 0xffffffff)
    }

    private static func rotl32(x: UInt32, n: UInt32): UInt32 {
        return (x << n) | (x >> (UInt32(32) - n))
    }
}

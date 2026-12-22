package mutsumi_base.common.sha1

import std.crypto.digest.Digest

/// SHA-1 摘要实现（FIPS 180-4）。
/// Cangjie 标准库 std.crypto.digest 仅提供 Digest 接口，不含具体算法，故参照 mutsumi_base.common.md5 手写。
public class SHA1 <: Digest {
    private var state: Array<UInt32>
    private var buffer: Array<Byte>
    private var bufLen: Int64
    private var totalLen: UInt64

    public init() {
        state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
        buffer = Array<Byte>(64, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    public prop size: Int64 {
        get() {
            20
        }
    }

    public prop blockSize: Int64 {
        get() {
            64
        }
    }

    public prop algorithm: String {
        get() {
            "SHA1"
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
        // SHA-1 长度字段为大端（与 MD5 的小端不同）
        for (i in 0..8) {
            tail[pos + i] = UInt8((bitLen >> UInt64(56 - i * 8)) & 0xff)
        }
        pos += 8
        let st = copyState()
        var off = 0
        while (off < pos) {
            process(tail, off, st)
            off += 64
        }
        let out = Array<Byte>(20, repeat: 0)
        for (i in 0..5) {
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
        state[0] = 0x67452301
        state[1] = 0xefcdab89
        state[2] = 0x98badcfe
        state[3] = 0x10325476
        state[4] = 0xc3d2e1f0
        buffer = Array<Byte>(64, repeat: 0)
        bufLen = 0
        totalLen = 0
    }

    private func copyState(): Array<UInt32> {
        let st = Array<UInt32>(5, repeat: 0)
        for (i in 0..5) {
            st[i] = state[i]
        }
        return st
    }

    private func process(block: Array<Byte>, from: Int64, st: Array<UInt32>): Unit {
        let w = Array<UInt32>(80, repeat: 0)
        for (i in 0..16) {
            let j = from + i * 4
            w[i] = (UInt32(block[j]) << 24) | (UInt32(block[j + 1]) << 16) |
                (UInt32(block[j + 2]) << 8) | UInt32(block[j + 3])
        }
        for (t in 16..80) {
            w[t] = rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1)
        }
        var a = st[0]
        var b = st[1]
        var c = st[2]
        var d = st[3]
        var e = st[4]
        for (t in 0..80) {
            let f: UInt32
            let k: UInt32
            if (t < 20) {
                f = (b & c) | ((b ^ 0xffffffff) & d)
                k = 0x5a827999
            } else if (t < 40) {
                f = b ^ c ^ d
                k = 0x6ed9eba1
            } else if (t < 60) {
                f = (b & c) | (b & d) | (c & d)
                k = 0x8f1bbcdc
            } else {
                f = b ^ c ^ d
                k = 0xca62c1d6
            }
            let temp = add32(add32(add32(add32(rotl32(a, 5), f), e), k), w[t])
            e = d
            d = c
            c = rotl32(b, 30)
            b = a
            a = temp
        }
        st[0] = add32(st[0], a)
        st[1] = add32(st[1], b)
        st[2] = add32(st[2], c)
        st[3] = add32(st[3], d)
        st[4] = add32(st[4], e)
    }

    private static func add32(a: UInt32, b: UInt32): UInt32 {
        return UInt32((UInt64(a) + UInt64(b)) & 0xffffffff)
    }

    private static func rotl32(x: UInt32, n: UInt32): UInt32 {
        return (x << n) | (x >> (UInt32(32) - n))
    }
}

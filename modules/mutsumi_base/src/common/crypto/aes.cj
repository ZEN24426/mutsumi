package mutsumi_base.common.crypto

/// AES 分组密码（FIPS 197）——加密 + 解密方向。
/// 加密：FIPS 197 §5.1；解密：§5.3 等价解密轮（逆 S 盒/逆行移位/逆列混淆）。
/// 对齐 Go crypto/aes 的 cipher.Block 子集：BlockSize/Encrypt/Decrypt。
public class AES {
    static let sbox: Array<Byte> = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
    ]

    static let rcon: Array<Byte> = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

    // 逆 S 盒（FIPS 197 图 14）
    static let invSbox: Array<Byte> = [
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
    ]

    private let roundKeys: Array<UInt32>  // 4*(nr+1) 个 32 位字（列主序）
    private let rounds: Int64
    private let keyCopy: Array<Byte>     // EVP-AES-GCM 快路径复用

    public init(key: Array<Byte>) {
        if (key.size != 16 && key.size != 24 && key.size != 32) {
            throw IllegalArgumentException("crypto/aes: invalid key size ${key.size}")
        }
        keyCopy = copyBytes(key)
        rounds = Int64(key.size) / 4 + 6  // 10/12/14
        let nk = Int64(key.size) / 4
        let total = 4 * (rounds + 1)
        roundKeys = Array<UInt32>(total, repeat: 0)
        // 密钥扩展（FIPS 197 §5.2）
        for (i in 0..nk) {
            roundKeys[i] = (UInt32(key[4 * i]) << 24) | (UInt32(key[4 * i + 1]) << 16) | (UInt32(key[4 * i + 2]) << 8) | UInt32(key[4 * i + 3])
        }
        for (i in nk..total) {
            var t = roundKeys[i - 1]
            if (i % nk == 0) {
                t = subWord(rotWord(t)) ^ (UInt32(AES.rcon[i / nk - 1]) << 24)
            } else if (nk > 6 && i % nk == 4) {
                t = subWord(t)
            }
            roundKeys[i] = roundKeys[i - Int64(nk)] ^ t
        }
    }

    public prop blockSize: Int64 {
        get() {
            16
        }
    }

    // keyMaterial：供同包 EVP-AES-GCM 快路径取原始密钥（内部使用）。
    func keyMaterial(): Array<Byte> {
        return keyCopy
    }

    /// 加密单个 16 字节块（FIPS 197 §5.1，朴素实现）。
    public func encryptBlock(src: Array<Byte>, dst: Array<Byte>): Unit {
        if (src.size < 16 || dst.size < 16) {
            throw IllegalArgumentException("crypto/aes: input not full block")
        }
        var s = Array<UInt32>(4, repeat: 0)
        for (i in 0..4) {
            s[i] = (UInt32(src[4 * i]) << 24) | (UInt32(src[4 * i + 1]) << 16) | (UInt32(src[4 * i + 2]) << 8) | UInt32(src[4 * i + 3])
        }
        addRoundKey(s, 0)
        for (r in 1..rounds) {
            subBytes(s)
            shiftRows(s)
            mixColumns(s)
            addRoundKey(s, r)
        }
        subBytes(s)
        shiftRows(s)
        addRoundKey(s, rounds)
        for (i in 0..4) {
            let w = s[i]
            dst[4 * i] = UInt8(w >> 24)
            dst[4 * i + 1] = UInt8((w >> 16) & 0xff)
            dst[4 * i + 2] = UInt8((w >> 8) & 0xff)
            dst[4 * i + 3] = UInt8(w & 0xff)
        }
    }

    /// 解密单个 16 字节块（FIPS 197 §5.3 等价解密轮）。
    public func decryptBlock(src: Array<Byte>, dst: Array<Byte>): Unit {
        if (src.size < 16 || dst.size < 16) {
            throw IllegalArgumentException("crypto/aes: input not full block")
        }
        var s = Array<UInt32>(4, repeat: 0)
        for (i in 0..4) {
            s[i] = (UInt32(src[4 * i]) << 24) | (UInt32(src[4 * i + 1]) << 16) | (UInt32(src[4 * i + 2]) << 8) | UInt32(src[4 * i + 3])
        }
        addRoundKey(s, rounds)
        var r = rounds - 1
        while (r >= 1) {
            invShiftRows(s)
            invSubBytes(s)
            addRoundKey(s, r)
            invMixColumns(s)
            r -= 1
        }
        invShiftRows(s)
        invSubBytes(s)
        addRoundKey(s, 0)
        for (i in 0..4) {
            let w = s[i]
            dst[4 * i] = UInt8(w >> 24)
            dst[4 * i + 1] = UInt8((w >> 16) & 0xff)
            dst[4 * i + 2] = UInt8((w >> 8) & 0xff)
            dst[4 * i + 3] = UInt8(w & 0xff)
        }
    }

    private func invShiftRows(s: Array<UInt32>): Unit {
        // 行 r 右移 r 字节（与 shiftRows 对称），无临时数组
        let a = s[0]
        let b = s[1]
        let c = s[2]
        let d = s[3]
        let a0 = (a >> 24) & 0xff
        let a1 = (a >> 16) & 0xff
        let a2 = (a >> 8) & 0xff
        let a3 = a & 0xff
        let b0 = (b >> 24) & 0xff
        let b1 = (b >> 16) & 0xff
        let b2 = (b >> 8) & 0xff
        let b3 = b & 0xff
        let c0 = (c >> 24) & 0xff
        let c1 = (c >> 16) & 0xff
        let c2 = (c >> 8) & 0xff
        let c3 = c & 0xff
        let d0 = (d >> 24) & 0xff
        let d1 = (d >> 16) & 0xff
        let d2 = (d >> 8) & 0xff
        let d3 = d & 0xff
        s[0] = (a0 << 24) | (d1 << 16) | (c2 << 8) | b3
        s[1] = (b0 << 24) | (a1 << 16) | (d2 << 8) | c3
        s[2] = (c0 << 24) | (b1 << 16) | (a2 << 8) | d3
        s[3] = (d0 << 24) | (c1 << 16) | (b2 << 8) | a3
    }

    private func invSubBytes(s: Array<UInt32>): Unit {
        for (i in 0..4) {
            let w = s[i]
            let b0 = AES.invSbox[Int64((w >> 24) & 0xff)]
            let b1 = AES.invSbox[Int64((w >> 16) & 0xff)]
            let b2 = AES.invSbox[Int64((w >> 8) & 0xff)]
            let b3 = AES.invSbox[Int64(w & 0xff)]
            s[i] = (UInt32(b0) << 24) | (UInt32(b1) << 16) | (UInt32(b2) << 8) | UInt32(b3)
        }
    }

    private func invMixColumns(s: Array<UInt32>): Unit {
        for (i in 0..4) {
            let w = s[i]
            let a = UInt8(w >> 24)
            let b = UInt8((w >> 16) & 0xff)
            let c = UInt8((w >> 8) & 0xff)
            let d = UInt8(w & 0xff)
            let na = gmul(a, 14) ^ gmul(b, 11) ^ gmul(c, 13) ^ gmul(d, 9)
            let nb = gmul(a, 9) ^ gmul(b, 14) ^ gmul(c, 11) ^ gmul(d, 13)
            let nc = gmul(a, 13) ^ gmul(b, 9) ^ gmul(c, 14) ^ gmul(d, 11)
            let nd = gmul(a, 11) ^ gmul(b, 13) ^ gmul(c, 9) ^ gmul(d, 14)
            s[i] = (UInt32(na) << 24) | (UInt32(nb) << 16) | (UInt32(nc) << 8) | UInt32(nd)
        }
    }

    // GF(2^8) 乘法（AES 多项式 x^8+x^4+x^3+x+1 = 0x1b）。
    private func gmul(x: Byte, y: Byte): Byte {
        var a = UInt32(x)
        var b = UInt32(y)
        var p: UInt32 = 0
        for (_ in 0..8) {
            if ((b & 1) != 0) {
                p = p ^ a
            }
            let hi = a & 0x80
            a = a << 1
            if (hi != 0) {
                a = a ^ 0x1b
            }
            b = b >> 1
        }
        return UInt8(p & 0xff)
    }

    private func addRoundKey(s: Array<UInt32>, round: Int64): Unit {
        for (i in 0..4) {
            s[i] ^= roundKeys[round * 4 + i]
        }
    }

    private func subBytes(s: Array<UInt32>): Unit {
        for (i in 0..4) {
            s[i] = subWord(s[i])
        }
    }

    private func shiftRows(s: Array<UInt32>): Unit {
        // 状态按列存储为 32 位字，避免每块分配临时数组
        let a = s[0]
        let b = s[1]
        let c = s[2]
        let d = s[3]
        let a0 = (a >> 24) & 0xff
        let a1 = (a >> 16) & 0xff
        let a2 = (a >> 8) & 0xff
        let a3 = a & 0xff
        let b0 = (b >> 24) & 0xff
        let b1 = (b >> 16) & 0xff
        let b2 = (b >> 8) & 0xff
        let b3 = b & 0xff
        let c0 = (c >> 24) & 0xff
        let c1 = (c >> 16) & 0xff
        let c2 = (c >> 8) & 0xff
        let c3 = c & 0xff
        let d0 = (d >> 24) & 0xff
        let d1 = (d >> 16) & 0xff
        let d2 = (d >> 8) & 0xff
        let d3 = d & 0xff
        // 行 r 左移 r 字节
        s[0] = (a0 << 24) | (b1 << 16) | (c2 << 8) | d3
        s[1] = (b0 << 24) | (c1 << 16) | (d2 << 8) | a3
        s[2] = (c0 << 24) | (d1 << 16) | (a2 << 8) | b3
        s[3] = (d0 << 24) | (a1 << 16) | (b2 << 8) | c3
    }

    private func mixColumns(s: Array<UInt32>): Unit {
        for (i in 0..4) {
            let w = s[i]
            let a = UInt8(w >> 24)
            let b = UInt8((w >> 16) & 0xff)
            let c = UInt8((w >> 8) & 0xff)
            let d = UInt8(w & 0xff)
            let na = xtime(a) ^ xtime(b) ^ b ^ c ^ d
            let nb = a ^ xtime(b) ^ xtime(c) ^ c ^ d
            let nc = a ^ b ^ xtime(c) ^ xtime(d) ^ d
            let nd = xtime(a) ^ a ^ b ^ c ^ xtime(d)
            s[i] = (UInt32(na) << 24) | (UInt32(nb) << 16) | (UInt32(nc) << 8) | UInt32(nd)
        }
    }

    private func xtime(x: Byte): Byte {
        let v = UInt32(x)
        let r = (v << 1) ^ (((v >> 7) & 1) * 0x1b)
        return UInt8(r & 0xff)
    }

    private func subWord(w: UInt32): UInt32 {
        (UInt32(AES.sbox[Int64((w >> 24) & 0xff)]) << 24) |
            (UInt32(AES.sbox[Int64((w >> 16) & 0xff)]) << 16) |
            (UInt32(AES.sbox[Int64((w >> 8) & 0xff)]) << 8) |
            UInt32(AES.sbox[Int64(w & 0xff)])
    }

    private func rotWord(w: UInt32): UInt32 {
        (w << 8) | (w >> 24)
    }
}

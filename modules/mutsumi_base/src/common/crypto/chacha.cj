package mutsumi_base.common.crypto

/// ChaCha20 流密码（RFC 8439）。
/// shadowsocks chacha20-ietf 与 ChaCha20-Poly1305 AEAD 内核用。
public class ChaCha20 <: Stream {
    private let key: Array<UInt32>  // 8 字
    private let nonce: Array<UInt32>  // 3 字
    private var counter: UInt32
    private var ks: Array<Byte>
    private var used: Int64

    public init(key: Array<Byte>, nonce: Array<Byte>, counter!: UInt32 = 0) {
        if (key.size != 32) {
            throw IllegalArgumentException("chacha20: invalid key size")
        }
        if (nonce.size != 12) {
            throw IllegalArgumentException("chacha20: invalid nonce size")
        }
        this.key = leWords(key, 0, 8)
        this.nonce = leWords(nonce, 0, 3)
        this.counter = counter
        ks = Array<Byte>(64, repeat: 0)
        used = 64
    }

    public func XORKeyStream(dst: Array<Byte>, src: Array<Byte>): Unit {
        if (dst.size < src.size) {
            throw IllegalArgumentException("chacha20: dst too small")
        }
        for (i in 0..src.size) {
            if (used == 64) {
                chachaBlock()
                counterInc()
                used = 0
            }
            dst[i] = src[i] ^ ks[used]
            used += 1
        }
    }

    private func counterInc(): Unit {
        // 计数器 mod 2^32 回绕
        let v = UInt64(counter) + 1
        counter = UInt32(v & 0xffffffff)
    }

    /// 生成 64 字节 keystream 块（RFC 8439 §2.3）。
    private func chachaBlock(): Unit {
        var state = Array<UInt32>(16, repeat: 0)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for (i in 0..8) {
            state[4 + i] = key[i]
        }
        state[12] = counter
        for (i in 0..3) {
            state[13 + i] = nonce[i]
        }
        let x = Array<UInt32>(16, repeat: 0)
        for (i in 0..16) {
            x[i] = state[i]
        }
        // 10 个 double round
        for (i in 0..10) {
            ChaCha20.qrStatic(x, 0, 4, 8, 12)
            ChaCha20.qrStatic(x, 1, 5, 9, 13)
            ChaCha20.qrStatic(x, 2, 6, 10, 14)
            ChaCha20.qrStatic(x, 3, 7, 11, 15)
            ChaCha20.qrStatic(x, 0, 5, 10, 15)
            ChaCha20.qrStatic(x, 1, 6, 11, 12)
            ChaCha20.qrStatic(x, 2, 7, 8, 13)
            ChaCha20.qrStatic(x, 3, 4, 9, 14)
        }
        for (i in 0..16) {
            let w = ChaCha20.add32s(x[i], state[i])
            ks[i * 4] = UInt8(w & 0xff)
            ks[i * 4 + 1] = UInt8((w >> 8) & 0xff)
            ks[i * 4 + 2] = UInt8((w >> 16) & 0xff)
            ks[i * 4 + 3] = UInt8((w >> 24) & 0xff)
        }
    }

    /// HChaCha20（XChaCha20 的子密钥派生，draft-irtf-cfrg-xchacha §2.2）：
    /// 20 轮无最终相加，输出 state[0..4) || state[12..16)。
    public static func hChaCha20(key: Array<Byte>, nonce: Array<Byte>): Array<Byte> {
        if (key.size != 32) {
            throw IllegalArgumentException("hchacha20: invalid key size")
        }
        if (nonce.size != 16) {
            throw IllegalArgumentException("hchacha20: invalid nonce size")
        }
        var state = Array<UInt32>(16, repeat: 0)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        let kw = leWords(key, 0, 8)
        for (i in 0..8) {
            state[4 + i] = kw[i]
        }
        let nw = leWords(nonce, 0, 4)
        for (i in 0..4) {
            state[12 + i] = nw[i]
        }
        for (i in 0..10) {
            qrStatic(state, 0, 4, 8, 12)
            qrStatic(state, 1, 5, 9, 13)
            qrStatic(state, 2, 6, 10, 14)
            qrStatic(state, 3, 7, 11, 15)
            qrStatic(state, 0, 5, 10, 15)
            qrStatic(state, 1, 6, 11, 12)
            qrStatic(state, 2, 7, 8, 13)
            qrStatic(state, 3, 4, 9, 14)
        }
        let out = Array<Byte>(32, repeat: 0)
        for (i in 0..4) {
            putLE32(out, i * 4, state[i])
            putLE32(out, 16 + i * 4, state[12 + i])
        }
        return out
    }

    private static func qrStatic(x: Array<UInt32>, a: Int64, b: Int64, c: Int64, d: Int64): Unit {
        x[a] = add32s(x[a], x[b])
        x[d] = rotl32s(x[d] ^ x[a], 16)
        x[c] = add32s(x[c], x[d])
        x[b] = rotl32s(x[b] ^ x[c], 12)
        x[a] = add32s(x[a], x[b])
        x[d] = rotl32s(x[d] ^ x[a], 8)
        x[c] = add32s(x[c], x[d])
        x[b] = rotl32s(x[b] ^ x[c], 7)
    }

    private static func add32s(a: UInt32, b: UInt32): UInt32 {
        return UInt32((UInt64(a) + UInt64(b)) & 0xffffffff)
    }

    private static func rotl32s(x: UInt32, n: UInt32): UInt32 {
        return ((x << n) | (x >> UInt32(32 - Int64(n))))
    }
}

/// 小端读 n 个 32 位字。
func leWords(b: Array<Byte>, off: Int64, n: Int64): Array<UInt32> {
    let out = Array<UInt32>(n, repeat: 0)
    for (i in 0..n) {
        let o = off + i * 4
        out[i] = UInt32(b[o]) | (UInt32(b[o + 1]) << 8) | (UInt32(b[o + 2]) << 16) | (UInt32(b[o + 3]) << 24)
    }
    return out
}

/// 小端写 32 位字。
func putLE32(b: Array<Byte>, off: Int64, v: UInt32): Unit {
    b[off] = UInt8(v & 0xff)
    b[off + 1] = UInt8((v >> 8) & 0xff)
    b[off + 2] = UInt8((v >> 16) & 0xff)
    b[off + 3] = UInt8((v >> 24) & 0xff)
}

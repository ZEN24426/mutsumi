package mutsumi_base.common.crypto

/// GCM（NIST SP 800-38D，对齐 Go crypto/cipher.NewGCM）。
/// 仅支持 12 字节 nonce（vmess/shadowsocks 全部用 12）；其余长度抛异常。
public class GCM <: AEAD {
    private let block: AES
    private let h: Array<Byte>  // H = E(K, 0^128)
    private let keyMat: Array<Byte>
    private let useEvp: Bool    // OpenSSL EVP-AES-GCM 快路径（AES-NI）

    public init(block: AES) {
        this.block = block
        h = Array<Byte>(16, repeat: 0)
        block.encryptBlock(this.h, this.h)
        keyMat = block.keyMaterial()
        useEvp = (keyMat.size == 16 || keyMat.size == 32) && evpAvailable()
    }

    public func NonceSize(): Int64 {
        return 12
    }

    public func Overhead(): Int64 {
        return 16
    }

    public func Seal(nonce: Array<Byte>, plaintext: Array<Byte>, additional: Array<Byte>): Array<Byte> {
        checkNonce(nonce)
        if (useEvp) {
            return evpGCMSeal(keyMat, nonce, plaintext, additional)
        }
        let j0 = Array<Byte>(16, repeat: 0)
        for (i in 0..12) {
            j0[i] = nonce[i]
        }
        j0[15] = 1
        // C = GCTR(inc32(J0), P)——CTR 起点是 J0 加一，不是 J0 本身
        let ctr = CTR(block, inc32(j0))
        let ct = Array<Byte>(plaintext.size, repeat: 0)
        ctr.XORKeyStream(ct, plaintext)
        // S = GHASH_H(A || pad || C || pad || len(A) || len(C))
        let s = ghash(additional, ct)
        // T = E(K, J0) XOR S
        let ej0 = Array<Byte>(16, repeat: 0)
        block.encryptBlock(j0, ej0)
        let out = Array<Byte>(ct.size + 16, repeat: 0)
        for (i in 0..ct.size) {
            out[i] = ct[i]
        }
        for (i in 0..16) {
            out[ct.size + i] = s[i] ^ ej0[i]
        }
        return out
    }

    // SealInto：把 ciphertext||tag 直接写入 out[outOff..]，避免中间分配（vmess AeadWriter 用）。
    // 前置条件：out.size >= outOff + ptLen + Overhead()。
    public func SealInto(nonce: Array<Byte>, plaintext: Array<Byte>, ptOff: Int64, ptLen: Int64,
        additional: Array<Byte>, out: Array<Byte>, outOff: Int64): Unit {
        checkNonce(nonce)
        if (useEvp) {
            evpGCMSealInto(keyMat, nonce, plaintext, ptOff, ptLen, additional, out, outOff)
            return
        }
        let pt = plaintext[ptOff..(ptOff + ptLen)]
        let sealed = Seal(nonce, pt, additional)
        out[outOff..(outOff + sealed.size)] = sealed[0..sealed.size]
    }

    public func Open(nonce: Array<Byte>, ciphertext: Array<Byte>, additional: Array<Byte>): (Array<Byte>, Option<Exception>) {
        checkNonce(nonce)
        if (useEvp) {
            return evpGCMOpen(keyMat, nonce, ciphertext, additional)
        }
        if (ciphertext.size < 16) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("crypto/cipher: message authentication failed")))
        }
        let ctLen = ciphertext.size - 16
        let tag = Array<Byte>(16, repeat: 0)
        for (i in 0..16) {
            tag[i] = ciphertext[ctLen + i]
        }
        let ct = Array<Byte>(ctLen, repeat: 0)
        for (i in 0..ctLen) {
            ct[i] = ciphertext[i]
        }
        let j0 = Array<Byte>(16, repeat: 0)
        for (i in 0..12) {
            j0[i] = nonce[i]
        }
        j0[15] = 1
        let s = ghash(additional, ct)
        let ej0 = Array<Byte>(16, repeat: 0)
        block.encryptBlock(j0, ej0)
        let expect = Array<Byte>(16, repeat: 0)
        for (i in 0..16) {
            expect[i] = s[i] ^ ej0[i]
        }
        if (constantTimeCompare(expect, tag) != 1) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("crypto/cipher: message authentication failed")))
        }
        let ctr = CTR(block, inc32(j0))
        let pt = Array<Byte>(ctLen, repeat: 0)
        ctr.XORKeyStream(pt, ct)
        return (pt, None)
    }

    private func checkNonce(nonce: Array<Byte>): Unit {
        if (nonce.size != 12) {
            throw IllegalArgumentException("crypto/cipher: incorrect nonce length given to GCM (only 12 supported)")
        }
    }

    /// J0 尾部 4 字节大端 +1（SP 800-38D inc32）。
    private func inc32(buf: Array<Byte>): Array<Byte> {
        let out = copyBytes(buf)
        var i = 15
        while (i >= 12) {
            out[i] = UInt8((UInt32(out[i]) + 1) & 0xff)
            if (out[i] != 0) {
                break
            }
            i -= 1
        }
        return out
    }

    /// S = GHASH_H(aad, ct)：按 SP 800-38D §7.1 步骤 5。
    private func ghash(aad: Array<Byte>, ct: Array<Byte>): Array<Byte> {
        let y = Array<Byte>(16, repeat: 0)
        hashBlocks(y, aad)
        hashBlocks(y, ct)
        let lenBlock = Array<Byte>(16, repeat: 0)
        putBE64(lenBlock, 0, UInt64(aad.size) * 8)
        putBE64(lenBlock, 8, UInt64(ct.size) * 8)
        hashBlocks(y, lenBlock)
        return y
    }

    /// y = GHASH 累积：对 data 按 16 字节块（末块零填充）逐块 y = (y ^ x) * H。
    private func hashBlocks(y: Array<Byte>, data: Array<Byte>): Unit {
        var off = 0
        let rem = data.size % 16
        let full = data.size / 16
        for (i in 0..full) {
            xor16(y, data, off)
            mul(y, h)
            off += 16
        }
        if (rem != 0) {
            let last = Array<Byte>(16, repeat: 0)
            for (i in 0..rem) {
                last[i] = data[off + i]
            }
            xor16(y, last, 0)
            mul(y, h)
        }
    }

    private func xor16(y: Array<Byte>, x: Array<Byte>, from: Int64): Unit {
        for (i in 0..16) {
            y[i] ^= x[from + i]
        }
    }

    private func putBE64(buf: Array<Byte>, off: Int64, v: UInt64): Unit {
        for (i in 0..8) {
            buf[off + i] = UInt8((v >> UInt64(56 - i * 8)) & 0xff)
        }
    }

    /// GF(2^128) 乘法（GCM bit-reflected 表示，对齐 NIST SP 800-38D Algorithm 1 / Go crypto/cipher mul）：
    /// y = y * x（in-place），x 视为不可变。
    /// 以两个 UInt64 表示 128 位，避免逐位 16 字节内层循环与临时数组分配。
    private func mul(y: Array<Byte>, x: Array<Byte>): Unit {
        var yh = readBE64(y, 0)
        var yl = readBE64(y, 8)
        var vh = readBE64(x, 0)
        var vl = readBE64(x, 8)
        var zh: UInt64 = 0
        var zl: UInt64 = 0
        for (_ in 0..128) {
            // y 的当前 MSB
            if (((yh >> 63) & 1) != 0) {
                zh ^= vh
                zl ^= vl
            }
            // y <<= 1
            yh = (yh << 1) | (yl >> 63)
            yl = yl << 1
            // v >>= 1（移出位参与 R 约简）
            let lsb = vl & 1
            vl = (vl >> 1) | (vh << 63)
            vh = vh >> 1
            if (lsb != 0) {
                vh ^= 0xe100000000000000
            }
        }
        writeBE64(y, 0, zh)
        writeBE64(y, 8, zl)
    }

    private func readBE64(buf: Array<Byte>, off: Int64): UInt64 {
        var v: UInt64 = 0
        for (i in 0..8) {
            v = (v << 8) | UInt64(buf[off + i])
        }
        return v
    }

    private func writeBE64(buf: Array<Byte>, off: Int64, v: UInt64): Unit {
        for (i in 0..8) {
            buf[off + i] = UInt8((v >> UInt64(56 - i * 8)) & 0xff)
        }
    }
}

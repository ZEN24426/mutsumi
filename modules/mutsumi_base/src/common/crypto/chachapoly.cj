package mutsumi_base.common.crypto

/// ChaCha20-Poly1305 AEAD（RFC 8439 §2.8，对齐 Go golang.org/x/crypto/chacha20poly1305.New）。
public class ChaCha20Poly1305 <: AEAD {
    private let key: Array<Byte>

    public init(key: Array<Byte>) {
        if (key.size != 32) {
            throw IllegalArgumentException("chacha20poly1305: bad key length")
        }
        this.key = copyBytes(key)
    }

    public func NonceSize(): Int64 {
        return 12
    }

    public func Overhead(): Int64 {
        return 16
    }

    public func Seal(nonce: Array<Byte>, plaintext: Array<Byte>, additional: Array<Byte>): Array<Byte> {
        checkNonce(nonce, 12)
        let (ct, tag) = aeadSeal(key, nonce, plaintext, additional)
        let out = Array<Byte>(ct.size + 16, repeat: 0)
        for (i in 0..ct.size) {
            out[i] = ct[i]
        }
        for (i in 0..16) {
            out[ct.size + i] = tag[i]
        }
        return out
    }

    public func Open(nonce: Array<Byte>, ciphertext: Array<Byte>, additional: Array<Byte>): (Array<Byte>, Option<Exception>) {
        checkNonce(nonce, 12)
        if (ciphertext.size < 16) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("chacha20poly1305: message authentication failed")))
        }
        let ctLen = ciphertext.size - 16
        let ct = Array<Byte>(ctLen, repeat: 0)
        for (i in 0..ctLen) {
            ct[i] = ciphertext[i]
        }
        let tag = Array<Byte>(16, repeat: 0)
        for (i in 0..16) {
            tag[i] = ciphertext[ctLen + i]
        }
        let polyKey = poly1305KeyGen(key, nonce)
        let expect = poly1305Sum(polyKey, macData(additional, ct))
        if (constantTimeCompare(expect, tag) != 1) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("chacha20poly1305: message authentication failed")))
        }
        let c = ChaCha20(key, nonce, counter: 1)
        let pt = Array<Byte>(ctLen, repeat: 0)
        c.XORKeyStream(pt, ct)
        return (pt, None)
    }

    /// XChaCha20-Poly1305（draft-irtf-cfrg-xchacha，24 字节 nonce）。
    public static func newXAEAD(key: Array<Byte>): XChaCha20Poly1305 {
        return XChaCha20Poly1305(key)
    }
}

/// XChaCha20-Poly1305 AEAD（24 字节 nonce；HChaCha20 派生子密钥后走 ChaCha20-Poly1305）。
/// 对齐 Go chacha20poly1305.NewX。
public class XChaCha20Poly1305 <: AEAD {
    private let key: Array<Byte>

    public init(key: Array<Byte>) {
        if (key.size != 32) {
            throw IllegalArgumentException("xchacha20poly1305: bad key length")
        }
        this.key = copyBytes(key)
    }

    public func NonceSize(): Int64 {
        return 24
    }

    public func Overhead(): Int64 {
        return 16
    }

    public func Seal(nonce: Array<Byte>, plaintext: Array<Byte>, additional: Array<Byte>): Array<Byte> {
        if (nonce.size != 24) {
            throw IllegalArgumentException("xchacha20poly1305: bad nonce length")
        }
        let (subKey, subNonce) = derive(nonce)
        let (ct, tag) = aeadSeal(subKey, subNonce, plaintext, additional)
        let out = Array<Byte>(ct.size + 16, repeat: 0)
        for (i in 0..ct.size) {
            out[i] = ct[i]
        }
        for (i in 0..16) {
            out[ct.size + i] = tag[i]
        }
        return out
    }

    public func Open(nonce: Array<Byte>, ciphertext: Array<Byte>, additional: Array<Byte>): (Array<Byte>, Option<Exception>) {
        if (nonce.size != 24) {
            throw IllegalArgumentException("xchacha20poly1305: bad nonce length")
        }
        if (ciphertext.size < 16) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("xchacha20poly1305: message authentication failed")))
        }
        let (subKey, subNonce) = derive(nonce)
        let inner = ChaCha20Poly1305(subKey)
        return inner.Open(subNonce, ciphertext, additional)
    }

    private func derive(nonce: Array<Byte>): (Array<Byte>, Array<Byte>) {
        let subKey = ChaCha20.hChaCha20(key, copyOf(nonce, 0, 16))
        // draft-irtf-cfrg-xchacha：前 4 字节为未用 counter 空间（Go x/crypto 同）
        let subNonce = Array<Byte>(12, repeat: 0)
        for (i in 0..8) {
            subNonce[4 + i] = nonce[16 + i]
        }
        return (subKey, subNonce)
    }
}

func checkNonce(nonce: Array<Byte>, want: Int64): Unit {
    if (nonce.size != want) {
        throw IllegalArgumentException("chacha20poly1305: bad nonce length passed to Open/Seal")
    }
}

/// RFC 8439 §2.8：polyKey = ChaCha20 block0 前 32 字节；ct = block1 起；tag over (aad, ct)。
func aeadSeal(key: Array<Byte>, nonce: Array<Byte>, plaintext: Array<Byte>, additional: Array<Byte>): (Array<Byte>, Array<Byte>) {
    let polyKey = poly1305KeyGen(key, nonce)
    let c = ChaCha20(key, nonce, counter: 1)
    let ct = Array<Byte>(plaintext.size, repeat: 0)
    c.XORKeyStream(ct, plaintext)
    let tag = poly1305Sum(polyKey, macData(additional, ct))
    return (ct, tag)
}

func poly1305KeyGen(key: Array<Byte>, nonce: Array<Byte>): Array<Byte> {
    let c0 = ChaCha20(key, nonce, counter: 0)
    let ks0 = Array<Byte>(32, repeat: 0)
    c0.XORKeyStream(ks0, Array<Byte>(32, repeat: 0))
    return ks0
}

/// MAC 输入布局：aad || pad16 || ct || pad16 || le64(aadLen) || le64(ctLen)。
func macData(aad: Array<Byte>, ct: Array<Byte>): Array<Byte> {
    let aadPad = (16 - aad.size % 16) % 16
    let ctPad = (16 - ct.size % 16) % 16
    let total = aad.size + aadPad + ct.size + ctPad + 16
    let out = Array<Byte>(total, repeat: 0)
    var off = 0
    for (i in 0..aad.size) {
        out[off + i] = aad[i]
    }
    off += aad.size + aadPad
    for (i in 0..ct.size) {
        out[off + i] = ct[i]
    }
    off += ct.size + ctPad
    for (i in 0..8) {
        out[off + i] = UInt8((UInt64(aad.size) >> UInt64(i * 8)) & 0xff)
    }
    for (i in 0..8) {
        out[off + 8 + i] = UInt8((UInt64(ct.size) >> UInt64(i * 8)) & 0xff)
    }
    return out
}

func copyOf(src: Array<Byte>, off: Int64, n: Int64): Array<Byte> {
    let out = Array<Byte>(n, repeat: 0)
    for (i in 0..n) {
        out[i] = src[off + i]
    }
    return out
}

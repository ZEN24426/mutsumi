package mutsumi_base.common.crypto

/// AEAD 接口（对齐 Go crypto/cipher.AEAD 语义，元组异常契约）。
/// Seal 返回 ciphertext||tag；Open 校验 tag，失败返回异常。
public interface AEAD {
    public func NonceSize(): Int64

    public func Overhead(): Int64

    /// 返回 ciphertext||tag。
    public func Seal(nonce: Array<Byte>, plaintext: Array<Byte>, additional: Array<Byte>): Array<Byte>

    /// 认证失败返回 (空数组, Some(异常))；成功返回 (明文, None)。
    public func Open(nonce: Array<Byte>, ciphertext: Array<Byte>, additional: Array<Byte>): (Array<Byte>, Option<Exception>)
}

/// 流密码接口（对齐 Go crypto/cipher.Stream）。
/// dst 与 src 可为同一数组（原地加密安全）。
public interface Stream {
    public func XORKeyStream(dst: Array<Byte>, src: Array<Byte>): Unit
}

/// 常数时间字节比较（对齐 Go crypto/subtle.ConstantTimeCompare 语义，1 相等 0 不等）。
public func constantTimeCompare(x: Array<Byte>, y: Array<Byte>): Int64 {
    if (x.size != y.size) {
        return 0
    }
    var v: Byte = 0
    for (i in 0..x.size) {
        v |= x[i] ^ y[i]
    }
    if (v == 0) {
        return 1
    }
    return 0
}

/// dst[i] ^= src[i]（原地异或工具）。
public func xorBytes(dst: Array<Byte>, src: Array<Byte>): Unit {
    let n = if (dst.size < src.size) { dst.size } else { src.size }
    for (i in 0..n) {
        dst[i] ^= src[i]
    }
}

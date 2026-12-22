package mutsumi_base.common.crypto

import std.crypto.digest.Digest
import mutsumi_base.common.md5.MD5
import mutsumi_base.common.sha1.SHA1

/// HKDF（RFC 5869）：Extract + Expand。
public class HKDF {}

/// RFC 5869 2.2 步：HKDF-Extract(salt, ikm) = HMAC-Hash(salt, ikm)。
/// salt 为空时用 hashSize 个零字节（RFC 允许）。
public func hkdfExtract(hash: Digest, salt: Array<Byte>, ikm: Array<Byte>): Array<Byte> {
    var s = salt
    if (s.size == 0) {
        s = Array<Byte>(hash.size, repeat: 0)
    }
    let m = HMAC(hash, s)
    m.write(ikm)
    return m.sum()
}

/// RFC 5869 2.3 步：HKDF-Expand(prk, info, length)。
/// length 上限 255 * hashSize。
public func hkdfExpand(hash: Digest, prk: Array<Byte>, info: Array<Byte>, length: Int64): Array<Byte> {
    if (length <= 0) {
        return Array<Byte>(0, repeat: 0)
    }
    if (length > 255 * hash.size) {
        throw IllegalArgumentException("hkdf: length too large")
    }
    let out = Array<Byte>(length, repeat: 0)
    var n = (length + hash.size - 1) / hash.size
    var t: Array<Byte> = Array<Byte>(0, repeat: 0)
    var written = 0
    var counter: Byte = 1
    for (i in 1..=n) {
        let m = HMAC(hash, prk)
        m.write(t)
        m.write(info)
        m.write([counter])
        t = m.sum()
        let take = if (length - written < hash.size) { length - written } else { hash.size }
        for (j in 0..take) {
            out[written + j] = t[j]
        }
        written += take
        counter += 1
    }
    return out
}

/// 便捷入口：HKDF-SHA1 全流程（shadowsocks hkdf 由 ssglobal 用 SHA1）。
public func hkdfSHA1(salt: Array<Byte>, ikm: Array<Byte>, info: Array<Byte>, length: Int64): Array<Byte> {
    let prk = hkdfExtract(SHA1(), salt, ikm)
    return hkdfExpand(SHA1(), prk, info, length)
}

/// 便捷入口：HKDF-SHA256 全流程。
public func hkdfSHA256(salt: Array<Byte>, ikm: Array<Byte>, info: Array<Byte>, length: Int64): Array<Byte> {
    let prk = hkdfExtract(SHA256(), salt, ikm)
    return hkdfExpand(SHA256(), prk, info, length)
}

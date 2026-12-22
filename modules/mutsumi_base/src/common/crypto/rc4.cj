package mutsumi_base.common.crypto

/// RC4 流密码（对齐 Go crypto/rc4）。shadowsocks legacy rc4-md5 用。
public class RC4 <: Stream {
    private var s: Array<Byte>
    private var i: Int64
    private var j: Int64

    public init(key: Array<Byte>) {
        if (key.size < 1 || key.size > 256) {
            throw IllegalArgumentException("crypto/rc4: invalid key size")
        }
        s = Array<Byte>(256, repeat: 0)
        for (k in 0..256) {
            s[k] = UInt8(k)
        }
        var j2: Int64 = 0
        for (k in 0..256) {
            j2 = (j2 + Int64(s[k]) + Int64(key[k % key.size])) % 256
            let tmp = s[k]
            s[k] = s[j2]
            s[j2] = tmp
        }
        i = 0
        j = 0
    }

    public func XORKeyStream(dst: Array<Byte>, src: Array<Byte>): Unit {
        if (dst.size < src.size) {
            throw IllegalArgumentException("crypto/rc4: dst too small")
        }
        for (k in 0..src.size) {
            i = (i + 1) % 256
            j = (j + Int64(s[i])) % 256
            let tmp = s[i]
            s[i] = s[j]
            s[j] = tmp
            dst[k] = src[k] ^ s[(Int64(s[i]) + Int64(s[j])) % 256]
        }
    }
}

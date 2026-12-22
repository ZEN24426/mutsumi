package mutsumi_base.common.crypto

import std.fs.{File, OpenMode}

/// 密码学随机字节：读 /dev/urandom（std.random 仅 Mersenne Twister 非密码学安全，不用于 IV/nonce）。
/// 对齐 Go crypto/rand.Read 语义。Linux urandom 单次 read 恒返回满额（探针实测）。
public func cryptoRand(n: Int64): Array<Byte> {
    if (n < 0) {
        throw IllegalArgumentException("cryptoRand: negative n")
    }
    if (n == 0) {
        return Array<Byte>(0, repeat: 0)
    }
    let out = Array<Byte>(n, repeat: 0)
    var got: Int64 = 0
    let f = File("/dev/urandom", OpenMode.Read)
    try {
        got = f.read(out)
    } finally {
        f.close()
    }
    if (got != n) {
        throw Exception("cryptoRand: urandom short read ${got}/${n}")
    }
    return out
}

package mutsumi_base.common.crypto

import std.crypto.digest.Digest
import mutsumi_base.common.md5.MD5
import mutsumi_base.common.sha1.SHA1

/// HMAC（RFC 2104）。构造时传入哈希实例（复用已有 MD5/SHA1 与本包 SHA256）。
/// 一次一用：Sum 后调用方可 reset 复用。
public class HMAC {
    private let h: Digest
    private let outer: Digest
    private let blockSize: Int64
    private let key: Array<Byte>
    private let outerPad: Array<Byte>

    public init(hash: Digest, key: Array<Byte>) {
        // h/outer 均 clone 独立实例：sum() 的 finish 不污染调用方实例，
        // 循环复用同一 hash 构造多个 HMAC（如 hkdfExpand）也互不影响。
        h = HMAC.cloneHash(hash)
        blockSize = hash.blockSize
        outer = HMAC.cloneHash(hash)
        var k = key
        if (k.size > blockSize) {
            h.write(k)
            k = h.finish()
            h.reset()
        }
        let padded = Array<Byte>(blockSize, repeat: 0)
        for (i in 0..k.size) {
            padded[i] = k[i]
        }
        let innerPad = Array<Byte>(blockSize, repeat: 0)
        let outerPad = Array<Byte>(blockSize, repeat: 0)
        for (i in 0..blockSize) {
            innerPad[i] = padded[i] ^ 0x36
            outerPad[i] = padded[i] ^ 0x5c
        }
        this.key = padded
        this.outerPad = outerPad
        h.write(innerPad)
        outer.write(outerPad)
    }

    /// 以 proto 的类型新建一个**未写入**的哈希实例（cloneHash 的实例别名）。
    private func freshOuter(): Digest {
        return HMAC.cloneHash(this.h)
    }

    /// 按类型克隆一个未写入的哈希新实例。
    public static func cloneHash(hash: Digest): Digest {
        if (hash is MD5) {
            return MD5()
        }
        if (hash is SHA1) {
            return SHA1()
        }
        if (hash is SHA256) {
            return SHA256()
        }
        if (hash is SHA224) {
            return SHA224()
        }
        // 子类须先于父类判定（SHA384 等 <: SHA512）
        if (hash is SHA384) {
            return SHA384()
        }
        if (hash is SHA512_256) {
            return SHA512_256()
        }
        if (hash is SHA512_224) {
            return SHA512_224()
        }
        if (hash is SHA512) {
            return SHA512()
        }
        throw IllegalArgumentException("unsupported hash for HMAC: ${hash.algorithm}")
    }

    public func write(data: Array<Byte>): Unit {
        h.write(data)
    }

    /// 输出完整 MAC（长度 = 哈希 size）。
    /// 注意：**破坏 outer**——本方法把 inner 永久累加进 outer，同一个实例第二次
    /// sum() 的结果与"只写过原始数据"的 Go 语义不同。需要反复取摘要（Go 的
    /// hash.Hash.Sum 是非破坏性的）时请用 sumKeep()。
    public func sum(): Array<Byte> {
        let inner = h.finish()
        return outerSum(inner)
    }

    /// 非破坏性 MAC，对齐 Go 的 hash.Hash.Sum：既不改动内层流状态，也不把本次
    /// inner 累加进 outer，因此可在"write → Sum → 继续 write"的 HMAC 链上反复调用
    /// （shadow-tls v3 的逐记录校验即是这种用法）。
    public func sumKeep(): Array<Byte> {
        let inner = h.finish()
        let fresh = freshOuter()
        fresh.write(outerPad)
        fresh.write(inner)
        return fresh.finish()
    }

    private func outerSum(inner: Array<Byte>): Array<Byte> {
        outer.write(inner)
        let out = outer.finish()
        return out
    }

    public func reset(): Unit {
        h.reset()
        outer.reset()
        let innerPad = Array<Byte>(blockSize, repeat: 0)
        let outerPad = Array<Byte>(blockSize, repeat: 0)
        for (i in 0..blockSize) {
            innerPad[i] = key[i] ^ 0x36
            outerPad[i] = key[i] ^ 0x5c
        }
        h.write(innerPad)
        outer.write(outerPad)
    }
}

/// 便捷入口：HMAC-MD5。
public func hmacMD5(key: Array<Byte>, data: Array<Byte>): Array<Byte> {
    let m = HMAC(MD5(), key)
    m.write(data)
    return m.sum()
}

/// 便捷入口：HMAC-SHA1。
public func hmacSHA1(key: Array<Byte>, data: Array<Byte>): Array<Byte> {
    let m = HMAC(SHA1(), key)
    m.write(data)
    return m.sum()
}

/// 便捷入口：HMAC-SHA256。
public func hmacSHA256(key: Array<Byte>, data: Array<Byte>): Array<Byte> {
    let m = HMAC(SHA256(), key)
    m.write(data)
    return m.sum()
}

/// 便捷入口：HMAC-SHA512（REALITY 认证核验用）。
public func hmacSHA512(key: Array<Byte>, data: Array<Byte>): Array<Byte> {
    let m = HMAC(SHA512(), key)
    m.write(data)
    return m.sum()
}

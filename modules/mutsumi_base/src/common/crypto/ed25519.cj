package mutsumi_base.common.crypto

// Ed25519（RFC 8032 §5.1 / §6）。
//
// 为什么现在才出现：TLS 1.3 的 CertificateVerify 与 REALITY 服务端的自签证书都要用到它，
// 而这条路径必须与 x25519.cj 同源（同一套 EVP raw key 接口），否则客户端/服务端各写一份
// 曲线运算，语义漂移无从发现。
//
// 大数运算交给 OpenSSL EVP：
//   EVP_PKEY_ED25519 = 1087（OpenSSL 3 的 NID_ED25519，openssl/obj_mac.h）。
// Ed25519 的 EVP_DigestSign/EVP_DigestVerify 是"一次性"接口：md 参数必须为 NULL
// （OpenSSL 内部自己按 Ed25519 定义取 SHA-512），且签名长度恒为 64。
//
// EVP_PKEY_new_raw_* / EVP_PKEY_get_raw_public_key / EVP_PKEY_free 由同包的
// x25519.cj 声明（同包 @C foreign 声明不可重复，重复即 redefinition 错误）。
// 跨包才需要各自声明一份（transport/ssh/key.cj 里那份只服务 SSH）。
// 所有 FFI 指针参数由堆外 Slab 承载，不钉住托管数组。

import mutsumi_base.common.pool.{RawSlab, TinySlabPool, SmallSlabPool, LargeSlabPool,
    SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

@C
foreign func EVP_MD_CTX_new(): CPointer<Unit>

@C
foreign func EVP_MD_CTX_free(ctx: CPointer<Unit>): Unit

@C
foreign func EVP_DigestSignInit(ctx: CPointer<Unit>, pctx: CPointer<CPointer<Unit>>,
    md: CPointer<Unit>, engine: CPointer<Unit>, pkey: CPointer<Unit>): Int32

@C
foreign func EVP_DigestSign(ctx: CPointer<Unit>, sig: CPointer<UInt8>,
    siglen: CPointer<UIntNative>, tbs: CPointer<UInt8>, tbslen: UIntNative): Int32

@C
foreign func EVP_DigestVerifyInit(ctx: CPointer<Unit>, pctx: CPointer<CPointer<Unit>>,
    md: CPointer<Unit>, engine: CPointer<Unit>, pkey: CPointer<Unit>): Int32

@C
foreign func EVP_DigestVerify(ctx: CPointer<Unit>, sig: CPointer<UInt8>, siglen: UIntNative,
    tbs: CPointer<UInt8>, tbslen: UIntNative): Int32

let evpPkeyEd25519: Int32 = 1087

/// 私钥种子 / 公钥 / 签名的字节长度。
public const ED25519_SEED_SIZE: Int64 = 32
public const ED25519_PUB_SIZE: Int64 = 32
public const ED25519_SIG_SIZE: Int64 = 64

/// 由 32 字节种子导出 32 字节公钥。
public func ed25519Public(seed: Array<Byte>): Option<Array<Byte>> {
    if (seed.size != ED25519_SEED_SIZE) {
        return None
    }
    let meta = TinySlabPool.Borrow()
    try {
        CopyArrayToRaw(seed, 0, meta.ptr, ED25519_SEED_SIZE)
        let pkey = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyEd25519, CPointer<Unit>(),
            meta.ptr, UIntNative(seed.size)) }
        if (pkey.isNull()) {
            return None
        }
        try {
            let lp = unsafe { CPointer<UIntNative>(meta.ptr + 32) }
            unsafe { lp.write(UIntNative(32)) }
            let ok = unsafe { EVP_PKEY_get_raw_public_key(pkey, meta.ptr + 64, lp) }
            if (ok != 1 || Int64(unsafe { lp.read() }) != ED25519_PUB_SIZE) {
                return None
            }
            let pub = Array<Byte>(32, repeat: 0)
            CopyRawToArray(unsafe { meta.ptr + 64 }, pub, 0, 32)
            return Some(pub)
        } finally {
            unsafe { EVP_PKEY_free(pkey) }
        }
    } finally {
        TinySlabPool.Release(meta)
    }
}

/// 签名（返回 64 字节 R||S）。种子非法或 EVP 失败返回 None。
public func ed25519Sign(seed: Array<Byte>, data: Array<Byte>): Option<Array<Byte>> {
    if (seed.size != ED25519_SEED_SIZE) {
        return None
    }
    if (Int64(data.size) > LargeSlabSize) {
        return None
    }
    let meta = TinySlabPool.Borrow()
    let smallData = Int64(data.size) <= SmallSlabSize
    let dataSlab = if (smallData) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    try {
        CopyArrayToRaw(seed, 0, meta.ptr, ED25519_SEED_SIZE)
        if (data.size > 0) {
            CopyArrayToRaw(data, 0, dataSlab.ptr, Int64(data.size))
        }
        let pkey = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyEd25519, CPointer<Unit>(),
            meta.ptr, UIntNative(seed.size)) }
        if (pkey.isNull()) {
            return None
        }
        try {
            let ctx = unsafe { EVP_MD_CTX_new() }
            if (ctx.isNull()) {
                return None
            }
            try {
                var ok = unsafe { EVP_DigestSignInit(ctx, CPointer<CPointer<Unit>>(),
                    CPointer<Unit>(), CPointer<Unit>(), pkey) } == 1
                let lp = unsafe { CPointer<UIntNative>(meta.ptr + 96) }
                unsafe { lp.write(UIntNative(64)) }
                if (ok) {
                    ok = unsafe { EVP_DigestSign(ctx, meta.ptr + 32, lp, dataSlab.ptr,
                        UIntNative(data.size)) } == 1
                }
                if (!ok || Int64(unsafe { lp.read() }) != ED25519_SIG_SIZE) {
                    return None
                }
                let sig = Array<Byte>(64, repeat: 0)
                CopyRawToArray(unsafe { meta.ptr + 32 }, sig, 0, 64)
                return Some(sig)
            } finally {
                unsafe { EVP_MD_CTX_free(ctx) }
            }
        } finally {
            unsafe { EVP_PKEY_free(pkey) }
        }
    } finally {
        if (smallData) { SmallSlabPool.Release(dataSlab) } else { LargeSlabPool.Release(dataSlab) }
        TinySlabPool.Release(meta)
    }
}

/// 验签。公钥/签名长度不符或 EVP 判假都返回 false（不区分原因：调用方只需二元结果）。
public func ed25519Verify(pub: Array<Byte>, data: Array<Byte>, sig: Array<Byte>): Bool {
    if (pub.size != ED25519_PUB_SIZE || sig.size != ED25519_SIG_SIZE) {
        return false
    }
    if (Int64(data.size) > LargeSlabSize) {
        return false
    }
    let meta = TinySlabPool.Borrow()
    let smallData = Int64(data.size) <= SmallSlabSize
    let dataSlab = if (smallData) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    try {
        CopyArrayToRaw(pub, 0, meta.ptr, ED25519_PUB_SIZE)
        CopyArrayToRaw(sig, 0, unsafe { meta.ptr + 32 }, ED25519_SIG_SIZE)
        if (data.size > 0) {
            CopyArrayToRaw(data, 0, dataSlab.ptr, Int64(data.size))
        }
        let pkey = unsafe { EVP_PKEY_new_raw_public_key(evpPkeyEd25519, CPointer<Unit>(),
            meta.ptr, UIntNative(pub.size)) }
        if (pkey.isNull()) {
            return false
        }
        try {
            let ctx = unsafe { EVP_MD_CTX_new() }
            if (ctx.isNull()) {
                return false
            }
            try {
                var ok = unsafe { EVP_DigestVerifyInit(ctx, CPointer<CPointer<Unit>>(),
                    CPointer<Unit>(), CPointer<Unit>(), pkey) } == 1
                if (ok) {
                    ok = unsafe { EVP_DigestVerify(ctx, meta.ptr + 32, UIntNative(sig.size),
                        dataSlab.ptr, UIntNative(data.size)) } == 1
                }
                return ok
            } finally {
                unsafe { EVP_MD_CTX_free(ctx) }
            }
        } finally {
            unsafe { EVP_PKEY_free(pkey) }
        }
    } finally {
        if (smallData) { SmallSlabPool.Release(dataSlab) } else { LargeSlabPool.Release(dataSlab) }
        TinySlabPool.Release(meta)
    }
}

/// 生成一次性密钥对，返回 (seed, pub)。
public func ed25519Keypair(): Option<(Array<Byte>, Array<Byte>)> {
    let seed = cryptoRand(ED25519_SEED_SIZE)
    match (ed25519Public(seed)) {
        case None => None
        case Some(pub) => Some((seed, pub))
    }
}

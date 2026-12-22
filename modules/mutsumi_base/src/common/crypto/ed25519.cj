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

func bytesOf(u: Array<UInt8>): Array<Byte> {
    Array<Byte>(u.size, { i => u[i] })
}

/// 由 32 字节种子导出 32 字节公钥。
public func ed25519Public(seed: Array<Byte>): Option<Array<Byte>> {
    if (seed.size != ED25519_SEED_SIZE) {
        return None
    }
    let hseed = unsafe { acquireArrayRawData(seed) }
    let pkey = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyEd25519, CPointer<Unit>(),
        hseed.pointer, UIntNative(seed.size)) }
    unsafe { releaseArrayRawData(hseed) }
    if (pkey.isNull()) {
        return None
    }
    let pub = Array<UInt8>(32, repeat: 0)
    let plen = Array<UIntNative>(1, { _ => UIntNative(32) })
    let hpub = unsafe { acquireArrayRawData(pub) }
    let hplen = unsafe { acquireArrayRawData(plen) }
    let ok = unsafe { EVP_PKEY_get_raw_public_key(pkey, hpub.pointer, hplen.pointer) }
    unsafe {
        releaseArrayRawData(hplen)
        releaseArrayRawData(hpub)
        EVP_PKEY_free(pkey)
    }
    if (ok != 1 || Int64(plen[0]) != ED25519_PUB_SIZE) {
        return None
    }
    Some(bytesOf(pub))
}

/// 签名（返回 64 字节 R||S）。种子非法或 EVP 失败返回 None。
public func ed25519Sign(seed: Array<Byte>, data: Array<Byte>): Option<Array<Byte>> {
    if (seed.size != ED25519_SEED_SIZE) {
        return None
    }
    let hseed = unsafe { acquireArrayRawData(seed) }
    let pkey = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyEd25519, CPointer<Unit>(),
        hseed.pointer, UIntNative(seed.size)) }
    unsafe { releaseArrayRawData(hseed) }
    if (pkey.isNull()) {
        return None
    }
    let ctx = unsafe { EVP_MD_CTX_new() }
    if (ctx.isNull()) {
        unsafe { EVP_PKEY_free(pkey) }
        return None
    }
    var ok = unsafe { EVP_DigestSignInit(ctx, CPointer<CPointer<Unit>>(), CPointer<Unit>(),
        CPointer<Unit>(), pkey) } == 1
    let sig = Array<UInt8>(64, repeat: 0)
    let slen = Array<UIntNative>(1, { _ => UIntNative(64) })
    let hsig = unsafe { acquireArrayRawData(sig) }
    let hslen = unsafe { acquireArrayRawData(slen) }
    let hdata = unsafe { acquireArrayRawData(data) }
    if (ok) {
        ok = unsafe { EVP_DigestSign(ctx, hsig.pointer, hslen.pointer, hdata.pointer,
            UIntNative(data.size)) } == 1
    }
    unsafe {
        releaseArrayRawData(hdata)
        releaseArrayRawData(hslen)
        releaseArrayRawData(hsig)
        EVP_MD_CTX_free(ctx)
        EVP_PKEY_free(pkey)
    }
    if (!ok || Int64(slen[0]) != ED25519_SIG_SIZE) {
        return None
    }
    Some(bytesOf(sig))
}

/// 验签。公钥/签名长度不符或 EVP 判假都返回 false（不区分原因：调用方只需二元结果）。
public func ed25519Verify(pub: Array<Byte>, data: Array<Byte>, sig: Array<Byte>): Bool {
    if (pub.size != ED25519_PUB_SIZE || sig.size != ED25519_SIG_SIZE) {
        return false
    }
    let hpub = unsafe { acquireArrayRawData(pub) }
    let pkey = unsafe { EVP_PKEY_new_raw_public_key(evpPkeyEd25519, CPointer<Unit>(),
        hpub.pointer, UIntNative(pub.size)) }
    unsafe { releaseArrayRawData(hpub) }
    if (pkey.isNull()) {
        return false
    }
    let ctx = unsafe { EVP_MD_CTX_new() }
    if (ctx.isNull()) {
        unsafe { EVP_PKEY_free(pkey) }
        return false
    }
    var ok = unsafe { EVP_DigestVerifyInit(ctx, CPointer<CPointer<Unit>>(), CPointer<Unit>(),
        CPointer<Unit>(), pkey) } == 1
    let hsig = unsafe { acquireArrayRawData(sig) }
    let hdata = unsafe { acquireArrayRawData(data) }
    if (ok) {
        ok = unsafe { EVP_DigestVerify(ctx, hsig.pointer, UIntNative(sig.size), hdata.pointer,
            UIntNative(data.size)) } == 1
    }
    unsafe {
        releaseArrayRawData(hdata)
        releaseArrayRawData(hsig)
        EVP_MD_CTX_free(ctx)
        EVP_PKEY_free(pkey)
    }
    ok
}

/// 生成一次性密钥对，返回 (seed, pub)。
public func ed25519Keypair(): Option<(Array<Byte>, Array<Byte>)> {
    let seed = cryptoRand(ED25519_SEED_SIZE)
    match (ed25519Public(seed)) {
        case None => None
        case Some(pub) => Some((seed, pub))
    }
}

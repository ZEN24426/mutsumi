package mutsumi_base.common.crypto

// X25519（RFC 7748 §4.1 / §5）。
//
// 大数运算交给 OpenSSL EVP（与 transport/ssh 早前那份私有实现同源，本文件把它提到公共包，
// 供 component/tls 的 TLS 1.3 与 REALITY 复用）：
//   EVP_PKEY_X25519 = 1034（OpenSSL 3 的 NID_X25519，openssl/obj_mac.h）。
// 客户端私钥是 32 字节不透明标量，公钥是 curve25519 的 u 坐标小端编码，二者均无 ASN.1。

@C
foreign func EVP_PKEY_CTX_new_id(id: Int32, e: CPointer<Unit>): CPointer<Unit>

@C
foreign func EVP_PKEY_CTX_free(ctx: CPointer<Unit>): Unit

@C
foreign func EVP_PKEY_keygen_init(ctx: CPointer<Unit>): Int32

@C
foreign func EVP_PKEY_keygen(ctx: CPointer<Unit>, ppkey: CPointer<CPointer<Unit>>): Int32

@C
foreign func EVP_PKEY_get_raw_public_key(pkey: CPointer<Unit>, pub: CPointer<UInt8>,
    len: CPointer<UIntNative>): Int32

@C
foreign func EVP_PKEY_get_raw_private_key(pkey: CPointer<Unit>, priv: CPointer<UInt8>,
    len: CPointer<UIntNative>): Int32

@C
foreign func EVP_PKEY_new_raw_private_key(typ: Int32, e: CPointer<Unit>, priv: CPointer<UInt8>,
    len: UIntNative): CPointer<Unit>

@C
foreign func EVP_PKEY_new_raw_public_key(typ: Int32, e: CPointer<Unit>, pub: CPointer<UInt8>,
    len: UIntNative): CPointer<Unit>

@C
foreign func EVP_PKEY_CTX_new(pkey: CPointer<Unit>, e: CPointer<Unit>): CPointer<Unit>

@C
foreign func EVP_PKEY_derive_init(ctx: CPointer<Unit>): Int32

@C
foreign func EVP_PKEY_derive_set_peer(ctx: CPointer<Unit>, peer: CPointer<Unit>): Int32

@C
foreign func EVP_PKEY_derive(ctx: CPointer<Unit>, key: CPointer<UInt8>,
    keylen: CPointer<UIntNative>): Int32

@C
foreign func EVP_PKEY_free(pkey: CPointer<Unit>): Unit

let evpPkeyX25519: Int32 = 1034

/// X25519 公钥/共享秘密的字节长度。
public const X25519_SIZE: Int64 = 32

/// 生成临时密钥对，返回 (priv, pub)。失败返回 None（EVP 不可用时）。
public func x25519Keypair(): Option<(Array<Byte>, Array<Byte>)> {
    let box = Array<CPointer<Unit>>(1, { _ => CPointer<Unit>() })
    let ctx = unsafe { EVP_PKEY_CTX_new_id(evpPkeyX25519, CPointer<Unit>()) }
    if (ctx.isNull()) {
        return None
    }
    let hbox = unsafe { acquireArrayRawData(box) }
    let k1 = unsafe { EVP_PKEY_keygen_init(ctx) }
    let k2 = unsafe { EVP_PKEY_keygen(ctx, hbox.pointer) }
    unsafe {
        releaseArrayRawData(hbox)
        EVP_PKEY_CTX_free(ctx)
    }
    if (k1 != 1 || k2 != 1 || box[0].isNull()) {
        return None
    }
    let pkey = box[0]
    let pub = Array<UInt8>(32, repeat: 0)
    let priv = Array<UInt8>(32, repeat: 0)
    let plen = Array<UIntNative>(1, { _ => UIntNative(32) })
    let slen = Array<UIntNative>(1, { _ => UIntNative(32) })
    let hpub = unsafe { acquireArrayRawData(pub) }
    let hpriv = unsafe { acquireArrayRawData(priv) }
    let hplen = unsafe { acquireArrayRawData(plen) }
    let hslen = unsafe { acquireArrayRawData(slen) }
    let okPub = unsafe { EVP_PKEY_get_raw_public_key(pkey, hpub.pointer, hplen.pointer) }
    let okPriv = unsafe { EVP_PKEY_get_raw_private_key(pkey, hpriv.pointer, hslen.pointer) }
    unsafe {
        releaseArrayRawData(hslen)
        releaseArrayRawData(hplen)
        releaseArrayRawData(hpriv)
        releaseArrayRawData(hpub)
        EVP_PKEY_free(pkey)
    }
    if (okPub != 1 || okPriv != 1) {
        return None
    }
    let pv = Array<Byte>(32, repeat: 0)
    let pb = Array<Byte>(32, repeat: 0)
    for (i in 0..32) {
        pv[i] = priv[i]
        pb[i] = pub[i]
    }
    return Some((pv, pb))
}

/// 由私钥导出公钥（X25519(priv, 9)）。
public func x25519Public(priv: Array<Byte>): Option<Array<Byte>> {
    if (priv.size != 32) {
        return None
    }
    let hpriv = unsafe { acquireArrayRawData(priv) }
    let own = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyX25519, CPointer<Unit>(),
        hpriv.pointer, 32) }
    unsafe { releaseArrayRawData(hpriv) }
    if (own.isNull()) {
        return None
    }
    let pub = Array<UInt8>(32, repeat: 0)
    let plen = Array<UIntNative>(1, { _ => UIntNative(32) })
    let hpub = unsafe { acquireArrayRawData(pub) }
    let hplen = unsafe { acquireArrayRawData(plen) }
    let ok = unsafe { EVP_PKEY_get_raw_public_key(own, hpub.pointer, hplen.pointer) }
    unsafe {
        releaseArrayRawData(hplen)
        releaseArrayRawData(hpub)
        EVP_PKEY_free(own)
    }
    if (ok != 1) {
        return None
    }
    let res = Array<Byte>(32, repeat: 0)
    for (i in 0..32) {
        res[i] = pub[i]
    }
    return Some(res)
}

/// 共享秘密 X25519(priv, peerPub)。对端公钥为全零（低阶点）时 OpenSSL 返回失败。
public func x25519Shared(priv: Array<Byte>, peerPub: Array<Byte>): Option<Array<Byte>> {
    if (priv.size != 32 || peerPub.size != 32) {
        return None
    }
    let hpriv = unsafe { acquireArrayRawData(priv) }
    let hpeer = unsafe { acquireArrayRawData(peerPub) }
    let own = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyX25519, CPointer<Unit>(),
        hpriv.pointer, 32) }
    let peer = unsafe { EVP_PKEY_new_raw_public_key(evpPkeyX25519, CPointer<Unit>(),
        hpeer.pointer, 32) }
    unsafe {
        releaseArrayRawData(hpeer)
        releaseArrayRawData(hpriv)
    }
    if (own.isNull() || peer.isNull()) {
        if (!own.isNull()) {
            unsafe { EVP_PKEY_free(own) }
        }
        if (!peer.isNull()) {
            unsafe { EVP_PKEY_free(peer) }
        }
        return None
    }
    let ctx = unsafe { EVP_PKEY_CTX_new(own, CPointer<Unit>()) }
    if (ctx.isNull()) {
        unsafe {
            EVP_PKEY_free(own)
            EVP_PKEY_free(peer)
        }
        return None
    }
    let out = Array<UInt8>(32, repeat: 0)
    let olen = Array<UIntNative>(1, { _ => UIntNative(32) })
    let hout = unsafe { acquireArrayRawData(out) }
    let holen = unsafe { acquireArrayRawData(olen) }
    var ok = unsafe { EVP_PKEY_derive_init(ctx) } == 1
    if (ok) {
        ok = unsafe { EVP_PKEY_derive_set_peer(ctx, peer) } == 1
    }
    if (ok) {
        ok = unsafe { EVP_PKEY_derive(ctx, hout.pointer, holen.pointer) } == 1
    }
    unsafe {
        releaseArrayRawData(holen)
        releaseArrayRawData(hout)
        EVP_PKEY_CTX_free(ctx)
        EVP_PKEY_free(own)
        EVP_PKEY_free(peer)
    }
    if (!ok) {
        return None
    }
    let res = Array<Byte>(32, repeat: 0)
    for (i in 0..32) {
        res[i] = out[i]
    }
    return Some(res)
}

package mutsumi_base.common.crypto

// X25519（RFC 7748 §4.1 / §5）。
//
// 大数运算交给 OpenSSL EVP（与 transport/ssh 早前那份私有实现同源，本文件把它提到公共包，
// 供 component/tls 的 TLS 1.3 与 REALITY 复用）：
//   EVP_PKEY_X25519 = 1034（OpenSSL 3 的 NID_X25519，openssl/obj_mac.h）。
// 客户端私钥是 32 字节不透明标量，公钥是 curve25519 的 u 坐标小端编码，二者均无 ASN.1。
// FFI 指针参数由堆外 Tiny Slab 承载，不钉住托管数组。

import mutsumi_base.common.pool.{RawSlab, TinySlabPool, CopyArrayToRaw, CopyRawToArray}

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
    let meta = TinySlabPool.Borrow()
    try {
        let pbox = CPointer<CPointer<Unit>>(meta.ptr)
        unsafe { pbox.write(CPointer<Unit>()) }
        let ctx = unsafe { EVP_PKEY_CTX_new_id(evpPkeyX25519, CPointer<Unit>()) }
        if (ctx.isNull()) {
            return None
        }
        try {
            let k1 = unsafe { EVP_PKEY_keygen_init(ctx) }
            let k2 = unsafe { EVP_PKEY_keygen(ctx, pbox) }
            let pkey = unsafe { pbox.read() }
            if (k1 != 1 || k2 != 1 || pkey.isNull()) {
                return None
            }
            try {
                let plen = unsafe { CPointer<UIntNative>(meta.ptr + 32) }
                let slen = unsafe { CPointer<UIntNative>(meta.ptr + 40) }
                unsafe {
                    plen.write(UIntNative(32))
                    slen.write(UIntNative(32))
                }
                let okPub = unsafe { EVP_PKEY_get_raw_public_key(pkey, meta.ptr + 64, plen) }
                let okPriv = unsafe { EVP_PKEY_get_raw_private_key(pkey, meta.ptr + 96, slen) }
                if (okPub != 1 || okPriv != 1) {
                    return None
                }
                let pv = Array<Byte>(32, repeat: 0)
                let pb = Array<Byte>(32, repeat: 0)
                CopyRawToArray(unsafe { meta.ptr + 96 }, pv, 0, 32)
                CopyRawToArray(unsafe { meta.ptr + 64 }, pb, 0, 32)
                return Some((pv, pb))
            } finally {
                unsafe { EVP_PKEY_free(pkey) }
            }
        } finally {
            unsafe { EVP_PKEY_CTX_free(ctx) }
        }
    } finally {
        TinySlabPool.Release(meta)
    }
}

/// 由私钥导出公钥（X25519(priv, 9)）。
public func x25519Public(priv: Array<Byte>): Option<Array<Byte>> {
    if (priv.size != 32) {
        return None
    }
    let meta = TinySlabPool.Borrow()
    try {
        CopyArrayToRaw(priv, 0, meta.ptr, 32)
        let own = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyX25519, CPointer<Unit>(),
            meta.ptr, 32) }
        if (own.isNull()) {
            return None
        }
        try {
            let lp = unsafe { CPointer<UIntNative>(meta.ptr + 32) }
            unsafe { lp.write(UIntNative(32)) }
            let ok = unsafe { EVP_PKEY_get_raw_public_key(own, meta.ptr + 64, lp) }
            if (ok != 1) {
                return None
            }
            let res = Array<Byte>(32, repeat: 0)
            CopyRawToArray(unsafe { meta.ptr + 64 }, res, 0, 32)
            return Some(res)
        } finally {
            unsafe { EVP_PKEY_free(own) }
        }
    } finally {
        TinySlabPool.Release(meta)
    }
}

/// 共享秘密 X25519(priv, peerPub)。对端公钥为全零（低阶点）时 OpenSSL 返回失败。
public func x25519Shared(priv: Array<Byte>, peerPub: Array<Byte>): Option<Array<Byte>> {
    if (priv.size != 32 || peerPub.size != 32) {
        return None
    }
    let meta = TinySlabPool.Borrow()
    try {
        CopyArrayToRaw(priv, 0, meta.ptr, 32)
        CopyArrayToRaw(peerPub, 0, unsafe { meta.ptr + 32 }, 32)
        let own = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyX25519, CPointer<Unit>(),
            meta.ptr, 32) }
        let peer = unsafe { EVP_PKEY_new_raw_public_key(evpPkeyX25519, CPointer<Unit>(),
            unsafe { meta.ptr + 32 }, 32) }
        if (own.isNull() || peer.isNull()) {
            if (!own.isNull()) {
                unsafe { EVP_PKEY_free(own) }
            }
            if (!peer.isNull()) {
                unsafe { EVP_PKEY_free(peer) }
            }
            return None
        }
        try {
            let ctx = unsafe { EVP_PKEY_CTX_new(own, CPointer<Unit>()) }
            if (ctx.isNull()) {
                return None
            }
            try {
                let olp = unsafe { CPointer<UIntNative>(meta.ptr + 64) }
                unsafe { olp.write(UIntNative(32)) }
                var ok = unsafe { EVP_PKEY_derive_init(ctx) } == 1
                if (ok) {
                    ok = unsafe { EVP_PKEY_derive_set_peer(ctx, peer) } == 1
                }
                if (ok) {
                    ok = unsafe { EVP_PKEY_derive(ctx, meta.ptr + 96, olp) } == 1
                }
                if (!ok) {
                    return None
                }
                let res = Array<Byte>(32, repeat: 0)
                CopyRawToArray(unsafe { meta.ptr + 96 }, res, 0, 32)
                return Some(res)
            } finally {
                unsafe { EVP_PKEY_CTX_free(ctx) }
            }
        } finally {
            unsafe {
                EVP_PKEY_free(own)
                EVP_PKEY_free(peer)
            }
        }
    } finally {
        TinySlabPool.Release(meta)
    }
}

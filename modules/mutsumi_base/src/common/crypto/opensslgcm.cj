package mutsumi_base.common.crypto

// OpensslGCM：EVP-AES-GCM 快路径（AES-NI 硬件加速）。
// 项目 TLS 层已依赖 libcrypto（component/tls/openssl.cj），此处复用同一动态库；
// 纯仓颉 GCM 保留为回退（密钥长度非 16/32 或 EVP 初始化失败时）。
// 约定：Seal 返回 ciphertext||tag；Open 校验 tag 失败返回 (空, 异常)。
// 所有 FFI 指针参数都由堆外 Slab 承载（Small/Large/Tiny 分片池），
// 不钉住任何托管数组，规避 Cangjie 1.2.1 移动 GC 与 acquireArrayRawData 的交互崩溃。

import mutsumi_base.common.pool.{RawSlab, TinySlabPool, SmallSlabPool, LargeSlabPool,
    SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

@C
foreign func EVP_CIPHER_CTX_new(): CPointer<Unit>

@C
foreign func EVP_CIPHER_CTX_free(ctx: CPointer<Unit>): Unit

@C
foreign func EVP_aes_128_gcm(): CPointer<Unit>

@C
foreign func EVP_aes_256_gcm(): CPointer<Unit>

@C
foreign func EVP_EncryptInit_ex(ctx: CPointer<Unit>, cipher: CPointer<Unit>, engine: CPointer<Unit>,
    key: CPointer<UInt8>, iv: CPointer<UInt8>): Int32

@C
foreign func EVP_EncryptUpdate(ctx: CPointer<Unit>, out: CPointer<UInt8>, outl: CPointer<Int32>,
    input: CPointer<UInt8>, inl: Int32): Int32

@C
foreign func EVP_EncryptFinal_ex(ctx: CPointer<Unit>, out: CPointer<UInt8>, outl: CPointer<Int32>): Int32

@C
foreign func EVP_DecryptInit_ex(ctx: CPointer<Unit>, cipher: CPointer<Unit>, engine: CPointer<Unit>,
    key: CPointer<UInt8>, iv: CPointer<UInt8>): Int32

@C
foreign func EVP_DecryptUpdate(ctx: CPointer<Unit>, out: CPointer<UInt8>, outl: CPointer<Int32>,
    input: CPointer<UInt8>, inl: Int32): Int32

@C
foreign func EVP_DecryptFinal_ex(ctx: CPointer<Unit>, out: CPointer<UInt8>, outl: CPointer<Int32>): Int32

@C
foreign func EVP_CIPHER_CTX_ctrl(ctx: CPointer<Unit>, typ: Int32, arg: Int32, ptr: CPointer<UInt8>): Int32

let EVP_CTRL_GCM_GET_TAG: Int32 = 0x10
let EVP_CTRL_GCM_SET_TAG: Int32 = 0x11

func evpAvailable(): Bool {
    let ctx = unsafe { EVP_CIPHER_CTX_new() }
    if (ctx.isNull()) {
        return false
    }
    unsafe { EVP_CIPHER_CTX_free(ctx) }
    return true
}

func evpCipherForKey(keyLen: Int64): CPointer<Unit> {
    if (keyLen == 16) {
        return unsafe { EVP_aes_128_gcm() }
    }
    if (keyLen == 32) {
        return unsafe { EVP_aes_256_gcm() }
    }
    return CPointer<Unit>()
}

func checkEvpGcmKey(key: Array<Byte>): CPointer<Unit> {
    let n = Int64(key.size)
    if (n != 16 && n != 32) {
        throw IllegalArgumentException("openssl: unsupported GCM key length")
    }
    let cipher = evpCipherForKey(n)
    if (cipher.isNull()) {
        throw IllegalArgumentException("openssl: unsupported GCM key length")
    }
    return cipher
}

func checkEvpGcmNonce(nonce: Array<Byte>): Unit {
    if (nonce.size != 12) {
        throw IllegalArgumentException("openssl: GCM nonce must be 12 bytes")
    }
}

// evpGCMSeal：OpenSSL EVP AES-GCM 加密（nonce 12 字节）。
func evpGCMSeal(key: Array<Byte>, nonce: Array<Byte>, plaintext: Array<Byte>, aad: Array<Byte>): Array<Byte> {
    let cipher = checkEvpGcmKey(key)
    checkEvpGcmNonce(nonce)
    if (Int64(plaintext.size) > LargeSlabSize - 16 || Int64(aad.size) > LargeSlabSize) {
        throw Exception("openssl: gcm payload too large")
    }
    let ctx = unsafe { EVP_CIPHER_CTX_new() }
    if (ctx.isNull()) {
        throw Exception("openssl: EVP_CIPHER_CTX_new failed")
    }
    let out = Array<Byte>(plaintext.size + 16, repeat: 0)
    let meta = TinySlabPool.Borrow()
    let smallAad = Int64(aad.size) <= SmallSlabSize
    let aadSlab = if (smallAad) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    let smallPt = Int64(plaintext.size) <= SmallSlabSize
    let ptSlab = if (smallPt) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    let smallOut = Int64(plaintext.size) + 16 <= SmallSlabSize
    let outSlab = if (smallOut) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    try {
        CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
        let noncePtr = unsafe { meta.ptr + 32 }
        CopyArrayToRaw(nonce, 0, noncePtr, Int64(nonce.size))
        if (aad.size > 0) {
            CopyArrayToRaw(aad, 0, aadSlab.ptr, Int64(aad.size))
        }
        if (plaintext.size > 0) {
            CopyArrayToRaw(plaintext, 0, ptSlab.ptr, Int64(plaintext.size))
        }
        let lp = unsafe { CPointer<Int32>(meta.ptr + 48) }
        let total = sealRawGcm(ctx, cipher, meta.ptr, noncePtr, aadSlab.ptr,
            Int64(aad.size), ptSlab.ptr, Int64(plaintext.size), outSlab.ptr, lp)
        CopyRawToArray(outSlab.ptr, out, 0, total)
        return out[0..total]
    } finally {
        if (smallOut) { SmallSlabPool.Release(outSlab) } else { LargeSlabPool.Release(outSlab) }
        if (smallPt) { SmallSlabPool.Release(ptSlab) } else { LargeSlabPool.Release(ptSlab) }
        if (smallAad) { SmallSlabPool.Release(aadSlab) } else { LargeSlabPool.Release(aadSlab) }
        TinySlabPool.Release(meta)
        unsafe { EVP_CIPHER_CTX_free(ctx) }
    }
}

// evpGCMSealInto：密文直接写入 out[outOff..outOff+ptLen]，tag 紧随其后（无中间分配）。
func evpGCMSealInto(key: Array<Byte>, nonce: Array<Byte>, plaintext: Array<Byte>, ptOff: Int64,
    ptLen: Int64, aad: Array<Byte>, out: Array<Byte>, outOff: Int64): Unit {
    let cipher = checkEvpGcmKey(key)
    checkEvpGcmNonce(nonce)
    if (ptOff < 0 || ptLen < 0 || ptOff > plaintext.size || ptLen > plaintext.size - ptOff) {
        throw IllegalArgumentException("openssl: gcm plaintext range out of bounds")
    }
    if (outOff < 0 || outOff > out.size || ptLen > out.size - outOff - 16 ||
        out.size - outOff < 16) {
        throw IllegalArgumentException("openssl: gcm output range out of bounds")
    }
    if (ptLen > LargeSlabSize - 16 || Int64(aad.size) > LargeSlabSize) {
        throw Exception("openssl: gcm payload too large")
    }
    let ctx = unsafe { EVP_CIPHER_CTX_new() }
    if (ctx.isNull()) {
        throw Exception("openssl: EVP_CIPHER_CTX_new failed")
    }
    let meta = TinySlabPool.Borrow()
    let smallAad = Int64(aad.size) <= SmallSlabSize
    let aadSlab = if (smallAad) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    let smallPt = ptLen <= SmallSlabSize
    let ptSlab = if (smallPt) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    let smallOut = ptLen + 16 <= SmallSlabSize
    let outSlab = if (smallOut) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    try {
        CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
        let noncePtr = unsafe { meta.ptr + 32 }
        CopyArrayToRaw(nonce, 0, noncePtr, Int64(nonce.size))
        if (aad.size > 0) {
            CopyArrayToRaw(aad, 0, aadSlab.ptr, Int64(aad.size))
        }
        if (ptLen > 0) {
            CopyArrayToRaw(plaintext, ptOff, ptSlab.ptr, ptLen)
        }
        let lp = unsafe { CPointer<Int32>(meta.ptr + 48) }
        let total = sealRawGcm(ctx, cipher, meta.ptr, noncePtr, aadSlab.ptr,
            Int64(aad.size), ptSlab.ptr, ptLen, outSlab.ptr, lp)
        CopyRawToArray(outSlab.ptr, out, outOff, total)
    } finally {
        if (smallOut) { SmallSlabPool.Release(outSlab) } else { LargeSlabPool.Release(outSlab) }
        if (smallPt) { SmallSlabPool.Release(ptSlab) } else { LargeSlabPool.Release(ptSlab) }
        if (smallAad) { SmallSlabPool.Release(aadSlab) } else { LargeSlabPool.Release(aadSlab) }
        TinySlabPool.Release(meta)
        unsafe { EVP_CIPHER_CTX_free(ctx) }
    }
}

func sealRawGcm(ctx: CPointer<Unit>, cipher: CPointer<Unit>, kp: CPointer<UInt8>,
    np: CPointer<UInt8>, ap: CPointer<UInt8>, aadLen: Int64, pp: CPointer<UInt8>,
    ptLen: Int64, op: CPointer<UInt8>, lp: CPointer<Int32>): Int64 {
    let rc0 = unsafe { EVP_EncryptInit_ex(ctx, cipher, CPointer<Unit>(), kp, np) }
    if (rc0 != 1) {
        throw Exception("openssl: EVP_EncryptInit_ex failed")
    }
    if (aadLen > 0) {
        let rcA = unsafe { EVP_EncryptUpdate(ctx, CPointer<UInt8>(), lp, ap, Int32(aadLen)) }
        if (rcA != 1) {
            throw Exception("openssl: EVP_EncryptUpdate(aad) failed")
        }
    }
    let rcU = unsafe { EVP_EncryptUpdate(ctx, op, lp, pp, Int32(ptLen)) }
    if (rcU != 1) {
        throw Exception("openssl: EVP_EncryptUpdate failed")
    }
    let n1 = Int64(unsafe { lp.read() })
    let rcF = unsafe { EVP_EncryptFinal_ex(ctx, op + n1, lp) }
    if (rcF != 1) {
        throw Exception("openssl: EVP_EncryptFinal_ex failed")
    }
    let n2 = Int64(unsafe { lp.read() })
    let rcT = unsafe { EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, op + ptLen) }
    if (rcT != 1) {
        throw Exception("openssl: EVP_CIPHER_CTX_ctrl(GET_TAG) failed")
    }
    return n1 + n2 + 16
}

// evpGCMOpen：OpenSSL EVP AES-GCM 解密；tag 校验失败返回异常。
func evpGCMOpen(key: Array<Byte>, nonce: Array<Byte>, ciphertext: Array<Byte>,
    aad: Array<Byte>): (Array<Byte>, Option<Exception>) {
    if (nonce.size != 12) {
        return (Array<Byte>(0, repeat: 0), Some(IllegalArgumentException("openssl: GCM nonce must be 12 bytes")))
    }
    let keyLen = Int64(key.size)
    if (keyLen != 16 && keyLen != 32) {
        return (Array<Byte>(0, repeat: 0), Some(IllegalArgumentException("openssl: unsupported GCM key length")))
    }
    if (ciphertext.size < 16) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("crypto/cipher: message authentication failed")))
    }
    let ctLen = Int64(ciphertext.size) - 16
    let cipher = evpCipherForKey(keyLen)
    if (cipher.isNull()) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: unsupported GCM key length")))
    }
    if (Int64(ciphertext.size) > LargeSlabSize || Int64(aad.size) > LargeSlabSize) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: gcm payload too large")))
    }
    let ctx = unsafe { EVP_CIPHER_CTX_new() }
    if (ctx.isNull()) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: EVP_CIPHER_CTX_new failed")))
    }
    let out = Array<Byte>(ctLen, repeat: 0)
    let meta = TinySlabPool.Borrow()
    let smallAad = Int64(aad.size) <= SmallSlabSize
    let aadSlab = if (smallAad) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    let smallCt = Int64(ciphertext.size) <= SmallSlabSize
    let ctSlab = if (smallCt) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    let smallOut = ctLen <= SmallSlabSize
    let outSlab = if (smallOut) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    try {
        CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
        let noncePtr = unsafe { meta.ptr + 32 }
        CopyArrayToRaw(nonce, 0, noncePtr, Int64(nonce.size))
        if (aad.size > 0) {
            CopyArrayToRaw(aad, 0, aadSlab.ptr, Int64(aad.size))
        }
        CopyArrayToRaw(ciphertext, 0, ctSlab.ptr, Int64(ciphertext.size))
        let lp = unsafe { CPointer<Int32>(meta.ptr + 48) }
        let (n, err) = openRawGcm(ctx, cipher, meta.ptr, noncePtr, aadSlab.ptr,
            Int64(aad.size), ctSlab.ptr, ctLen, outSlab.ptr, lp)
        if (err.isSome()) {
            return (Array<Byte>(0, repeat: 0), err)
        }
        CopyRawToArray(outSlab.ptr, out, 0, n)
        return (out[0..n], None)
    } finally {
        if (smallOut) { SmallSlabPool.Release(outSlab) } else { LargeSlabPool.Release(outSlab) }
        if (smallCt) { SmallSlabPool.Release(ctSlab) } else { LargeSlabPool.Release(ctSlab) }
        if (smallAad) { SmallSlabPool.Release(aadSlab) } else { LargeSlabPool.Release(aadSlab) }
        TinySlabPool.Release(meta)
        unsafe { EVP_CIPHER_CTX_free(ctx) }
    }
}

func openRawGcm(ctx: CPointer<Unit>, cipher: CPointer<Unit>, kp: CPointer<UInt8>,
    np: CPointer<UInt8>, ap: CPointer<UInt8>, aadLen: Int64, cp: CPointer<UInt8>,
    ctLen: Int64, op: CPointer<UInt8>, lp: CPointer<Int32>): (Int64, Option<Exception>) {
    let rc0 = unsafe { EVP_DecryptInit_ex(ctx, cipher, CPointer<Unit>(), kp, np) }
    if (rc0 != 1) {
        return (0, Some(Exception("openssl: EVP_DecryptInit_ex failed")))
    }
    if (aadLen > 0) {
        let rcA = unsafe { EVP_DecryptUpdate(ctx, CPointer<UInt8>(), lp, ap, Int32(aadLen)) }
        if (rcA != 1) {
            return (0, Some(Exception("openssl: EVP_DecryptUpdate(aad) failed")))
        }
    }
    let rcU = unsafe { EVP_DecryptUpdate(ctx, op, lp, cp, Int32(ctLen)) }
    if (rcU != 1) {
        return (0, Some(Exception("openssl: EVP_DecryptUpdate failed")))
    }
    let n1 = Int64(unsafe { lp.read() })
    // tag 位于 ct 末尾；SET_TAG 必须在 Final 之前
    let rcT = unsafe { EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, cp + ctLen) }
    if (rcT != 1) {
        return (0, Some(Exception("openssl: EVP_CIPHER_CTX_ctrl(SET_TAG) failed")))
    }
    let rcF = unsafe { EVP_DecryptFinal_ex(ctx, op + n1, lp) }
    if (rcF != 1) {
        return (0, Some(Exception("crypto/cipher: message authentication failed")))
    }
    let n2 = Int64(unsafe { lp.read() })
    return (n1 + n2, None)
}

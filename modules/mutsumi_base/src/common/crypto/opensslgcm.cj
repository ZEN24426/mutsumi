package mutsumi_base.common.crypto

// OpensslGCM：EVP-AES-GCM 快路径（AES-NI 硬件加速）。
// 项目 TLS 层已依赖 libcrypto（component/tls/openssl.cj），此处复用同一动态库；
// 纯仓颉 GCM 保留为回退（密钥长度非 16/32 或 EVP 初始化失败时）。
// 约定：Seal 返回 ciphertext||tag；Open 校验 tag 失败返回 (空, 异常)。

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

// withPin：Array 零拷贝钉住并在 finally 释放。
func withPin<T, R>(arr: Array<T>, body: (CPointer<T>) -> R): R where T <: CType {
    let h = unsafe { acquireArrayRawData(arr) }
    try {
        return body(h.pointer)
    } finally {
        unsafe { releaseArrayRawData(h) }
    }
}

// evpGCMSeal：OpenSSL EVP AES-GCM 加密（nonce 12 字节）。
func evpGCMSeal(key: Array<Byte>, nonce: Array<Byte>, plaintext: Array<Byte>, aad: Array<Byte>): Array<Byte> {
    let cipher = evpCipherForKey(key.size)
    if (cipher.isNull()) {
        throw IllegalArgumentException("openssl: unsupported GCM key length")
    }
    let ctx = unsafe { EVP_CIPHER_CTX_new() }
    if (ctx.isNull()) {
        throw Exception("openssl: EVP_CIPHER_CTX_new failed")
    }
    let aadBuf = if (aad.size == 0) {
        Array<Byte>(1, repeat: 0)
    } else {
        aad
    }
    let out = Array<Byte>(plaintext.size + 16, repeat: 0)
    let outlArr = Array<Int32>(1, repeat: 0)
    try {
        return withPin(key, { kp: CPointer<UInt8> =>
            withPin(nonce, { np: CPointer<UInt8> =>
                withPin(aadBuf, { ap: CPointer<UInt8> =>
                    withPin(plaintext, { pp: CPointer<UInt8> =>
                        withPin(out, { op: CPointer<UInt8> =>
                            withPin(outlArr, { lp: CPointer<Int32> =>
                                let total = sealPinned(ctx, cipher, kp, np, ap, aad.size, pp, 0,
                                    plaintext.size, op, lp, 0, outlArr, out)
                                return out[0..total]
                            })
                        })
                    })
                })
            })
        })
    } finally {
        unsafe { EVP_CIPHER_CTX_free(ctx) }
    }
}

// evpGCMSealInto：密文直接写入 out[outOff..outOff+ptLen]，tag 紧随其后（无中间分配）。
func evpGCMSealInto(key: Array<Byte>, nonce: Array<Byte>, plaintext: Array<Byte>, ptOff: Int64,
    ptLen: Int64, aad: Array<Byte>, out: Array<Byte>, outOff: Int64): Unit {
    let cipher = evpCipherForKey(key.size)
    if (cipher.isNull()) {
        throw IllegalArgumentException("openssl: unsupported GCM key length")
    }
    let ctx = unsafe { EVP_CIPHER_CTX_new() }
    if (ctx.isNull()) {
        throw Exception("openssl: EVP_CIPHER_CTX_new failed")
    }
    let aadBuf = if (aad.size == 0) {
        Array<Byte>(1, repeat: 0)
    } else {
        aad
    }
    let outlArr = Array<Int32>(1, repeat: 0)
    try {
        withPin(key, { kp: CPointer<UInt8> =>
            withPin(nonce, { np: CPointer<UInt8> =>
                withPin(aadBuf, { ap: CPointer<UInt8> =>
                    withPin(plaintext, { pp: CPointer<UInt8> =>
                        withPin(out, { op: CPointer<UInt8> =>
                            withPin(outlArr, { lp: CPointer<Int32> =>
                                sealPinned(ctx, cipher, kp, np, ap, aad.size, pp, ptOff,
                                    ptLen, op, lp, outOff, outlArr, out)
                            })
                        })
                    })
                })
            })
        })
    } finally {
        unsafe { EVP_CIPHER_CTX_free(ctx) }
    }
}

func sealPinned(ctx: CPointer<Unit>, cipher: CPointer<Unit>, kp: CPointer<UInt8>, np: CPointer<UInt8>,
    ap: CPointer<UInt8>, aadLen: Int64, pp: CPointer<UInt8>, ptOff: Int64, ptLen: Int64,
    op: CPointer<UInt8>, lp: CPointer<Int32>, outOff: Int64, outlArr: Array<Int32>,
    out: Array<Byte>): Int64 {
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
    let rcU = unsafe { EVP_EncryptUpdate(ctx, op + outOff, lp, pp + ptOff, Int32(ptLen)) }
    if (rcU != 1) {
        throw Exception("openssl: EVP_EncryptUpdate failed")
    }
    let n1 = Int64(outlArr[0])
    let rcF = unsafe { EVP_EncryptFinal_ex(ctx, op + outOff + n1, lp) }
    if (rcF != 1) {
        throw Exception("openssl: EVP_EncryptFinal_ex failed")
    }
    let n2 = Int64(outlArr[0])
    // tag 写入 out[outOff+ptLen..outOff+ptLen+16]
    let rcT = unsafe { EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, op + outOff + ptLen) }
    if (rcT != 1) {
        throw Exception("openssl: EVP_CIPHER_CTX_ctrl(GET_TAG) failed")
    }
    return n1 + n2 + 16
}

// evpGCMOpen：OpenSSL EVP AES-GCM 解密；tag 校验失败返回异常。
func evpGCMOpen(key: Array<Byte>, nonce: Array<Byte>, ciphertext: Array<Byte>,
    aad: Array<Byte>): (Array<Byte>, Option<Exception>) {
    if (ciphertext.size < 16) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("crypto/cipher: message authentication failed")))
    }
    let ctLen = ciphertext.size - 16
    let cipher = evpCipherForKey(key.size)
    if (cipher.isNull()) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: unsupported GCM key length")))
    }
    let ctx = unsafe { EVP_CIPHER_CTX_new() }
    if (ctx.isNull()) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: EVP_CIPHER_CTX_new failed")))
    }
    let aadBuf = if (aad.size == 0) {
        Array<Byte>(1, repeat: 0)
    } else {
        aad
    }
    let out = Array<Byte>(ctLen, repeat: 0)
    let outlArr = Array<Int32>(1, repeat: 0)
    try {
        return withPin(key, { kp: CPointer<UInt8> =>
            withPin(nonce, { np: CPointer<UInt8> =>
                withPin(aadBuf, { ap: CPointer<UInt8> =>
                    withPin(ciphertext, { cp: CPointer<UInt8> =>
                        withPin(out, { op: CPointer<UInt8> =>
                            withPin(outlArr, { lp: CPointer<Int32> =>
                                openPinned(ctx, cipher, kp, np, ap, aad.size, cp, ctLen, op, lp,
                                    outlArr, out)
                            })
                        })
                    })
                })
            })
        })
    } finally {
        unsafe { EVP_CIPHER_CTX_free(ctx) }
    }
}

func openPinned(ctx: CPointer<Unit>, cipher: CPointer<Unit>, kp: CPointer<UInt8>, np: CPointer<UInt8>,
    ap: CPointer<UInt8>, aadLen: Int64, cp: CPointer<UInt8>, ctLen: Int64, op: CPointer<UInt8>,
    lp: CPointer<Int32>, outlArr: Array<Int32>, out: Array<Byte>): (Array<Byte>, Option<Exception>) {
    let rc0 = unsafe { EVP_DecryptInit_ex(ctx, cipher, CPointer<Unit>(), kp, np) }
    if (rc0 != 1) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: EVP_DecryptInit_ex failed")))
    }
    if (aadLen > 0) {
        let rcA = unsafe { EVP_DecryptUpdate(ctx, CPointer<UInt8>(), lp, ap, Int32(aadLen)) }
        if (rcA != 1) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: EVP_DecryptUpdate(aad) failed")))
        }
    }
    let rcU = unsafe { EVP_DecryptUpdate(ctx, op, lp, cp, Int32(ctLen)) }
    if (rcU != 1) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: EVP_DecryptUpdate failed")))
    }
    let n1 = Int64(outlArr[0])
    // tag 位于 ct 末尾；SET_TAG 必须在 Final 之前
    let rcT = unsafe { EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, cp + ctLen) }
    if (rcT != 1) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("openssl: EVP_CIPHER_CTX_ctrl(SET_TAG) failed")))
    }
    let rcF = unsafe { EVP_DecryptFinal_ex(ctx, op + n1, lp) }
    if (rcF != 1) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("crypto/cipher: message authentication failed")))
    }
    let n2 = Int64(outlArr[0])
    return (out[0..(n1 + n2)], None)
}
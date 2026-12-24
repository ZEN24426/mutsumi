package mutsumi_base.common.crypto

// EvpAead：libcrypto EVP-AEAD 的「就地加解密」封装（TLS 1.3 记录层与 Shadowsocks
// AEAD 分块读写共用）。
//
// 与 opensslgcm.cj 的分工：那边是 AEAD 契约（返回新数组）的 AES-GCM 快路径实现；
// 这里只解决一件事——把密文/明文直接写进调用方已有的缓冲，省掉「每帧一次明文拷贝 +
// 每次一次密文数组分配 + 一次切片再拷贝」。密码学行为与 AEAD 契约逐字节等价：
// 同样的 12 字节 nonce、同样的 ciphertext||tag 布局、同样的认证失败语义。
//
// 符号面：只用 libcrypto 已有的 EVP_* 导出（EVP_aes_{128,192,256}_gcm /
// EVP_chacha20_poly1305 / EVP_*Init_ex / EVP_*Update / EVP_*Final_ex /
// EVP_CIPHER_CTX_ctrl），不碰 C 桥（libquictlsbridge.so）的任何导出符号，
// 也不新增动态库依赖（libcrypto 已由 component/tls 与 opensslgcm 引入）。
//
// 同包已声明的 EVP 绑定（opensslgcm.cj：EVP_CIPHER_CTX_new/free、
// EVP_aes_128/256_gcm、EVP_{Encrypt,Decrypt}{Init,Update,Final}_ex、
// EVP_CIPHER_CTX_ctrl、EVP_CTRL_GCM_GET_TAG/SET_TAG）直接复用，这里只补缺的两个
// 算法构造函数与 IV 长度控制字。

import std.collection.ArrayList
import std.sync.Mutex
import mutsumi_base.common.pool.{RawSlab, TinySlabPool, SmallSlabPool, LargeSlabPool,
    SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

@C
foreign func EVP_aes_192_gcm(): CPointer<Unit>

@C
foreign func EVP_chacha20_poly1305(): CPointer<Unit>

let EVP_CTRL_AEAD_SET_IVLEN: Int32 = 0x9

/// EVP-AEAD 的 tag 长度控制字（GCM/ChaCha20-Poly1305 同值，见 opensslgcm.cj）。
let evpTagGet: Int32 = EVP_CTRL_GCM_GET_TAG

let evpTagSet: Int32 = EVP_CTRL_GCM_SET_TAG

/// 两种 EVP-AEAD 家族。GCM 与 ChaCha20-Poly1305 在本层的调用序完全相同
/// （OpenSSL 的 AEAD 控制字是共用的），差别只在绑到的 EVP_CIPHER。
public enum EvpAeadFamily {
    /// AES-GCM（按密钥长度 16/24/32 选 128/192/256）。
    | AesGcm
    /// ChaCha20-Poly1305（IETF，密钥 32 / nonce 12）。
    | ChaChaPoly
}

/// 复用槽：EVP_CIPHER_CTX 与输出长度槽一起入池，热路径不再每次 new/free ctx，
/// 也不再每调用分配一个 1 元素的 Int32 数组。
class EvpCtxSlot {
    let ctx: CPointer<Unit>

    init(ctx: CPointer<Unit>) {
        this.ctx = ctx
    }
}

let evpCtxPoolCap: Int64 = 64
let evpCtxPoolLock = Mutex()
let evpCtxPool = ArrayList<EvpCtxSlot>()

func borrowEvpCtx(): Option<EvpCtxSlot> {
    evpCtxPoolLock.lock()
    if (evpCtxPool.size > 0) {
        let idx = evpCtxPool.size - 1
        let slot = evpCtxPool.get(idx).getOrThrow()
        evpCtxPool.remove(idx..(idx + 1))
        evpCtxPoolLock.unlock()
        return Some(slot)
    }
    evpCtxPoolLock.unlock()
    let ctx = unsafe { EVP_CIPHER_CTX_new() }
    if (ctx.isNull()) {
        return None
    }
    return Some(EvpCtxSlot(ctx))
}

func releaseEvpCtx(slot: EvpCtxSlot): Unit {
    evpCtxPoolLock.lock()
    if (evpCtxPool.size < evpCtxPoolCap) {
        evpCtxPool.add(slot)
        evpCtxPoolLock.unlock()
    } else {
        evpCtxPoolLock.unlock()
        unsafe { EVP_CIPHER_CTX_free(slot.ctx) }
    }
}

/// 就地 AEAD 引擎。一个实例绑定一个密钥，可跨任意多条记录/分块复用。
/// 实例本身无可变状态（key 只读），因此同一密钥的引擎可以被读写两个方向甚至
/// 多个调用方并发持有；EVP_CIPHER_CTX 走固定上限的全局对象池，
/// 每次操作借出/归还，池满才释放，生命周期与泄漏边界清晰。
public class EvpAead {
    public static let NonceLen: Int64 = 12

    public static let TagLen: Int64 = 16

    private let cipher: CPointer<Unit>
    private let key: Array<Byte>

    private init(cipher: CPointer<Unit>, key: Array<Byte>) {
        this.cipher = cipher
        this.key = copyBytes(key)
    }

    /// 按家族+密钥绑定 EVP_CIPHER。不支持的组合返回 None，由调用方回退到纯仓颉实现。
    public static func tryNew(family: EvpAeadFamily, key: Array<Byte>): Option<EvpAead> {
        let c = match (family) {
            case EvpAeadFamily.AesGcm =>
                if (key.size == 16) {
                    unsafe { EVP_aes_128_gcm() }
                } else if (key.size == 24) {
                    unsafe { EVP_aes_192_gcm() }
                } else if (key.size == 32) {
                    unsafe { EVP_aes_256_gcm() }
                } else {
                    return None
                }
            case EvpAeadFamily.ChaChaPoly =>
                if (key.size == 32) {
                    unsafe { EVP_chacha20_poly1305() }
                } else {
                    return None
                }
        }
        if (c.isNull()) {
            return None
        }
        return Some(EvpAead(c, key))
    }

    public func NonceSize(): Int64 {
        return EvpAead.NonceLen
    }

    public func Overhead(): Int64 {
        return EvpAead.TagLen
    }

    /// 加密：把 src[srcOff..srcOff+srcLen) 的明文加密封成 ciphertext||tag 写入
    /// dst[dstOff..dstOff+srcLen+16)，返回写入字节数（恒为 srcLen + 16）。
    /// 前置条件：dst 与 src 不重叠（重叠时结果未定义）、
    /// dst.size >= dstOff + srcLen + Overhead()、nonce.size == NonceSize()。
    public func SealInto(nonce: Array<Byte>, src: Array<Byte>, srcOff: Int64, srcLen: Int64,
        aad: Array<Byte>, aadOff: Int64, aadLen: Int64, dst: Array<Byte>, dstOff: Int64): Int64 {
        checkRanges(nonce, src, srcOff, srcLen, aad, aadOff, aadLen, dst, dstOff,
            srcLen + EvpAead.TagLen)
        let slotOpt = borrowEvpCtx()
        if (slotOpt.isNone()) {
            throw Exception("openssl: EVP_CIPHER_CTX_new failed")
        }
        let slot = slotOpt.getOrThrow()
        let ctx = slot.ctx
        if (srcLen + EvpAead.TagLen > LargeSlabSize || aadLen > LargeSlabSize) {
            releaseEvpCtx(slot)
            throw Exception("openssl: aead payload too large")
        }
        let meta = TinySlabPool.Borrow()
        let smallSrc = srcLen <= SmallSlabSize
        let srcSlab = if (smallSrc) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        let smallAad = aadLen <= SmallSlabSize
        let aadSlab = if (smallAad) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        let smallDst = srcLen + EvpAead.TagLen <= SmallSlabSize
        let dstSlab = if (smallDst) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
            let noncePtr = unsafe { meta.ptr + 32 }
            CopyArrayToRaw(nonce, 0, noncePtr, Int64(nonce.size))
            if (srcLen > 0) {
                CopyArrayToRaw(src, srcOff, srcSlab.ptr, srcLen)
            }
            if (aadLen > 0) {
                CopyArrayToRaw(aad, aadOff, aadSlab.ptr, aadLen)
            }
            let lp = unsafe { CPointer<Int32>(meta.ptr + 48) }
            let n = sealRaw(ctx, meta.ptr, noncePtr, srcSlab.ptr, srcLen,
                aadSlab.ptr, aadLen, dstSlab.ptr, lp)
            CopyRawToArray(dstSlab.ptr, dst, dstOff, n)
            return n
        } finally {
            if (smallDst) { SmallSlabPool.Release(dstSlab) } else { LargeSlabPool.Release(dstSlab) }
            if (smallAad) { SmallSlabPool.Release(aadSlab) } else { LargeSlabPool.Release(aadSlab) }
            if (smallSrc) { SmallSlabPool.Release(srcSlab) } else { LargeSlabPool.Release(srcSlab) }
            TinySlabPool.Release(meta)
            releaseEvpCtx(slot)
        }
    }

    /// 解密：把 src[srcOff..srcOff+srcLen)（ciphertext||tag）解到 dst[dstOff..]，
    /// 成功返回 Some(明文字节数 == srcLen - 16)，认证失败/长度非法返回 None。
    /// 前置条件同 SealInto（dst 与 src 不重叠、dst.size >= dstOff + srcLen - 16）。
    public func OpenInto(nonce: Array<Byte>, src: Array<Byte>, srcOff: Int64, srcLen: Int64,
        aad: Array<Byte>, aadOff: Int64, aadLen: Int64, dst: Array<Byte>, dstOff: Int64): Option<Int64> {
        if (srcLen < EvpAead.TagLen) {
            return None
        }
        checkRanges(nonce, src, srcOff, srcLen, aad, aadOff, aadLen, dst, dstOff,
            srcLen - EvpAead.TagLen)
        let slotOpt = borrowEvpCtx()
        if (slotOpt.isNone()) {
            return None
        }
        let slot = slotOpt.getOrThrow()
        let ctx = slot.ctx
        if (srcLen > LargeSlabSize || srcLen - EvpAead.TagLen > LargeSlabSize ||
            aadLen > LargeSlabSize) {
            releaseEvpCtx(slot)
            return None
        }
        let meta = TinySlabPool.Borrow()
        let smallSrc = srcLen <= SmallSlabSize
        let srcSlab = if (smallSrc) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        let smallAad = aadLen <= SmallSlabSize
        let aadSlab = if (smallAad) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        let smallDst = srcLen - EvpAead.TagLen <= SmallSlabSize
        let dstSlab = if (smallDst) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
            let noncePtr = unsafe { meta.ptr + 32 }
            CopyArrayToRaw(nonce, 0, noncePtr, Int64(nonce.size))
            CopyArrayToRaw(src, srcOff, srcSlab.ptr, srcLen)
            if (aadLen > 0) {
                CopyArrayToRaw(aad, aadOff, aadSlab.ptr, aadLen)
            }
            let lp = unsafe { CPointer<Int32>(meta.ptr + 48) }
            let n = openRaw(ctx, meta.ptr, noncePtr, srcSlab.ptr, srcLen,
                aadSlab.ptr, aadLen, dstSlab.ptr, lp)
            if (n < 0) {
                return None
            }
            CopyRawToArray(dstSlab.ptr, dst, dstOff, n)
            return Some(n)
        } finally {
            if (smallDst) { SmallSlabPool.Release(dstSlab) } else { LargeSlabPool.Release(dstSlab) }
            if (smallAad) { SmallSlabPool.Release(aadSlab) } else { LargeSlabPool.Release(aadSlab) }
            if (smallSrc) { SmallSlabPool.Release(srcSlab) } else { LargeSlabPool.Release(srcSlab) }
            TinySlabPool.Release(meta)
            releaseEvpCtx(slot)
        }
    }

    // 裸指针版：调用方直接给出堆外明文/密文地址，避免任何托管数组与 slab 中转。
    // 仅用于无 AAD 的分块协议（Shadowsocks AEAD）；tag 布局与 SealInto/OpenInto 一致。
    public func SealRaw(nonce: Array<Byte>, src: CPointer<UInt8>, srcLen: Int64,
        dst: CPointer<UInt8>): Int64 {
        if (nonce.size != EvpAead.NonceLen) {
            throw IllegalArgumentException("evp_aead: nonce must be 12 bytes")
        }
        if (srcLen < 0 || srcLen > Int64(Int32.Max) - EvpAead.TagLen) {
            throw IllegalArgumentException("evp_aead: raw src length out of range")
        }
        let slotOpt = borrowEvpCtx()
        if (slotOpt.isNone()) {
            throw Exception("openssl: EVP_CIPHER_CTX_new failed")
        }
        let slot = slotOpt.getOrThrow()
        let meta = TinySlabPool.Borrow()
        try {
            CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
            let noncePtr = unsafe { meta.ptr + 32 }
            CopyArrayToRaw(nonce, 0, noncePtr, Int64(nonce.size))
            let lp = unsafe { CPointer<Int32>(meta.ptr + 48) }
            return sealRaw(slot.ctx, meta.ptr, noncePtr, src, srcLen, meta.ptr, 0, dst, lp)
        } finally {
            TinySlabPool.Release(meta)
            releaseEvpCtx(slot)
        }
    }

    public func OpenRaw(nonce: Array<Byte>, src: CPointer<UInt8>, srcLen: Int64,
        dst: CPointer<UInt8>): Option<Int64> {
        if (nonce.size != EvpAead.NonceLen) {
            throw IllegalArgumentException("evp_aead: nonce must be 12 bytes")
        }
        if (srcLen < EvpAead.TagLen || srcLen > Int64(Int32.Max)) {
            return None
        }
        let slotOpt = borrowEvpCtx()
        if (slotOpt.isNone()) {
            return None
        }
        let slot = slotOpt.getOrThrow()
        let meta = TinySlabPool.Borrow()
        try {
            CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
            let noncePtr = unsafe { meta.ptr + 32 }
            CopyArrayToRaw(nonce, 0, noncePtr, Int64(nonce.size))
            let lp = unsafe { CPointer<Int32>(meta.ptr + 48) }
            let n = openRaw(slot.ctx, meta.ptr, noncePtr, src, srcLen, meta.ptr, 0, dst, lp)
            if (n < 0) {
                return None
            }
            return Some(n)
        } finally {
            TinySlabPool.Release(meta)
            releaseEvpCtx(slot)
        }
    }

    // 公共区间校验 + 目标容量校验（Seal 需要 srcLen+16，Open 只需要 srcLen-16）。
    private func checkRanges(nonce: Array<Byte>, src: Array<Byte>, srcOff: Int64, srcLen: Int64,
        aad: Array<Byte>, aadOff: Int64, aadLen: Int64, dst: Array<Byte>, dstOff: Int64,
        dstNeed: Int64): Unit {
        if (nonce.size != EvpAead.NonceLen) {
            throw IllegalArgumentException("evp_aead: nonce must be 12 bytes")
        }
        if (srcOff < 0 || srcLen < 0 || srcOff + srcLen > src.size) {
            throw IllegalArgumentException("evp_aead: src range out of bounds")
        }
        if (aadOff < 0 || aadLen < 0 || aadOff + aadLen > aad.size) {
            throw IllegalArgumentException("evp_aead: aad range out of bounds")
        }
        if (dstOff < 0 || dstOff + dstNeed > dst.size) {
            throw IllegalArgumentException("evp_aead: dst buffer too small")
        }
    }

    private func sealRaw(ctx: CPointer<Unit>, kp: CPointer<UInt8>, np: CPointer<UInt8>,
        sp: CPointer<UInt8>, srcLen: Int64, ap: CPointer<UInt8>, aadLen: Int64,
        dp: CPointer<UInt8>, lp: CPointer<Int32>): Int64 {
        // 三段式初始化：先绑算法，再钉 IV 长度，最后灌 key/iv。单段式初始化在
        // 某些 libcrypto 构建上会用算法默认 IV 长度，ChaCha20-Poly1305 尤其如此。
        if (unsafe { EVP_EncryptInit_ex(ctx, cipher, CPointer<Unit>(), CPointer<UInt8>(),
            CPointer<UInt8>()) } != 1) {
            throw Exception("openssl: EVP_EncryptInit_ex(cipher) failed")
        }
        if (unsafe { EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
            Int32(EvpAead.NonceLen), CPointer<UInt8>()) } != 1) {
            throw Exception("openssl: EVP_CTRL_AEAD_SET_IVLEN failed")
        }
        if (unsafe { EVP_EncryptInit_ex(ctx, CPointer<Unit>(), CPointer<Unit>(), kp, np) } != 1) {
            throw Exception("openssl: EVP_EncryptInit_ex(key/iv) failed")
        }
        if (aadLen > 0) {
            if (unsafe { EVP_EncryptUpdate(ctx, CPointer<UInt8>(), lp, ap,
                Int32(aadLen)) } != 1) {
                throw Exception("openssl: EVP_EncryptUpdate(aad) failed")
            }
        }
        if (srcLen > 0) {
            if (unsafe { EVP_EncryptUpdate(ctx, dp, lp, sp, Int32(srcLen)) } != 1) {
                throw Exception("openssl: EVP_EncryptUpdate failed")
            }
        }
        if (unsafe { EVP_EncryptFinal_ex(ctx, dp + srcLen, lp) } != 1) {
            throw Exception("openssl: EVP_EncryptFinal_ex failed")
        }
        if (unsafe { EVP_CIPHER_CTX_ctrl(ctx, evpTagGet, Int32(EvpAead.TagLen),
            dp + srcLen) } != 1) {
            throw Exception("openssl: evpTagGet failed")
        }
        return srcLen + EvpAead.TagLen
    }

    private func openRaw(ctx: CPointer<Unit>, kp: CPointer<UInt8>, np: CPointer<UInt8>,
        sp: CPointer<UInt8>, srcLen: Int64, ap: CPointer<UInt8>, aadLen: Int64,
        dp: CPointer<UInt8>, lp: CPointer<Int32>): Int64 {
        let ctLen = srcLen - EvpAead.TagLen
        if (unsafe { EVP_DecryptInit_ex(ctx, cipher, CPointer<Unit>(), CPointer<UInt8>(),
            CPointer<UInt8>()) } != 1) {
            throw Exception("openssl: EVP_DecryptInit_ex(cipher) failed")
        }
        if (unsafe { EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
            Int32(EvpAead.NonceLen), CPointer<UInt8>()) } != 1) {
            throw Exception("openssl: EVP_CTRL_AEAD_SET_IVLEN failed")
        }
        if (unsafe { EVP_DecryptInit_ex(ctx, CPointer<Unit>(), CPointer<Unit>(), kp, np) } != 1) {
            throw Exception("openssl: EVP_DecryptInit_ex(key/iv) failed")
        }
        if (aadLen > 0) {
            if (unsafe { EVP_DecryptUpdate(ctx, CPointer<UInt8>(), lp, ap,
                Int32(aadLen)) } != 1) {
                throw Exception("openssl: EVP_DecryptUpdate(aad) failed")
            }
        }
        if (ctLen > 0) {
            if (unsafe { EVP_DecryptUpdate(ctx, dp, lp, sp, Int32(ctLen)) } != 1) {
                return -1
            }
        }
        // SET_TAG 必须在 Final 之前，且直接指向 src 尾部的 tag（不另拷一份）。
        if (unsafe { EVP_CIPHER_CTX_ctrl(ctx, evpTagSet, Int32(EvpAead.TagLen),
            sp + ctLen) } != 1) {
            return -1
        }
        if (unsafe { EVP_DecryptFinal_ex(ctx, dp + ctLen, lp) } != 1) {
            return -1
        }
        return ctLen
    }

}

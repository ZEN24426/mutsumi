package mutsumi_proto.transport.shadowsocks

// 对照 mihomo transport/shadowsocks/shadowaead/{cipher,stream,packet}.go。
// 差异：
//   - Go 三个子包（core/shadowaead/shadowstream）→ 单包三文件
//     （Cangjie 包=目录；类名加 Aead/Stream 前缀消歧）；
//   - [-] AES-CCM 三族（gitlab aes-ccm 依赖未移植）、
//     CHACHA8-POLY1305/XCHACHA8-POLY1305（chacha8 核心未移植）；
//   - Go pool.Get/Put 池化 → 直接 Array 分配（池化是优化非语义）；
//   - Pack/Unpack 签名简化：Go (dst, plaintext, cipher) 原地复用 dst →
//     返回新数组；
//   - Writer 的 ReadFrom / Reader 的 WriteTo（io.ReaderFrom/WriterTo
//     快捷路径）[-]：common/io 无对应契约，Read/Write 主路径等价。

import std.sync.Mutex

import mutsumi_base.common.crypto.AEAD
import mutsumi_base.common.crypto.GCM
import mutsumi_base.common.crypto.AES
import mutsumi_base.common.crypto.ChaCha20Poly1305
import mutsumi_base.common.crypto.XChaCha20Poly1305
import mutsumi_base.common.crypto.EvpAead
import mutsumi_base.common.crypto.EvpAeadFamily
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.crypto.hkdfSHA1
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.pool.{RawSlab, TinySlabPool, SmallSlabPool, LargeSlabPool, RelaySlabPool,
    SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

@C
foreign func EVP_sha1(): CPointer<Unit>

@C
foreign func HMAC(md: CPointer<Unit>, key: CPointer<UInt8>, keyLen: Int32,
    data: CPointer<UInt8>, dataLen: UIntNative, out: CPointer<UInt8>,
    outLen: CPointer<UInt32>): CPointer<UInt8>

func hmacSha1Raw(key: Array<Byte>, data: Array<Byte>): Option<Array<Byte>> {
    let md = unsafe { EVP_sha1() }
    if (md.isNull()) {
        return None
    }
    if (Int64(key.size) > 512 || Int64(data.size) > LargeSlabSize) {
        return None
    }
    let meta = TinySlabPool.Borrow()
    let smallData = Int64(data.size) <= SmallSlabSize
    let dataSlab = if (smallData) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    try {
        CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
        if (data.size > 0) {
            CopyArrayToRaw(data, 0, dataSlab.ptr, Int64(data.size))
        }
        let r = unsafe {
            HMAC(md, meta.ptr, Int32(key.size), dataSlab.ptr, UIntNative(data.size),
                meta.ptr + 64, CPointer<UInt32>())
        }
        if (r.isNull()) {
            return None
        }
        let out = Array<Byte>(20, repeat: 0)
        CopyRawToArray(unsafe { meta.ptr + 64 }, out, 0, 20)
        return Some(out)
    } finally {
        if (smallData) { SmallSlabPool.Release(dataSlab) } else { LargeSlabPool.Release(dataSlab) }
        TinySlabPool.Release(meta)
    }
}

// HKDF-SHA1 走 libcrypto 一次性 HMAC：UDP 每包都要派生子密钥，纯仓颉
// SHA1/HMAC 每次分配 w[80] 与多个 64B pad 数组，是 AeadPack/Unpack 的主要固定开销。
// 任何失败/超界都返回 None，由调用方回退到原 hkdfSHA1，语义保持一致。
func hkdfSha1Fast(salt: Array<Byte>, ikm: Array<Byte>, info: Array<Byte>,
    length: Int64): Option<Array<Byte>> {
    if (length <= 0 || length > 255 * 20) {
        return None
    }
    let saltUse = if (salt.size == 0) { Array<Byte>(20, repeat: 0) } else { salt }
    let prk = match (hmacSha1Raw(saltUse, ikm)) {
        case Some(v) => v
        case None => return None
    }
    let out = Array<Byte>(length, repeat: 0)
    var t = Array<Byte>(0, repeat: 0)
    var written = Int64(0)
    var counter = Int64(1)
    let n = (length + 19) / 20
    while (counter <= n) {
        let msg = Array<Byte>(t.size + info.size + 1, repeat: 0)
        msg[0..t.size] = t
        msg[t.size..(t.size + info.size)] = info
        msg[t.size + info.size] = UInt8(counter & 0xff)
        t = match (hmacSha1Raw(prk, msg)) {
            case Some(v) => v
            case None => return None
        }
        let take = if (length - written < 20) { length - written } else { 20 }
        for (j in 0..take) {
            out[written + j] = t[j]
        }
        written += take
        counter += 1
    }
    return Some(out)
}

// AeadPack/AeadUnpack/AeadWriter/AeadReader 共用的空 AAD（对照 Go 的 nil extra）。
// 只读使用，且 EvpAead 在 aadLen==0 时整段跳过 Update，不会碰它的指针。
let ssEmpty: Array<Byte> = Array<Byte>(0, repeat: 0)

// UDP 每包固定的全零 nonce（AeadEvp 路径只读，共享一份，避免每包分配 12 字节小数组）。
let ssZeroNonce: Array<Byte> = Array<Byte>(EvpAead.NonceLen, repeat: 0)

// payloadSizeMask：单块明文上限（16K-1，对照 Go payloadSizeMask）。
public let payloadSizeMask: Int64 = 0x3FFF

// 堆外帧暂存里明文长度块的位置（32KB RelaySlab 中避开最大 16417B 密文帧）。
let ssLenPlainOff: Int64 = 20480

func readFullSlabAt(si: net.SlabConn, slab: RawSlab, off: Int64, length: Int64): Option<Exception> {
    var total: Int64 = 0
    var lastErr: Option<Exception> = None
    while (total < length && lastErr.isNone()) {
        let view = slab.Slice(off + total, length - total)
        let (n, err) = si.ReadSlab(view)
        if (n < 0) {
            return Some(io.EOFException("reader returned negative count"))
        }
        total += n
        lastErr = err
        if (n == 0 && err.isNone()) {
            break
        }
    }
    if (total >= length) {
        return None
    }
    match (lastErr) {
        case Some(e) =>
            if (total > 0 && e is io.EOFException) {
                return Some(io.ErrUnexpectedEOFException())
            }
            return Some(e)
        case None =>
            if (total > 0) {
                return Some(io.ErrUnexpectedEOFException())
            }
            return Some(io.EOFException())
    }
}

// ss-subkey：HKDF info（对照 Go hkdfSHA1 的 "ss-subkey"）。
let ssSubkeyInfo: Array<Byte> = "ss-subkey".toArray()

// AeadCipher 接口（对照 Go shadowaead.Cipher）。
// subkey = HKDF-SHA1(ikm=psk, salt=salt, info="ss-subkey")；
// SaltSize = max(16, KeySize)。
public interface AeadCipher {
    func KeySize(): Int64

    func SaltSize(): Int64

    func Encrypter(salt: Array<Byte>): AEAD

    func Decrypter(salt: Array<Byte>): AEAD
}

// AeadEvp：把 EvpAead（就地 EVP 路径）套上 AEAD 契约。
//
// 为什么要多这一层而不是改 AeadCipher 接口：snell.cj 里的 SnellAeadCipher 在边界外
// 实现同一接口，动签名就越界了。类型判据放在这里，热路径自己识别（见 AeadWriter.init），
// 所有既有调用点（含 server.cj）一行不改就能享受快路径。
//
// 真正的收益是「子密钥直接交给 libcrypto」：GCM(AES(k)) 每次构造都要做纯仓颉 AES 轮密钥
// 展开 + 一次 E(K,0^128) 求 H + evpAvailable() 的 ctx 新建/释放，而 UDP 每个包都要重建一次
// ——这就是 ss udp p50 的主要固定开销。就地版还顺带支持 AES-192（GCM 的 useEvp 只认 16/32）。
class AeadEvp <: AEAD {
    let eng: EvpAead
    let failMsg: String

    init(eng: EvpAead, failMsg: String) {
        this.eng = eng
        this.failMsg = failMsg
    }

    public func NonceSize(): Int64 {
        return eng.NonceSize()
    }

    public func Overhead(): Int64 {
        return eng.Overhead()
    }

    // nonce 长度判据与 GCM/chachapoly 同形：只认 12，其余抛 IllegalArgumentException
    // （调用方按 Exception 处理，不改变控制流）。
    private func checkNonce(nonce: Array<Byte>): Unit {
        if (nonce.size != EvpAead.NonceLen) {
            throw IllegalArgumentException(
                "crypto/cipher: incorrect nonce length given to AEAD (only 12 supported)")
        }
    }

    public func Seal(nonce: Array<Byte>, plaintext: Array<Byte>,
        additional: Array<Byte>): Array<Byte> {
        checkNonce(nonce)
        let out = Array<Byte>(plaintext.size + eng.Overhead(), repeat: 0)
        let n = eng.SealInto(nonce, plaintext, 0, Int64(plaintext.size), additional, 0,
            Int64(additional.size), out, 0)
        if (n != Int64(out.size)) {
            throw Exception("ss: evp seal length drift ${n}/${out.size}")
        }
        return out
    }

    public func Open(nonce: Array<Byte>, ciphertext: Array<Byte>,
        additional: Array<Byte>): (Array<Byte>, Option<Exception>) {
        checkNonce(nonce)
        let pt = Array<Byte>(if (ciphertext.size > 16) {
            ciphertext.size - 16
        } else {
            0
        }, repeat: 0)
        match (eng.OpenInto(nonce, ciphertext, 0, Int64(ciphertext.size), additional, 0,
            Int64(additional.size), pt, 0)) {
            case Some(_) => (pt, None)
            case None => (Array<Byte>(0, repeat: 0), Some(Exception(failMsg)))
        }
    }
}

func evpFailMsg(family: EvpAeadFamily): String {
    match (family) {
        case EvpAeadFamily.ChaChaPoly => return "chacha20poly1305: message authentication failed"
        case EvpAeadFamily.AesGcm => return "crypto/cipher: message authentication failed"
    }
}

// AeadMetaCipher：psk + makeAEAD 工厂（对照 Go metaCipher）。
// family 为 Some 时优先走 EVP（失败自动退回 makeAEAD，语义不变）；
// 默认 None ⇒ core.cj 里那几个错误分支占位工厂行为逐字不变。
public class AeadMetaCipher <: AeadCipher {
    private let psk: Array<Byte>
    private let makeAEAD: (Array<Byte>) -> AEAD
    private let family: Option<EvpAeadFamily>

    public init(psk: Array<Byte>, makeAEAD: (Array<Byte>) -> AEAD,
        family!: Option<EvpAeadFamily> = None) {
        this.psk = psk
        this.makeAEAD = makeAEAD
        this.family = family
    }

    // 派生子密钥并挑引擎（Encrypter/Decrypter 在协议上就是同一个密钥）。
    private func build(salt: Array<Byte>): AEAD {
        let subkey = match (hkdfSha1Fast(salt, psk, ssSubkeyInfo, psk.size)) {
            case Some(v) => v
            case None => hkdfSHA1(salt, psk, ssSubkeyInfo, psk.size)
        }
        match (family) {
            case Some(f) =>
                match (EvpAead.tryNew(f, subkey)) {
                    case Some(e) => return AeadEvp(e, evpFailMsg(f))
                    case None => ()
                }
            case None => ()
        }
        return makeAEAD(subkey)
    }

    public func KeySize(): Int64 {
        return psk.size
    }

    public func SaltSize(): Int64 {
        if (psk.size > 16) {
            return psk.size
        }
        return 16
    }

    public func Encrypter(salt: Array<Byte>): AEAD {
        return build(salt)
    }

    public func Decrypter(salt: Array<Byte>): AEAD {
        return build(salt)
    }
}

// NewAesGcmCipher：AES-128/192/256-GCM（key 16/24/32）。
public func NewAesGcmCipher(psk: Array<Byte>): (AeadMetaCipher, Option<Exception>) {
    if (psk.size != 16 && psk.size != 24 && psk.size != 32) {
        return (AeadMetaCipher(psk, { k => GCM(AES(k)) }, family: Some(EvpAeadFamily.AesGcm)),
            Some(Exception("crypto/aes: invalid key size ${psk.size}")))
    }
    return (AeadMetaCipher(psk, { k => GCM(AES(k)) }, family: Some(EvpAeadFamily.AesGcm)), None)
}

// NewChacha20Poly1305Cipher：CHACHA20-IETF-POLY1305（key 32）。
public func NewChacha20Poly1305Cipher(psk: Array<Byte>): (AeadMetaCipher, Option<Exception>) {
    if (psk.size != 32) {
        return (AeadMetaCipher(psk, { k => ChaCha20Poly1305(k) },
            family: Some(EvpAeadFamily.ChaChaPoly)), Some(Exception(keySizeErrorMessage(32))))
    }
    return (AeadMetaCipher(psk, { k => ChaCha20Poly1305(k) },
        family: Some(EvpAeadFamily.ChaChaPoly)), None)
}

// NewXchacha20Poly1305Cipher：XCHACHA20-IETF-POLY1305（key 32）。
public func NewXchacha20Poly1305Cipher(psk: Array<Byte>): (AeadMetaCipher, Option<Exception>) {
    if (psk.size != 32) {
        return (AeadMetaCipher(psk, { k => XChaCha20Poly1305(k) }),
            Some(Exception(keySizeErrorMessage(32))))
    }
    return (AeadMetaCipher(psk, { k => XChaCha20Poly1305(k) }), None)
}

// keySizeErrorMessage：对照 Go shadowaead.KeySizeError.Error()。
func keySizeErrorMessage(need: Int64): String {
    return "key size error: need ${need} bytes"
}

// AeadWriter：分块加密写出 [Seal(BE16(len))][Seal(payload)]，
// nonce 从全零起逐次小端 +1（每次 Seal 后自增，对照 Go shadowaead.Writer）。
// 空写 = 加密 [0,0] 长度块（snell 兼容，对照 Go "compatible with snell"）。
public class AeadWriter <: io.Writer {
    private let w: io.Writer
    private let aead: AEAD
    private let nonce: Array<Byte>
    private let writeLock: Mutex
    // 长度块明文与「长度块+载荷块」密文缓冲（按最大块预留，每连接一次）。
    private let lenBuf: Array<Byte>
    private let outBuf: Array<Byte>
    // Some ⇒ 就地封装（EVP）：两块密文直接写进 outBuf，不再有「Seal 返回值 + 拷回」。
    private let evp: Option<AeadEvp>
    private let slabW: Option<net.SlabConn>

    public init(w: io.Writer, aead: AEAD) {
        this.w = w
        this.aead = aead
        this.nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
        this.writeLock = Mutex()
        let tag = aead.Overhead()
        this.lenBuf = Array<Byte>(2, repeat: 0)
        this.outBuf = Array<Byte>(2 + tag + payloadSizeMask + tag, repeat: 0)
        this.evp = match (aead) {
            case x: AeadEvp => Some(x)
            case _ => None
        }
        this.slabW = net.SlabChain(w)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        writeLock.lock()
        try {
            return writeLocked(buffer, offset, length)
        } finally {
            writeLock.unlock()
        }
    }

    private func writeLocked(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
            if (length == 0) {
                // snell 兼容：空载荷也要写一个加密长度块 [0,0]
                lenBuf[0] = 0
                lenBuf[1] = 0
                var wn = Int64(0)
                match (evp) {
                    case Some(e) =>
                        wn = e.eng.SealInto(nonce, lenBuf, 0, 2, ssEmpty, 0, 0, outBuf, 0)
                    case None =>
                        let sealed = aead.Seal(nonce, lenBuf, ssEmpty)
                        outBuf[0..sealed.size] = sealed
                        wn = sealed.size
                }
                increment(nonce)
                let (_, err) = w.Write(outBuf, 0, wn)
                if (err.isSome()) {
                    return (0, err)
                }
                return (0, None)
            }
            let tag = aead.Overhead()
            var n: Int64 = 0
            while (n < length) {
                var nr = payloadSizeMask
                if (n + nr > length) {
                    nr = length - n
                }
                // 长度块：BE16(nr)
                lenBuf[0] = UInt8((UInt32(nr) >> 8) & 0xff)
                lenBuf[1] = UInt8(UInt32(nr) & 0xff)
                var at: Int64 = 0
                match (evp) {
                    case Some(e) =>
                        // 就地：长度块写在 0，载荷块紧接其后，全程零中间数组
                        at = e.eng.SealInto(nonce, lenBuf, 0, 2, ssEmpty, 0, 0, outBuf, 0)
                        increment(nonce)
                        at = at + e.eng.SealInto(nonce, buffer, offset + n, nr, ssEmpty, 0, 0,
                            outBuf, at)
                        increment(nonce)
                    case None =>
                        let sealedLen = aead.Seal(nonce, lenBuf, ssEmpty)
                        increment(nonce)
                        // 载荷块：直接取调用方缓冲的视图加密，省掉一次明文整块拷贝
                        let sealedPay = aead.Seal(nonce, buffer[(offset + n)..(offset + n + nr)],
                            ssEmpty)
                        increment(nonce)
                        outBuf[0..sealedLen.size] = sealedLen
                        outBuf[sealedLen.size..(sealedLen.size + sealedPay.size)] = sealedPay
                        at = sealedLen.size + sealedPay.size
                }
                // 对照 Go：长度块与载荷块同一次 Write 写出
                if (at != 2 + nr + 2 * tag) {
                    return (n, Some(Exception("ss: writer frame accounting drift ${at}")))
                }
                let (_, err) = w.Write(outBuf, 0, at)
                if (err.isSome()) {
                    return (n, err)
                }
                n += nr
            }
            return (n, None)
    }

    private func emitFrame(scratch: RawSlab, at: Int64): Option<Exception> {
        match (slabW) {
            case Some(sw) =>
                return sw.WriteSlab(scratch, at)
            case None =>
                if (at > outBuf.size) {
                    return Some(Exception("ss: writer frame exceeds out buffer"))
                }
                CopyRawToArray(scratch.ptr, outBuf, 0, at)
                let (_, err) = w.Write(outBuf, 0, at)
                return err
        }
    }

    // 堆外直写：帧直接封进 RelaySlab 再整帧交给内层 SlabConn，明文全程不进托管数组。
    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        if (length < 0 || length > slab.size) {
            return Some(IllegalArgumentException("ss: invalid slab write length ${length}"))
        }
        writeLock.lock()
        try {
            match (evp) {
                case Some(e) =>
                    let scratch = RelaySlabPool.Borrow()
                    try {
                        let tag = aead.Overhead()
                        let lenPlain = unsafe { scratch.ptr + ssLenPlainOff }
                        if (length == 0) {
                            unsafe {
                                lenPlain.write(UInt8(0))
                                (lenPlain + 1).write(UInt8(0))
                            }
                            let at = e.eng.SealRaw(nonce, lenPlain, 2, scratch.ptr)
                            increment(nonce)
                            return emitFrame(scratch, at)
                        }
                        var n: Int64 = 0
                        while (n < length) {
                            var nr = payloadSizeMask
                            if (n + nr > length) {
                                nr = length - n
                            }
                            unsafe {
                                lenPlain.write(UInt8((UInt32(nr) >> 8) & 0xff))
                                (lenPlain + 1).write(UInt8(UInt32(nr) & 0xff))
                            }
                            let at1 = e.eng.SealRaw(nonce, lenPlain, 2, scratch.ptr)
                            increment(nonce)
                            let at2 = e.eng.SealRaw(nonce,
                                unsafe { slab.ptr + n }, nr, unsafe { scratch.ptr + at1 })
                            increment(nonce)
                            let at = at1 + at2
                            if (at != 2 + nr + 2 * tag) {
                                return Some(Exception("ss: writer frame accounting drift ${at}"))
                            }
                            let werr = emitFrame(scratch, at)
                            if (werr.isSome()) {
                                return werr
                            }
                            n += nr
                        }
                        return None
                    } finally {
                        RelaySlabPool.Release(scratch)
                    }
                case None =>
                    let tmp = Array<Byte>(length, repeat: 0)
                    if (length > 0) {
                        CopyRawToArray(slab.ptr, tmp, 0, length)
                    }
                    let (_, err) = writeLocked(tmp, 0, length)
                    return err
            }
        } finally {
            writeLock.unlock()
        }
    }
}

// AeadReader：分块解密读取（对照 Go shadowaead.Reader）。
// size = (BE16 & payloadSizeMask)；size == 0 → "zero chunk"。
public class AeadReader <: io.Reader {
    private let reader: io.Reader
    private let aead: AEAD
    private let nonce: Array<Byte>
    // 三块复用缓冲：长度块密文（定长 2+tag）、载荷块密文、明文。
    // 明文缓冲可以直接当「未消费完的残留」用——下一次进解密分支时残留必已消费完
    // （have==false），所以不存在「边复用边被上层持有」的窗口。
    private let sealedLen: Array<Byte>
    private var sealedPay: Array<Byte>
    private var plain: Array<Byte>
    private var plainLen: Int64
    private var offset: Int64
    private var have: Bool
    private let tag: Int64
    private let evp: Option<AeadEvp>
    private let slabInner: Option<net.SlabConn>
    private let failMsg: String

    // nonceInit：服务端试解成功后从既有 nonce 状态继续（默认全零）。
    public init(reader: io.Reader, aead: AEAD, nonceInit!: Option<Array<Byte>> = None) {
        this.reader = reader
        this.aead = aead
        this.nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
        match (nonceInit) {
            case Some(n) =>
                let lim = if (n.size < this.nonce.size) { n.size } else { this.nonce.size }
                for (i in 0..lim) {
                    this.nonce[i] = n[i]
                }
            case None =>
                ()
        }
        let tag = aead.Overhead()
        this.sealedLen = Array<Byte>(2 + tag, repeat: 0)
        this.sealedPay = Array<Byte>(0, repeat: 0)
        this.plain = Array<Byte>(0, repeat: 0)
        this.plainLen = 0
        this.offset = 0
        this.have = false
        this.evp = match (aead) {
            case x: AeadEvp => Some(x)
            case _ => None
        }
        this.slabInner = net.SlabChain(reader)
        // 认证失败文案必须与各实现的 Open 逐字一致（上层日志/测试会比对）
        this.failMsg = match (aead) {
            case x: AeadEvp => x.failMsg
            case _: GCM => "crypto/cipher: message authentication failed"
            case _: XChaCha20Poly1305 => "xchacha20poly1305: message authentication failed"
            case _ => "chacha20poly1305: message authentication failed"
        }
        this.tag = tag
    }

    private func ensurePay(n: Int64): Unit {
        if (sealedPay.size < n) {
            sealedPay = Array<Byte>(n, repeat: 0)
        }
    }

    private func ensurePlain(n: Int64): Unit {
        if (plain.size < n) {
            plain = Array<Byte>(n, repeat: 0)
        }
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (have) {
            let avail = plainLen - this.offset
            let n = if (length < avail) { length } else { avail }
            buffer[offset..(offset + n)] = plain[this.offset..(this.offset + n)]
            this.offset += n
            if (this.offset == plainLen) {
                have = false
            }
            return (n, None)
        }

        // 长度块：2 + tag，缓冲常驻
        let (_, err) = io.ReadFull(reader, sealedLen, 0, sealedLen.size)
        if (err.isSome()) {
            return (0, err)
        }
        var lp = Int64(0)
        var oerr: Option<Exception> = None
        match (evp) {
            case Some(e) =>
                ensurePlain(2)
                match (e.eng.OpenInto(nonce, sealedLen, 0, sealedLen.size, ssEmpty, 0, 0, plain,
                    0)) {
                    case Some(got) => lp = got
                    case None => oerr = Some(Exception(failMsg))
                }
            case None =>
                let (p, e2) = aead.Open(nonce, sealedLen[0..sealedLen.size], ssEmpty)
                if (e2.isSome()) {
                    oerr = e2
                } else {
                    ensurePlain(Int64(p.size))
                    plain[0..p.size] = p
                    lp = p.size
                }
        }
        increment(nonce)
        if (oerr.isSome()) {
            return (0, oerr)
        }
        if (lp < 2) {
            return (0, Some(Exception("short length chunk")))
        }
        let size = ((Int64(plain[0]) << 8) + Int64(plain[1])) & payloadSizeMask
        if (size == 0) {
            return (0, Some(Exception("zero chunk")))
        }
        // 载荷块：size + tag
        let need = size + tag
        ensurePay(need)
        let (_, err2) = io.ReadFull(reader, sealedPay, 0, need)
        if (err2.isSome()) {
            return (0, err2)
        }
        var plen = Int64(0)
        var oerr2: Option<Exception> = None
        match (evp) {
            case Some(e) =>
                ensurePlain(size)
                match (e.eng.OpenInto(nonce, sealedPay, 0, need, ssEmpty, 0, 0, plain, 0)) {
                    case Some(got) => plen = got
                    case None => oerr2 = Some(Exception(failMsg))
                }
            case None =>
                let (p, e3) = aead.Open(nonce, sealedPay[0..need], ssEmpty)
                if (e3.isSome()) {
                    oerr2 = e3
                } else {
                    ensurePlain(Int64(p.size))
                    plain[0..p.size] = p
                    plen = p.size
                }
        }
        increment(nonce)
        if (oerr2.isSome()) {
            return (0, oerr2)
        }
        let n = if (length < plen) { length } else { plen }
        buffer[offset..(offset + n)] = plain[0..n]
        this.offset = n
        this.plainLen = plen
        this.have = n < plen
        return (n, None)
    }

    // 堆外直读：密文读进 RelaySlab、OpenRaw 直接解到调用方 slab.ptr；
    // 只有调用方 slab 小于单帧明文（或非 EVP/无 slab 内层）才走托管回退。
    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        if (slab.size <= 0) {
            return (0, None)
        }
        if (have) {
            let avail = plainLen - this.offset
            let n = if (slab.size < avail) { slab.size } else { avail }
            CopyArrayToRaw(plain, this.offset, slab.ptr, n)
            this.offset += n
            if (this.offset == plainLen) {
                have = false
            }
            return (n, None)
        }
        match (evp) {
            case Some(e) =>
                match (slabInner) {
                    case Some(si) =>
                        let scratch = RelaySlabPool.Borrow()
                        try {
                            let lenNeed = 2 + tag
                            let lerr = readFullSlabAt(si, scratch, 0, lenNeed)
                            if (lerr.isSome()) {
                                return (0, lerr)
                            }
                            var lp = Int64(0)
                            var oerr: Option<Exception> = None
                            match (e.eng.OpenRaw(nonce, scratch.ptr, lenNeed,
                                unsafe { scratch.ptr + ssLenPlainOff })) {
                                case Some(got) => lp = got
                                case None => oerr = Some(Exception(failMsg))
                            }
                            increment(nonce)
                            if (oerr.isSome()) {
                                return (0, oerr)
                            }
                            if (lp < 2) {
                                return (0, Some(Exception("short length chunk")))
                            }
                            let b0 = Int64(unsafe { (scratch.ptr + ssLenPlainOff).read() })
                            let b1 = Int64(unsafe { (scratch.ptr + ssLenPlainOff + 1).read() })
                            let size = ((b0 << 8) + b1) & payloadSizeMask
                            if (size == 0) {
                                return (0, Some(Exception("zero chunk")))
                            }
                            let need = size + tag
                            let perr = readFullSlabAt(si, scratch, 0, need)
                            if (perr.isSome()) {
                                return (0, perr)
                            }
                            if (slab.size >= size) {
                                var plen = Int64(0)
                                var oerr2: Option<Exception> = None
                                match (e.eng.OpenRaw(nonce, scratch.ptr, need, slab.ptr)) {
                                    case Some(got) => plen = got
                                    case None => oerr2 = Some(Exception(failMsg))
                                }
                                increment(nonce)
                                if (oerr2.isSome()) {
                                    return (0, oerr2)
                                }
                                return (plen, None)
                            }
                            let big = LargeSlabPool.Borrow()
                            try {
                                var plen = Int64(0)
                                var oerr2: Option<Exception> = None
                                match (e.eng.OpenRaw(nonce, scratch.ptr, need, big.ptr)) {
                                    case Some(got) => plen = got
                                    case None => oerr2 = Some(Exception(failMsg))
                                }
                                increment(nonce)
                                if (oerr2.isSome()) {
                                    return (0, oerr2)
                                }
                                ensurePlain(plen)
                                CopyRawToArray(big.ptr, plain, 0, plen)
                                let n = if (slab.size < plen) { slab.size } else { plen }
                                CopyArrayToRaw(plain, 0, slab.ptr, n)
                                this.offset = n
                                this.plainLen = plen
                                this.have = n < plen
                                return (n, None)
                            } finally {
                                LargeSlabPool.Release(big)
                            }
                        } finally {
                            RelaySlabPool.Release(scratch)
                        }
                    case None =>
                        let _ = 1
                }
            case None =>
                let _ = 1
        }
        let tmp = Array<Byte>(slab.size, repeat: 0)
        let (n, err) = Read(tmp, 0, slab.size)
        if (n > 0) {
            CopyArrayToRaw(tmp, 0, slab.ptr, n)
        }
        return (n, err)
    }
}

// increment：小端无符号整数自增，溢出回绕（对照 Go shadowaead.increment）。
func increment(b: Array<Byte>): Unit {
    for (i in 0..b.size) {
        b[i] = UInt8((UInt32(b[i]) + 1) & 0xff)
        if (b[i] != 0) {
            return
        }
    }
}

// AeadConn：net.Conn 的 AEAD 包装（对照 Go shadowaead.Conn）。
// 读向惰性：首 Read 读 salt → Decrypter → AeadReader；
// 写向惰性：首 Write 随机 salt → 写出 salt → Encrypter → AeadWriter。
public class AeadConn <: net.Conn & net.SlabConn & net.WithUpstream {
    private let conn: net.Conn
    private let cipher: AeadCipher
    private let slabInner: Option<net.SlabConn>
    private var r: Option<AeadReader>
    private var w: Option<AeadWriter>

    public init(conn: net.Conn, cipher: AeadCipher) {
        this.conn = conn
        this.cipher = cipher
        this.slabInner = net.SlabChain(conn)
        this.r = None
        this.w = None
    }

    private func initReader(): Option<Exception> {
        let saltSize = cipher.SaltSize()
        if (saltSize <= 0 || saltSize > LargeSlabSize) {
            return Some(Exception("shadowsocks: invalid salt size ${saltSize}"))
        }
        let salt = Array<Byte>(saltSize, repeat: 0)
        let err: Option<Exception> = match (slabInner) {
            case Some(si) =>
                let smallSlab = saltSize <= SmallSlabSize
                let slab = if (smallSlab) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
                try {
                    let rerr = readFullSlabAt(si, slab, 0, saltSize)
                    if (rerr.isSome()) {
                        rerr
                    } else {
                        CopyRawToArray(slab.ptr, salt, 0, saltSize)
                        None
                    }
                } finally {
                    if (smallSlab) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
                }
            case None =>
                let (_, e) = io.ReadFull(conn, salt, 0, saltSize)
                e
        }
        if (err.isSome()) {
            return err
        }
        let aead = cipher.Decrypter(salt)
        r = Some(AeadReader(conn, aead))
        return None
    }

    private func initWriter(): Option<Exception> {
        let saltSize = cipher.SaltSize()
        if (saltSize <= 0 || saltSize > LargeSlabSize) {
            return Some(Exception("shadowsocks: invalid salt size ${saltSize}"))
        }
        let salt = cryptoRand(saltSize)
        let aead = cipher.Encrypter(salt)
        let err: Option<Exception> = match (slabInner) {
            case Some(si) =>
                let smallSlab = saltSize <= SmallSlabSize
                let slab = if (smallSlab) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
                try {
                    CopyArrayToRaw(salt, 0, slab.ptr, saltSize)
                    si.WriteSlab(slab, saltSize)
                } finally {
                    if (smallSlab) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
                }
            case None =>
                let (_, we) = conn.Write(salt, 0, saltSize)
                we
        }
        if (err.isSome()) {
            return err
        }
        w = Some(AeadWriter(conn, aead))
        return None
    }

    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        if (r.isNone()) {
            let err = initReader()
            if (err.isSome()) {
                return (0, err)
            }
        }
        return (r.getOrThrow()).ReadSlab(slab)
    }

    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        if (w.isNone()) {
            let err = initWriter()
            if (err.isSome()) {
                return err
            }
        }
        return (w.getOrThrow()).WriteSlab(slab, length)
    }

    public func PendingSlab(slab: RawSlab): (Int64, Option<Exception>) {
        let _ = slab
        return (0, None)
    }

    public func OnSpliced(n: Int64, asRead: Bool): Unit {
        let _ = n
        let _ = asRead
    }

    public func NativePeer(): Option<net.NativeTcpConn> {
        return None
    }

    public func Upstream(): Any {
        return conn
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (r.isNone()) {
            let err = initReader()
            if (err.isSome()) {
                return (0, err)
            }
        }
        return (r.getOrThrow()).Read(buffer, offset, length)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (w.isNone()) {
            let err = initWriter()
            if (err.isSome()) {
                return (0, err)
            }
        }
        return (w.getOrThrow()).Write(buffer, offset, length)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// AeadPack：UDP 打包 salt || Seal(zeroNonce, plaintext)（对照 Go Pack；
// salt 随机生成）。
//
// salt 仍留独立小数组而不是「写进 out 再取 out[0..saltSize] 视图」：形参是
// AeadCipher 接口，SnellAeadCipher 在边界外、无法证明它不会攥住这个盐，
// 而就地封装紧接着就要覆写 out。32 字节的分配换掉一个跨实现的悬垂风险，值。
public func AeadPack(plaintext: Array<Byte>, cipher: AeadCipher): (Array<Byte>, Option<Exception>) {
    let salt = cryptoRand(cipher.SaltSize())
    let aead = cipher.Encrypter(salt)
    let overhead = aead.Overhead()
    let out = Array<Byte>(salt.size + plaintext.size + overhead, repeat: 0)
    out[0..salt.size] = salt
    match (aead) {
        // 就地：密文||tag 直接落在 salt 之后，省掉 sealed 中间数组与一次整包拷贝
        case x: AeadEvp =>
            let n = x.eng.SealInto(ssZeroNonce, plaintext, 0, Int64(plaintext.size), ssEmpty, 0, 0,
                out, Int64(salt.size))
            if (n != Int64(out.size) - Int64(salt.size)) {
                return (Array<Byte>(0, repeat: 0), Some(Exception("ss: pack frame drift ${n}")))
            }
        case _ =>
            let nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
            let sealed = aead.Seal(nonce, plaintext, ssEmpty)
            out[salt.size..(salt.size + sealed.size)] = sealed
    }
    return (out, None)
}

// AeadUnpack：UDP 解包（对照 Go Unpack；过短报 "short packet"）。
//
// 密文段不再拷成 body：仓颉的 arr[a..b] 在取值位置是**别名**（实测），传视图零成本，
// 而三个 AEAD 实现的 Open 都只读密文、明文写进自己新分配的缓冲。
public func AeadUnpack(pkt: Array<Byte>, cipher: AeadCipher): (Array<Byte>, Option<Exception>) {
    let saltSize = cipher.SaltSize()
    if (pkt.size < saltSize) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("short packet")))
    }
    let salt = Array<Byte>(saltSize, repeat: 0)
    salt[0..saltSize] = pkt[0..saltSize]
    let aead = cipher.Decrypter(salt)
    let overhead = aead.Overhead()
    if (pkt.size < saltSize + overhead) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("short packet")))
    }
    let ctOff = Int64(saltSize)
    let ctLen = Int64(pkt.size) - ctOff
    match (aead) {
        case x: AeadEvp =>
            let out = Array<Byte>(ctLen - overhead, repeat: 0)
            match (x.eng.OpenInto(ssZeroNonce, pkt, ctOff, ctLen, ssEmpty, 0, 0, out, 0)) {
                case Some(_) => (out, None)
                case None => (Array<Byte>(0, repeat: 0), Some(Exception(x.failMsg)))
            }
        case _ =>
            let nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
            return aead.Open(nonce, pkt[ctOff..pkt.size], ssEmpty)
    }
}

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
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.crypto.hkdfSHA1
import mutsumi_base.common.io
import mutsumi_base.common.net

// payloadSizeMask：单块明文上限（16K-1，对照 Go payloadSizeMask）。
public let payloadSizeMask: Int64 = 0x3FFF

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

// AeadMetaCipher：psk + makeAEAD 工厂（对照 Go metaCipher）。
public class AeadMetaCipher <: AeadCipher {
    private let psk: Array<Byte>
    private let makeAEAD: (Array<Byte>) -> AEAD

    public init(psk: Array<Byte>, makeAEAD: (Array<Byte>) -> AEAD) {
        this.psk = psk
        this.makeAEAD = makeAEAD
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
        let subkey = hkdfSHA1(salt, psk, ssSubkeyInfo, psk.size)
        return makeAEAD(subkey)
    }

    public func Decrypter(salt: Array<Byte>): AEAD {
        let subkey = hkdfSHA1(salt, psk, ssSubkeyInfo, psk.size)
        return makeAEAD(subkey)
    }
}

// NewAesGcmCipher：AES-128/192/256-GCM（key 16/24/32）。
public func NewAesGcmCipher(psk: Array<Byte>): (AeadMetaCipher, Option<Exception>) {
    if (psk.size != 16 && psk.size != 24 && psk.size != 32) {
        return (AeadMetaCipher(psk, { k => GCM(AES(k)) }),
            Some(Exception("crypto/aes: invalid key size ${psk.size}")))
    }
    return (AeadMetaCipher(psk, { k => GCM(AES(k)) }), None)
}

// NewChacha20Poly1305Cipher：CHACHA20-IETF-POLY1305（key 32）。
public func NewChacha20Poly1305Cipher(psk: Array<Byte>): (AeadMetaCipher, Option<Exception>) {
    if (psk.size != 32) {
        return (AeadMetaCipher(psk, { k => ChaCha20Poly1305(k) }),
            Some(Exception(keySizeErrorMessage(32))))
    }
    return (AeadMetaCipher(psk, { k => ChaCha20Poly1305(k) }), None)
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
    // 每连接复用一次：长度块明文与「长度块+载荷块」密文拼接缓冲（按最大块预留）。
    // Seal 仍按 AEAD 契约返回新数组，但明文不再另拷一份、拼接不再每块分配。
    private let lenBuf: Array<Byte>
    private let outBuf: Array<Byte>

    public init(w: io.Writer, aead: AEAD) {
        this.w = w
        this.aead = aead
        this.nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
        this.writeLock = Mutex()
        let tag = aead.Overhead()
        this.lenBuf = Array<Byte>(2, repeat: 0)
        this.outBuf = Array<Byte>(2 + tag + payloadSizeMask + tag, repeat: 0)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        writeLock.lock()
        try {
            if (length == 0) {
                // snell 兼容：空载荷也要写一个加密长度块 [0,0]
                let sealed = aead.Seal(nonce, zeroLen2(), emptyBytes())
                increment(nonce)
                let out = sealed
                let (_, err) = w.Write(out, 0, out.size)
                if (err.isSome()) {
                    return (0, err)
                }
                return (0, None)
            }
            var n: Int64 = 0
            while (n < length) {
                var nr = payloadSizeMask
                if (n + nr > length) {
                    nr = length - n
                }
                // 长度块：BE16(nr)
                lenBuf[0] = UInt8((UInt32(nr) >> 8) & 0xff)
                lenBuf[1] = UInt8(UInt32(nr) & 0xff)
                let sealedLen = aead.Seal(nonce, lenBuf, emptyBytes())
                increment(nonce)
                // 载荷块：直接对调用方缓冲的视图加密，省掉一次明文整块拷贝
                let sealedPay = aead.Seal(nonce, buffer[(offset + n)..(offset + n + nr)], emptyBytes())
                increment(nonce)
                // 对照 Go：长度块与载荷块同一次 Write 写出
                outBuf[0..sealedLen.size] = sealedLen[0..sealedLen.size]
                outBuf[sealedLen.size..(sealedLen.size + sealedPay.size)] =
                    sealedPay[0..sealedPay.size]
                let (_, err) = w.Write(outBuf, 0, sealedLen.size + sealedPay.size)
                if (err.isSome()) {
                    return (n, err)
                }
                n += nr
            }
            return (n, None)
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
    private var buf: Option<Array<Byte>>
    private var offset: Int64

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
        this.buf = None
        this.offset = 0
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (let Some(b) <- buf) {
            let avail = b.size - this.offset
            let n = if (length < avail) { length } else { avail }
            buffer[offset..(offset + n)] = b[this.offset..(this.offset + n)]
            this.offset += n
            if (this.offset == b.size) {
                this.buf = None
            }
            return (n, None)
        }

        let tag = aead.Overhead()
        // 长度块：2 + tag
        let sealedLen = Array<Byte>(2 + tag, repeat: 0)
        let (_, err) = io.ReadFull(reader, sealedLen, 0, sealedLen.size)
        if (err.isSome()) {
            return (0, err)
        }
        let (lenPlain, oerr) = aead.Open(nonce, sealedLen, emptyBytes())
        increment(nonce)
        if (oerr.isSome()) {
            return (0, Some(oerr.getOrThrow()))
        }
        if (lenPlain.size < 2) {
            return (0, Some(Exception("short length chunk")))
        }
        let size = ((Int64(lenPlain[0]) << 8) + Int64(lenPlain[1])) & payloadSizeMask
        if (size == 0) {
            return (0, Some(Exception("zero chunk")))
        }
        // 载荷块：size + tag
        let sealedPay = Array<Byte>(size + tag, repeat: 0)
        let (_, err2) = io.ReadFull(reader, sealedPay, 0, sealedPay.size)
        if (err2.isSome()) {
            return (0, err2)
        }
        let (plain, oerr2) = aead.Open(nonce, sealedPay, emptyBytes())
        increment(nonce)
        if (oerr2.isSome()) {
            return (0, Some(oerr2.getOrThrow()))
        }
        let n = if (length < plain.size) { length } else { plain.size }
        buffer[offset..(offset + n)] = plain[0..n]
        if (length >= plain.size) {
            return (n, None)
        }
        this.offset = n
        this.buf = Some(plain)
        return (n, None)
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

func zeroLen2(): Array<Byte> {
    let b = Array<Byte>(2, repeat: 0)
    b[0] = 0
    b[1] = 0
    return b
}

func emptyBytes(): Array<Byte> {
    return Array<Byte>(0, repeat: 0)
}

// AeadConn：net.Conn 的 AEAD 包装（对照 Go shadowaead.Conn）。
// 读向惰性：首 Read 读 salt → Decrypter → AeadReader；
// 写向惰性：首 Write 随机 salt → 写出 salt → Encrypter → AeadWriter。
public class AeadConn <: net.Conn {
    private let conn: net.Conn
    private let cipher: AeadCipher
    private var r: Option<AeadReader>
    private var w: Option<AeadWriter>

    public init(conn: net.Conn, cipher: AeadCipher) {
        this.conn = conn
        this.cipher = cipher
        this.r = None
        this.w = None
    }

    private func initReader(): Option<Exception> {
        let salt = Array<Byte>(cipher.SaltSize(), repeat: 0)
        let (_, err) = io.ReadFull(conn, salt, 0, salt.size)
        if (err.isSome()) {
            return err
        }
        let aead = cipher.Decrypter(salt)
        r = Some(AeadReader(conn, aead))
        return None
    }

    private func initWriter(): Option<Exception> {
        let salt = cryptoRand(cipher.SaltSize())
        let aead = cipher.Encrypter(salt)
        let (_, err) = conn.Write(salt, 0, salt.size)
        if (err.isSome()) {
            return err
        }
        w = Some(AeadWriter(conn, aead))
        return None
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

// AeadPack：UDP 打包 salt || Seal(zerNonce, plaintext)（对照 Go Pack；
// salt 随机生成）。
public func AeadPack(plaintext: Array<Byte>, cipher: AeadCipher): (Array<Byte>, Option<Exception>) {
    let salt = cryptoRand(cipher.SaltSize())
    let aead = cipher.Encrypter(salt)
    let nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
    let sealed = aead.Seal(nonce, plaintext, emptyBytes())
    let out = Array<Byte>(salt.size + sealed.size, repeat: 0)
    out[0..salt.size] = salt[0..salt.size]
    out[salt.size..(salt.size + sealed.size)] = sealed[0..sealed.size]
    return (out, None)
}

// AeadUnpack：UDP 解包（对照 Go Unpack；过短报 "short packet"）。
public func AeadUnpack(pkt: Array<Byte>, cipher: AeadCipher): (Array<Byte>, Option<Exception>) {
    let saltSize = cipher.SaltSize()
    if (pkt.size < saltSize) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("short packet")))
    }
    let salt = Array<Byte>(saltSize, repeat: 0)
    salt[0..saltSize] = pkt[0..saltSize]
    let aead = cipher.Decrypter(salt)
    if (pkt.size < saltSize + aead.Overhead()) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("short packet")))
    }
    let body = Array<Byte>(pkt.size - saltSize, repeat: 0)
    body[0..body.size] = pkt[saltSize..pkt.size]
    let nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
    return aead.Open(nonce, body, emptyBytes())
}

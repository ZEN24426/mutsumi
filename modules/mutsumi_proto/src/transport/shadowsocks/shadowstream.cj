package mutsumi_proto.transport.shadowsocks

// 对照 mihomo transport/shadowsocks/shadowstream/{cipher,stream,packet,chacha20}.go。
// 差异：
//   - Go 子包 → 单包（见 shadowaead.cj 头注）；
//   - [-] 原始 ChaCha20（metacubex/chacha 8 字节 nonce 老变体，现存 ss 服务器
//     极少使用）：CHACHA20 报不支持；CHACHA20-IETF/XCHACHA20 用
//     common.crypto.ChaCha20（IETF 12B nonce）+ hChaCha20 组合；
//   - Go pool 池化 → 直接分配；
//   - Writer 固定 2048 缓冲分块 → 一次性 XOR 后写出（线上字节等价，仅
//     缓冲策略差异）；
//   - Pack/Unpack 签名简化（同 shadowaead.cj）；
//   - ReadFrom/WriteTo 快捷路径 [-]（同 shadowaead.cj）。

import mutsumi_base.common.crypto.AES
import mutsumi_base.common.crypto.CFB
import mutsumi_base.common.crypto.CTR
import mutsumi_base.common.crypto.ChaCha20
import mutsumi_base.common.crypto.RC4
import mutsumi_base.common.crypto.Stream
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.md5.MD5
import mutsumi_base.common.io
import mutsumi_base.common.net

// StreamCipher 接口（对照 Go shadowstream.Cipher）。
public interface StreamCipher {
    func IVSize(): Int64

    func Encrypter(iv: Array<Byte>): Stream

    func Decrypter(iv: Array<Byte>): Stream
}

// AesCtrCipher：AES-CTR（IVSize 16，对照 Go shadowstream.AESCTR）。
public class AesCtrCipher <: StreamCipher {
    private let key: Array<Byte>

    public init(key: Array<Byte>) {
        this.key = key
    }

    public func IVSize(): Int64 {
        return 16
    }

    public func Encrypter(iv: Array<Byte>): Stream {
        return CTR(AES(key), iv)
    }

    public func Decrypter(iv: Array<Byte>): Stream {
        return CTR(AES(key), iv)
    }
}

// AesCfbCipher：AES-CFB（IVSize 16，对照 Go shadowstream.AESCFB）。
public class AesCfbCipher <: StreamCipher {
    private let key: Array<Byte>

    public init(key: Array<Byte>) {
        this.key = key
    }

    public func IVSize(): Int64 {
        return 16
    }

    public func Encrypter(iv: Array<Byte>): Stream {
        return CFB(AES(key), iv)
    }

    public func Decrypter(iv: Array<Byte>): Stream {
        return CFB(AES(key), iv, decrypt: true)
    }
}

// Rc4Md5Cipher：RC4-MD5（IVSize 16；key' = MD5(key || iv)，
// 对照 Go shadowstream.RC4MD5）。
public class Rc4Md5Cipher <: StreamCipher {
    private let key: Array<Byte>

    public init(key: Array<Byte>) {
        this.key = key
    }

    public func IVSize(): Int64 {
        return 16
    }

    private func deriveKey(iv: Array<Byte>): Array<Byte> {
        let h = MD5()
        h.write(key)
        h.write(iv)
        return h.finish()
    }

    public func Encrypter(iv: Array<Byte>): Stream {
        return RC4(deriveKey(iv))
    }

    public func Decrypter(iv: Array<Byte>): Stream {
        return RC4(deriveKey(iv))
    }
}

// Chacha20IetfCipher：CHACHA20-IETF 流密码（IVSize 12；
// 对照 Go shadowstream.Chacha20IETF，IETF 12B nonce 变体）。
public class Chacha20IetfCipher <: StreamCipher {
    private let key: Array<Byte>

    public init(key: Array<Byte>) {
        this.key = key
    }

    public func IVSize(): Int64 {
        return 12
    }

    public func Encrypter(iv: Array<Byte>): Stream {
        return ChaCha20(key, iv)
    }

    public func Decrypter(iv: Array<Byte>): Stream {
        return ChaCha20(key, iv)
    }
}

// Xchacha20Cipher：XCHACHA20 流密码（IVSize 24；
// 对照 Go shadowstream.Xchacha20：HChaCha20 派生子密钥后走 IETF 变体，
// 子 nonce = 4 零字节 + iv[16:24]，同 chachapoly derive 惯例）。
public class Xchacha20Cipher <: StreamCipher {
    private let key: Array<Byte>

    public init(key: Array<Byte>) {
        this.key = key
    }

    public func IVSize(): Int64 {
        return 24
    }

    private func newStream(iv: Array<Byte>): Stream {
        let subKey = ChaCha20.hChaCha20(key, slice(iv, 0, 16))
        let subNonce = Array<Byte>(12, repeat: 0)
        for (i in 0..8) {
            subNonce[4 + i] = iv[16 + i]
        }
        return ChaCha20(subKey, subNonce)
    }

    public func Encrypter(iv: Array<Byte>): Stream {
        return newStream(iv)
    }

    public func Decrypter(iv: Array<Byte>): Stream {
        return newStream(iv)
    }
}

// slice：数组切片工具（本包内用）。
func slice(src: Array<Byte>, from: Int64, to: Int64): Array<Byte> {
    let out = Array<Byte>(to - from, repeat: 0)
    for (i in from..to) {
        out[i - from] = src[i]
    }
    return out
}

// StreamWriter：流密码加密写出（对照 Go shadowstream.Writer；
// XOR 后写出，分块缓冲策略差异见头注，线上字节等价）。
public class StreamWriter <: io.Writer {
    private let w: io.Writer
    private let s: Stream

    public init(w: io.Writer, s: Stream) {
        this.w = w
        this.s = s
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let b = Array<Byte>(length, repeat: 0)
        for (i in 0..length) {
            b[i] = buffer[offset + i]
        }
        s.XORKeyStream(b, b)
        return w.Write(b, 0, b.size)
    }
}

// StreamReader：流密码解密读取（对照 Go shadowstream.Reader）。
public class StreamReader <: io.Reader {
    private let r: io.Reader
    private let s: Stream

    public init(r: io.Reader, s: Stream) {
        this.r = r
        this.s = s
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let (n, err) = r.Read(buffer, offset, length)
        if (err.isSome()) {
            return (0, err)
        }
        if (n > 0) {
            let b = slice(buffer, offset, offset + n)
            s.XORKeyStream(b, b)
            for (i in 0..n) {
                buffer[offset + i] = b[i]
            }
        }
        return (n, None)
    }
}

// StreamConnWrapper：net.Conn 的流密码包装（对照 Go shadowstream.Conn）。
// 读向惰性：首 Read 读 IV → Decrypter → StreamReader；
// 写向惰性：首 Write 随机 IV → 写出 IV → Encrypter → StreamWriter。
public class StreamConnWrapper <: net.Conn {
    private let conn: net.Conn
    private let cipher: StreamCipher
    private var r: Option<StreamReader>
    private var w: Option<StreamWriter>

    public init(conn: net.Conn, cipher: StreamCipher) {
        this.conn = conn
        this.cipher = cipher
        this.r = None
        this.w = None
    }

    private func initReader(): Option<Exception> {
        let iv = Array<Byte>(cipher.IVSize(), repeat: 0)
        let (_, err) = io.ReadFull(conn, iv, 0, iv.size)
        if (err.isSome()) {
            return err
        }
        r = Some(StreamReader(conn, cipher.Decrypter(iv)))
        return None
    }

    private func initWriter(): Option<Exception> {
        let iv = cryptoRand(cipher.IVSize())
        let (_, err) = conn.Write(iv, 0, iv.size)
        if (err.isSome()) {
            return err
        }
        w = Some(StreamWriter(conn, cipher.Encrypter(iv)))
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

// StreamPack：UDP 打包 iv || XOR(plaintext)（对照 Go shadowstream.Pack；
// iv 随机生成）。
public func StreamPack(plaintext: Array<Byte>, cipher: StreamCipher): (Array<Byte>, Option<Exception>) {
    let iv = cryptoRand(cipher.IVSize())
    let s = cipher.Encrypter(iv)
    let body = Array<Byte>(plaintext.size, repeat: 0)
    for (i in 0..plaintext.size) {
        body[i] = plaintext[i]
    }
    s.XORKeyStream(body, body)
    let out = Array<Byte>(iv.size + body.size, repeat: 0)
    for (i in 0..iv.size) {
        out[i] = iv[i]
    }
    for (i in 0..body.size) {
        out[iv.size + i] = body[i]
    }
    return (out, None)
}

// StreamUnpack：UDP 解包（对照 Go shadowstream.Unpack；过短报 "short packet"）。
public func StreamUnpack(pkt: Array<Byte>, cipher: StreamCipher): (Array<Byte>, Option<Exception>) {
    let ivSize = cipher.IVSize()
    if (pkt.size < ivSize) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("short packet")))
    }
    let iv = slice(pkt, 0, ivSize)
    let body = slice(pkt, ivSize, pkt.size)
    let s = cipher.Decrypter(iv)
    s.XORKeyStream(body, body)
    return (body, None)
}

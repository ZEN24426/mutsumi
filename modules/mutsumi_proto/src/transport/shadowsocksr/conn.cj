package mutsumi_proto.transport.shadowsocksr

// SSR 流密码连接：每方向独立 IV（写侧连接后立即发送 IV，读侧先读 IV），
// 不做 SS 的长度分帧（SSR 由 obfs/protocol 层负责语义）。

import std.sync.Mutex

import mutsumi_base.common.crypto.{Stream, cryptoRand}
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_proto.transport.shadowsocks.StreamCipher

func writeAll(conn: net.Conn, b: Array<Byte>, off: Int64, len: Int64): Option<Exception> {
    var o = off
    let end = off + len
    while (o < end) {
        let (n, e) = conn.Write(b, o, end - o)
        if (e.isSome()) { return e }
        if (n <= 0) { return Some(Exception("ssr: short write")) }
        o += n
    }
    return None
}

public class CipherConn <: net.Conn {
    private let raw: net.Conn
    private let cipher: StreamCipher
    private let writeMux: Mutex = Mutex()
    private var outStream: Option<Stream> = None
    private var inStream: Option<Stream> = None
    private var outIV: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var outIVSent: Bool = false

    public init(raw: net.Conn, cipher: StreamCipher) {
        this.raw = raw
        this.cipher = cipher
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (inStream.isNone()) {
            let ivSize = cipher.IVSize()
            let iv = Array<Byte>(ivSize, repeat: 0)
            let (_, re) = io.ReadFull(raw, iv, 0, ivSize)
            if (re.isSome()) { return (0, re) }
            inStream = Some(cipher.Decrypter(iv))
        }
        let (n, e) = raw.Read(b, offset, length)
        if (n <= 0) { return (n, e) }
        let src = Array<Byte>(n, repeat: 0)
        for (i in 0..n) { src[i] = b[offset + i] }
        let dst = Array<Byte>(n, repeat: 0)
        inStream.getOrThrow().XORKeyStream(dst, src)
        for (i in 0..n) { b[offset + i] = dst[i] }
        return (n, None)
    }

    public func PrepareOutIV(): Array<Byte> {
        writeMux.lock()
        try {
            if (outStream.isNone()) {
                let ivSize = cipher.IVSize()
                let iv = cryptoRand(ivSize)
                outIV = iv
                outStream = Some(cipher.Encrypter(iv))
            }
            return outIV
        } finally {
            writeMux.unlock()
        }
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        writeMux.lock()
        try {
            if (outStream.isNone()) {
                let ivSize = cipher.IVSize()
                let iv = cryptoRand(ivSize)
                outIV = iv
                outStream = Some(cipher.Encrypter(iv))
            }
            let src = Array<Byte>(length, repeat: 0)
            for (i in 0..length) { src[i] = b[offset + i] }
            let dst = Array<Byte>(length, repeat: 0)
            outStream.getOrThrow().XORKeyStream(dst, src)
            if (!outIVSent) {
                // IV 与首段密文合并到一次底层写，供 obfs 首包分组使用
                let combined = Array<Byte>(outIV.size + length, repeat: 0)
                for (i in 0..outIV.size) { combined[i] = outIV[i] }
                for (i in 0..length) { combined[outIV.size + i] = dst[i] }
                let we = writeAll(raw, combined, 0, combined.size)
                if (we.isSome()) { return (0, we) }
                outIVSent = true
            } else {
                let we = writeAll(raw, dst, 0, length)
                if (we.isSome()) { return (0, we) }
            }
            return (length, None)
        } finally {
            writeMux.unlock()
        }
    }

    public func Close(): Unit {
        raw.Close()
    }

    public func LocalAddr(): net.Addr {
        return raw.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return raw.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        raw.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        raw.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        raw.SetWriteDeadline(t)
    }
}
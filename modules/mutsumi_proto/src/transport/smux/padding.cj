package mutsumi_proto.transport.smux

// sing-mux padding（对齐 metacubex/sing-mux padding.go）。
// 握手 Version1 可携带整体 padding；流级前 16 次写各前插
//   [origDataLen BE16][paddingLen BE16] + data + 随机填充(256..767)，
// 读端前 16 次按同样头解析并跳过填充，之后直通。

import std.random.Random
import std.sync.Mutex

import mutsumi_base.common.io
import mutsumi_base.common.net

let kFirstPaddings: Int64 = 16

// 对齐 sing-mux padding.go：paddingLen = 256 + rand.Intn(512)
func randPaddingLen(): Int64 {
    return 256 + Int64(Random().nextUInt64() % UInt64(512))
}

public class PaddingConn <: net.Conn {
    private let inner: net.Conn
    private let wmux = Mutex()
    private var readPadding: Int64 = 0
    private var writePadding: Int64 = 0
    private var readRemaining: Int64 = 0
    private var paddingRemaining: Int64 = 0

    public init(inner: net.Conn) {
        this.inner = inner
    }

    func skip(n: Int64): Option<Exception> {
        let buf = Array<Byte>(512, repeat: 0)
        var left = n
        while (left > 0) {
            let want = if (left < 512) { left } else { 512 }
            let (rn, e) = this.inner.Read(buf, 0, want)
            if (e.isSome()) {
                return e
            }
            if (rn <= 0) {
                return Some(io.EOFException())
            }
            left -= rn
        }
        return None
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        while (true) {
            if (this.readRemaining > 0) {
                let want = if (length < this.readRemaining) { length } else { this.readRemaining }
                let (n, e) = this.inner.Read(b, offset, want)
                if (e.isSome()) {
                    return (0, e)
                }
                this.readRemaining -= n
                return (n, None)
            }
            if (this.paddingRemaining > 0) {
                let e = this.skip(this.paddingRemaining)
                if (e.isSome()) {
                    return (0, e)
                }
                this.paddingRemaining = 0
            }
            if (this.readPadding < kFirstPaddings) {
                let hdr = Array<Byte>(4, repeat: 0)
                let (_, he) = io.ReadFull(this.inner, hdr, 0, 4)
                if (he.isSome()) {
                    return (0, he)
                }
                let origSize = Int64(hdr[0]) << 8 | Int64(hdr[1])
                let padLen = Int64(hdr[2]) << 8 | Int64(hdr[3])
                var want = origSize
                if (length < want) {
                    want = length
                }
                let (n, e) = this.inner.Read(b, offset, want)
                if (e.isSome()) {
                    return (0, e)
                }
                this.readPadding += 1
                this.readRemaining = origSize - n
                this.paddingRemaining = padLen
                return (n, None)
            }
            return this.inner.Read(b, offset, length)
        }
        return (0, Some(io.EOFException()))
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        var sent: Int64 = 0
        while (sent < length) {
            let chunkLen = if (length - sent > 65535) { 65535 } else { length - sent }
            this.wmux.lock()
            try {
                if (this.writePadding < kFirstPaddings) {
                    let padLen = randPaddingLen()
                    let out = Array<Byte>(4 + chunkLen + padLen, repeat: 0)
                    out[0] = UInt8((UInt32(chunkLen) >> 8) & 0xff)
                    out[1] = UInt8(UInt32(chunkLen) & 0xff)
                    out[2] = UInt8((UInt32(padLen) >> 8) & 0xff)
                    out[3] = UInt8(UInt32(padLen) & 0xff)
                    for (i in 0..chunkLen) {
                        out[4 + i] = b[offset + sent + i]
                    }
                    let e = writeAll(this.inner, out)
                    if (e.isSome()) {
                        return (sent, e)
                    }
                    this.writePadding += 1
                } else {
                    let e = writeAll(this.inner, b[offset + sent..(offset + sent + chunkLen)])
                    if (e.isSome()) {
                        return (sent, e)
                    }
                }
                sent += chunkLen
            } finally {
                this.wmux.unlock()
            }
        }
        return (sent, None)
    }

    public func Close(): Unit {
        this.inner.Close()
    }

    public func LocalAddr(): net.Addr {
        return this.inner.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.inner.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.inner.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.inner.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.inner.SetWriteDeadline(t)
    }
}

package mutsumi_proto.transport.vmess

// 对照 mihomo transport/vmess/aead.go。
// 差异：
//   - Go pool 池化 → 直接分配；
//   - cipher.AEAD（GCM / chacha20poly1305）→ mutsumi_base.common.crypto.AEAD；
//   - nonce 拼接语义严格保留：BE16(count) || iv[2..12]（iv 为 16 字节
//     reqBodyIV/respBodyIV，前 2 字节被 count 覆盖——vmess 变体）；
//   - Write 并发防护：Go writeLock sync.Mutex → std.sync.Mutex。

import std.sync.Mutex

import mutsumi_base.common.crypto.AEAD
import mutsumi_base.common.crypto.GCM
import mutsumi_base.common.crypto.Shake128
import mutsumi_base.common.io

// aeadWriter：分帧写出 [BE16(len+overhead)][Seal(payload)]，nonce = BE16(count)||iv[2..12]。
public class AeadWriter <: io.Writer {
    private let w: io.Writer
    private let aead: AEAD
    private let iv: Array<Byte> // 16 字节
    private var count: UInt16
    private let writeLock: Mutex
    // vmess ChunkMasking：长度字段 ^ SHAKE128(nonce) 流（sing OptionChunkMasking）
    private let masker: Option<Shake128>

    public init(w: io.Writer, aead: AEAD, iv: Array<Byte>,
        masker!: Option<Shake128> = None) {
        this.w = w
        this.aead = aead
        this.iv = iv
        this.count = 0
        this.writeLock = Mutex()
        this.masker = masker
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        writeLock.lock()
        try {
            var n: Int64 = 0
            var lengthLeft = length
            while (true) {
                if (lengthLeft == 0) {
                    break
                }
                var readLen = chunkSize - aead.Overhead()
                if (lengthLeft < readLen) {
                    readLen = lengthLeft
                }
                let sealedSize = readLen + aead.Overhead()
                let nonce = nextNonce()
                count += 1
                let out = Array<Byte>(lenSize + sealedSize, repeat: 0)
                var lenField = UInt16(sealedSize)
                if (let Some(m) <- this.masker) {
                    lenField = lenField ^ m.ReadU16()
                }
                out[0] = UInt8((UInt32(lenField) >> 8) & 0xff)
                out[1] = UInt8(UInt32(lenField) & 0xff)
                let gcm = aead as GCM
                if (gcm.isSome()) {
                    // 零拷贝：密文与 tag 直接落入带长度前缀的帧缓冲
                    gcm.getOrThrow().SealInto(nonce, buffer, offset + n, readLen,
                        Array<Byte>(0, repeat: 0), out, lenSize)
                } else {
                    let payload = Array<Byte>(readLen, repeat: 0)
                    payload[0..readLen] = buffer[(offset + n)..(offset + n + readLen)]
                    let sealed = aead.Seal(nonce, payload, Array<Byte>(0, repeat: 0))
                    out[lenSize..(lenSize + sealed.size)] = sealed[0..sealed.size]
                }
                let (_, err) = w.Write(out, 0, out.size)
                if (err.isSome()) {
                    return (n, err)
                }
                n += readLen
                lengthLeft -= readLen
            }
            return (n, None)
        } finally {
            writeLock.unlock()
        }
    }

    // nonce = BE16(count) || iv[2..12]（Go aeadWriter.Write 内联语义）。
    private func nextNonce(): Array<Byte> {
        let nonce = Array<Byte>(12, repeat: 0)
        nonce[0] = UInt8((UInt32(count) >> 8) & 0xff)
        nonce[1] = UInt8(UInt32(count) & 0xff)
        for (i in 0..10) {
            nonce[2 + i] = iv[2 + i]
        }
        return nonce
    }
}

// aeadReader：分帧读取 [BE16(size)][sealed]，Open 后输出 payload；
// 解密块大于调用方缓冲时暂存剩余（buf/offset）。
public class AeadReader <: io.Reader {
    private let reader: io.Reader
    private let aead: AEAD
    private let iv: Array<Byte>
    private var buf: Option<Array<Byte>>
    private var offset: Int64
    private var count: UInt16
    private let sizeBuf: Array<Byte>
    private let masker: Option<Shake128>

    public init(reader: io.Reader, aead: AEAD, iv: Array<Byte>,
        masker!: Option<Shake128> = None) {
        this.reader = reader
        this.aead = aead
        this.iv = iv
        this.buf = None
        this.offset = 0
        this.count = 0
        this.sizeBuf = Array<Byte>(lenSize, repeat: 0)
        this.masker = masker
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

        let (_, err) = io.ReadFull(reader, sizeBuf, 0, lenSize)
        if (err.isSome()) {
            return (0, err)
        }

        var size = Int64(sizeBuf[0]) << 8 | Int64(sizeBuf[1])
        if (let Some(m) <- this.masker) {
            let h = m.ReadU16()
            size = Int64(UInt16(size) ^ h)
        }
        if (size > maxSize) {
            return (0, Some(Exception("buffer is larger than standard")))
        }

        let sealed = Array<Byte>(size, repeat: 0)
        let (_, err2) = io.ReadFull(reader, sealed, 0, size)
        if (err2.isSome()) {
            return (0, err2)
        }

        let nonce = Array<Byte>(12, repeat: 0)
        nonce[0] = UInt8((UInt32(count) >> 8) & 0xff)
        nonce[1] = UInt8(UInt32(count) & 0xff)
        for (i in 0..10) {
            nonce[2 + i] = iv[2 + i]
        }
        count += 1

        let (plain, oerr) = aead.Open(nonce, sealed, Array<Byte>(0, repeat: 0))
        if (oerr.isSome()) {
            return (0, Some(oerr.getOrThrow()))
        }
        let realLen = plain.size
        let n = if (length < realLen) { length } else { realLen }
        buffer[offset..(offset + n)] = plain[0..n]
        if (length >= realLen) {
            return (n, None)
        }
        this.offset = n
        this.buf = Some(plain)
        return (n, None)
    }
}

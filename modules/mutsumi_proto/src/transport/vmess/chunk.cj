package mutsumi_proto.transport.vmess

// 对照 mihomo transport/vmess/chunk.go。
// 差异：
//   - Go pool.Get/Put 池化 → 直接 Array 分配（池化是优化非语义）；
//   - Reader/Writer 实现 mutsumi_base.common.io 的 (n, err) 元组契约。

import mutsumi_base.common.io

public let lenSize: Int64 = 2
public let chunkSize: Int64 = 1 << 14   // 2 ** 14 == 16 * 1024
public let maxSize: Int64 = 17 * 1024 // 2 + chunkSize + aead.Overhead()

// chunkReader：按 [BE16 长度][数据] 分帧读取（security none 用）。
public class ChunkReader <: io.Reader {
    private let reader: io.Reader
    private var buf: Option<Array<Byte>>
    private var offset: Int64
    private let sizeBuf: Array<Byte>

    public init(reader: io.Reader) {
        this.reader = reader
        this.buf = None
        this.offset = 0
        this.sizeBuf = Array<Byte>(lenSize, repeat: 0)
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

        let size = Int64(sizeBuf[0]) << 8 | Int64(sizeBuf[1])
        if (size > maxSize) {
            return (0, Some(Exception("buffer is larger than standard")))
        }

        if (length >= size) {
            let (_, err2) = io.ReadFull(reader, buffer, offset, size)
            if (err2.isSome()) {
                return (0, err2)
            }
            return (size, None)
        }

        let b = Array<Byte>(size, repeat: 0)
        let (_, err3) = io.ReadFull(reader, b, 0, size)
        if (err3.isSome()) {
            return (0, err3)
        }
        let n = if (length < size) { length } else { size }
        buffer[offset..(offset + n)] = b[0..n]
        this.offset = n
        this.buf = Some(b)
        return (n, None)
    }
}

// chunkWriter：按 [BE16 长度][数据] 分帧写出（security none 用）。
public class ChunkWriter <: io.Writer {
    private let writer: io.Writer

    public init(writer: io.Writer) {
        this.writer = writer
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        var n: Int64 = 0
        var lengthLeft = length
        while (true) {
            if (lengthLeft == 0) {
                break
            }
            var readLen = chunkSize
            if (lengthLeft < chunkSize) {
                readLen = lengthLeft
            }
            let out = Array<Byte>(lenSize + readLen, repeat: 0)
            out[0] = UInt8((UInt32(readLen) >> 8) & 0xff)
            out[1] = UInt8(UInt32(readLen) & 0xff)
            out[lenSize..(lenSize + readLen)] = buffer[(offset + n)..(offset + n + readLen)]
            let (_, err) = writer.Write(out, 0, out.size)
            if (err.isSome()) {
                return (n, err)
            }
            n += readLen
            lengthLeft -= readLen
        }
        return (n, None)
    }
}

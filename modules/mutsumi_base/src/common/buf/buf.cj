package mutsumi_base.common.buf

import std.collection.ArrayList
import std.sync.{AtomicInt64, Mutex}

import mutsumi_base.common.io
import mutsumi_base.common.pool

public let BufferSize: Int64 = 8192
let packetBufferSize: Int64 = 65535
let relayBufferSize: Int64 = pool.RelayBufferSize

// 分片池：每片一把锁 + 三个桶。每片桶上限 = 原单桶上限 / 分片数，
// 总常驻量与分片前一致（8KB 桶 128 块、中继桶 64 块 = 2MB），只是把一把全局锁摊开。
let shardCount: Int64 = 16
let shardMask: Int64 = shardCount - 1
let maxPooledPerBucket: Int64 = 128 / shardCount
let maxPooledRelay: Int64 = 64 / shardCount

// 归还后 data 指向它：容量 0，任何读写都会立刻被 IsFull/Cap 拦住，不需要每次新分配。
let sharedEmptyData: Array<Byte> = Array<Byte>(0, repeat: 0)

let bufferUidCounter: AtomicInt64 = AtomicInt64(0)
let shardCursor: AtomicInt64 = AtomicInt64(0)

class PoolShard {
    let mu: Mutex = Mutex()
    let normal: ArrayList<Array<Byte>> = ArrayList<Array<Byte>>()
    let packet: ArrayList<Array<Byte>> = ArrayList<Array<Byte>>()
    let relay: ArrayList<Array<Byte>> = ArrayList<Array<Byte>>()

    // 调用方持锁
    func pop(list: ArrayList<Array<Byte>>): Option<Array<Byte>> {
        if (list.size == 0) {
            return None
        }
        let idx = list.size - 1
        let a = list.get(idx).getOrThrow()
        list.remove(idx..(idx + 1))
        return Some(a)
    }
}

func newShards(): Array<PoolShard> {
    let t = ArrayList<PoolShard>()
    for (_ in 0..shardCount) {
        t.add(PoolShard())
    }
    return t.toArray()
}

let shards: Array<PoolShard> = newShards()

func nextShardIdx(): Int64 {
    return shardCursor.fetchAdd(1) & shardMask
}

func bucketOf(sh: PoolShard, size: Int64): Option<ArrayList<Array<Byte>>> {
    if (size == BufferSize) {
        return Some(sh.normal)
    }
    if (size == packetBufferSize) {
        return Some(sh.packet)
    }
    if (size == relayBufferSize) {
        return Some(sh.relay)
    }
    return None
}

func capOf(size: Int64): Int64 {
    if (size == relayBufferSize) {
        return maxPooledRelay
    }
    return maxPooledPerBucket
}

// 取/还带同一分片号：缓冲在连接生命周期内固定在一片上，不会跨片互相挤。
func getPooled(shardIdx: Int64, size: Int64): Array<Byte> {
    let sh = shards[shardIdx]
    let bucket = bucketOf(sh, size)
    match (bucket) {
        case Some(list) =>
            sh.mu.lock()
            let got = sh.pop(list)
            sh.mu.unlock()
            match (got) {
                case Some(a) =>
                    return a
                case None => ()
            }
        case None => ()
    }
    return Array<Byte>(size, repeat: 0)
}

func putPooled(shardIdx: Int64, data: Array<Byte>, size: Int64): Unit {
    if (data.size != size) {
        return
    }
    let sh = shards[shardIdx]
    let bucket = bucketOf(sh, size)
    match (bucket) {
        case Some(list) =>
            sh.mu.lock()
            if (list.size < capOf(size)) {
                list.add(data)
            }
            sh.mu.unlock()
        case None => ()
    }
}

// Buffer 对齐 sing/common/buf.Buffer：
// 容量固定（绝不重新分配/搬运底层数组），保证 Bytes/Extend/ExtendHeader
// 等返回的切片视图在 Buffer 生命周期内始终有效（零拷贝传递的前提）。
// 写满后 Write* 返回 ErrShortBufferException，Extend* 越界直接抛异常。
public class Buffer {
    public let uid: Int64 = bufferUidCounter.fetchAdd(1)
    var data: Array<Byte>
    var start: Int64
    var end: Int64
    var allocatedSize: Int64
    var released: Bool = false
    // 取自哪个分片；-1 表示不入池（NewSize/With/As）
    var poolShard: Int64 = -1

    init(data: Array<Byte>, start: Int64, end: Int64, allocatedSize: Int64) {
        this.data = data
        this.start = start
        this.end = end
        this.allocatedSize = allocatedSize
    }

    public func Len(): Int64 {
        return end - start
    }

    public func Cap(): Int64 {
        return data.size
    }

    public func Start(): Int64 {
        return start
    }

    public func End(): Int64 {
        return end
    }

    public func IsEmpty(): Bool {
        return start >= end
    }

    public func IsFull(): Bool {
        return end >= data.size
    }

    public func Bytes(): Array<Byte> {
        return data[start..end]
    }

    public func Byte(index: Int64): Byte {
        return data[start + index]
    }

    public func SetByte(index: Int64, value: Byte): Unit {
        data[start + index] = value
    }

    // 返回自 start+n 起到 end 的切片视图
    public func From(n: Int64): Array<Byte> {
        return data[(start + n)..end]
    }

    // 返回自 start 起 n 字节的切片视图
    public func To(n: Int64): Array<Byte> {
        return data[start..(start + n)]
    }

    // 返回 [from, to) 区间的切片视图（相对 start）
    public func Range(from: Int64, to: Int64): Array<Byte> {
        return data[(start + from)..(start + to)]
    }

    public func FreeLen(): Int64 {
        return data.size - end
    }

    public func FreeBytes(): Array<Byte> {
        return data[end..data.size]
    }

    // 消费 from 字节（start += from）
    public func Advance(from: Int64): Unit {
        start += from
        if (end < start) {
            end = start
        }
    }

    // 在尾部预留 n 字节并返回其视图（容量不足抛异常，不扩容）
    public func Extend(n: Int64): Array<Byte> {
        if (n < 0) {
            throw IllegalArgumentException("buf: negative extend")
        }
        if (end + n > data.size) {
            throw IllegalArgumentException("buffer overflow: capacity ${data.size}, end ${end}, need ${n}")
        }
        let oldEnd = end
        end += n
        return data[oldEnd..end]
    }

    // 在头部预留 n 字节并返回其视图（start 不足抛异常）
    public func ExtendHeader(n: Int64): Array<Byte> {
        if (n < 0 || start < n) {
            throw IllegalArgumentException("buffer overflow: start ${start}, need ${n}")
        }
        start -= n
        return data[start..(start + n)]
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (IsEmpty()) {
            return (0, Some(io.EOFException()))
        }
        let n = minInt64(Len(), length)
        buffer[offset..(offset + n)] = data[start..(start + n)]
        start += n
        return (n, None)
    }

    public func ReadByte(): (Byte, Option<Exception>) {
        if (IsEmpty()) {
            let z: Byte = 0
            return (z, Some(io.EOFException()))
        }
        let b = data[start]
        start += 1
        return (b, None)
    }

    public func ReadBytes(n: Int64): (Array<Byte>, Option<Exception>) {
        if (n < 0 || end - start < n) {
            return (Array<Byte>(0, repeat: 0), Some(io.EOFException()))
        }
        let out = data[start..(start + n)]
        start += n
        return (out, None)
    }

    public func Write(p: Array<Byte>): (Int64, Option<Exception>) {
        if (p.size == 0) {
            return (0, None)
        }
        if (IsFull()) {
            return (0, Some(io.ErrShortBufferException()))
        }
        let n = minInt64(p.size, data.size - end)
        data[end..(end + n)] = p[0..n]
        end += n
        return (n, None)
    }

    public func WriteString(s: String): (Int64, Option<Exception>) {
        return Write(s.toArray())
    }

    public func WriteByte(b: Byte): Option<Exception> {
        if (IsFull()) {
            return Some(io.ErrShortBufferException())
        }
        data[end] = b
        end += 1
        return None
    }

    // 写入一个零字节
    public func WriteZero(): Option<Exception> {
        return WriteByte(0)
    }

    // 从 reader 读取一次（至多 FreeLen 字节）
    public func ReadOnceFrom(reader: io.Reader): (Int64, Option<Exception>) {
        if (IsFull()) {
            return (0, Some(io.ErrShortBufferException()))
        }
        let (n, err) = reader.Read(data, end, data.size - end)
        if (n > 0) {
            end += n
        }
        return (n, err)
    }

    // 从 reader 读满 size 字节（对齐 sing Buffer.ReadFullFrom）
    public func ReadFullFrom(reader: io.Reader, size: Int64): (Int64, Option<Exception>) {
        if (size < 0 || end + size > data.size) {
            return (0, Some(io.ErrShortBufferException()))
        }
        let (n, err) = io.ReadFull(reader, data, end, size)
        end += n
        return (n, err)
    }

    // 从 reader 至少读 min 字节（对齐 sing Buffer.ReadAtLeastFrom）
    public func ReadAtLeastFrom(reader: io.Reader, min: Int64): (Int64, Option<Exception>) {
        if (min <= 0) {
            return ReadOnceFrom(reader)
        }
        if (data.size - end < min) {
            return (0, Some(io.ErrShortBufferException()))
        }
        let (n, err) = io.ReadAtLeast(reader, data, end, min)
        end += n
        return (n, err)
    }

    // 持续读直到 EOF 或写满；EOF 视为正常结束（对齐 sing Buffer.ReadFrom 语义，
    // 差异：写满时保留已读字节数而非清零返回 ErrShortBuffer）
    public func ReadFrom(reader: io.Reader): (Int64, Option<Exception>) {
        var total: Int64 = 0
        while (end < data.size) {
            let (n, err) = reader.Read(data, end, data.size - end)
            if (n > 0) {
                end += n
                total += n
            }
            if (err.isSome()) {
                match (err) {
                    case Some(e) =>
                        if (!(e is io.EOFException)) {
                            return (total, Some(e))
                        }
                    case None => ()
                }
                return (total, None)
            }
            if (n <= 0) {
                return (total, None) // 防御：无进展且无错误
            }
        }
        return (total, None)
    }

    // 将缓冲内容整体写出到 writer（单次 Write，对齐 sing Buffer.WriteTo）
    public func WriteTo(writer: io.Writer): (Int64, Option<Exception>) {
        let (n, err) = writer.Write(data, start, end - start)
        if (n > 0) {
            start += n
        }
        return (n, err)
    }

    public func Reset(): Unit {
        start = 0
        end = 0
    }

    public func Truncate(n: Int64): Unit {
        if (n < 0) {
            throw IllegalArgumentException("buf: negative truncate")
        }
        if (n > Len()) {
            throw IllegalArgumentException("buf: truncate out of range")
        }
        end = start + n
    }

    public func Release(): Unit {
        if (released) {
            return
        }
        released = true
        if (poolShard >= 0) {
            putPooled(poolShard, data, allocatedSize)
        }
        data = sharedEmptyData
        start = 0
        end = 0
    }
}

func minInt64(a: Int64, b: Int64): Int64 {
    if (a < b) {
        return a
    }
    return b
}

public func New(): Buffer {
    let si = nextShardIdx()
    let b = Buffer(getPooled(si, BufferSize), 0, 0, BufferSize)
    b.poolShard = si
    return b
}

// TCP 中继专用：32KB 单块，摊薄每轮 read/write 的 syscall 次数。
// 注：不从中继分片池复用（Cangjie 1.2.1 GC 在跨连接复用 32KB 大数组时
// 会报 Invalid object/Check failed），每次新建数组由 GC 回收。
public func NewRelay(): Buffer {
    return Buffer(Array<Byte>(relayBufferSize, repeat: 0), 0, 0, relayBufferSize)
}

public func NewPacket(): Buffer {
    let si = nextShardIdx()
    let b = Buffer(getPooled(si, packetBufferSize), 0, 0, packetBufferSize)
    b.poolShard = si
    return b
}

public func NewSize(size: Int64): Buffer {
    if (size < 0) {
        throw IllegalArgumentException("buf: negative size")
    }
    return Buffer(Array<Byte>(size, repeat: 0), 0, 0, 0)
}

public func With(data: Array<Byte>): Buffer {
    return Buffer(data, 0, 0, 0)
}

public func As(data: Array<Byte>): Buffer {
    return Buffer(data, 0, data.size, 0)
}

public func ReleaseMulti(buffers: Array<Buffer>): Unit {
    for (b in buffers) {
        b.Release()
    }
}

public func Error(_: Any, err: Exception): Exception {
    return err
}

public func Must(errs: Array<Option<Exception>>): Unit {
    for (e in errs) {
        if (e.isSome()) {
            throw e.getOrThrow()
        }
    }
}

public func Must1<T>(result: T, err: Option<Exception>): T {
    if (err.isSome()) {
        throw err.getOrThrow()
    }
    return result
}

public func Must2<T, T2>(result: T, result2: T2, err: Option<Exception>): (T, T2) {
    if (err.isSome()) {
        throw err.getOrThrow()
    }
    return (result, result2)
}

package mutsumi_base.common.net

import mutsumi_base.common.buf
import mutsumi_base.common.pool.{RawSlab, CopyArrayToRaw}

private func min64(a: Int64, b: Int64): Int64 {
    if (a < b) {
        return a
    }
    return b
}

// BufferedReader 对齐 Go bufio.Reader 语义：
// - 粘性错误：fill 记录底层错误，缓冲读空后经 Read/Peek/Discard/ReadByte 报出并清除
// - (0, None) 无进展的底层读防御性地视为 EOF
// - 大块直读：缓冲已空且请求长度 >= buf.size 时直读底层，省掉一次填充与一次拷贝
public class BufferedReader <: Reader {
    private let rd: Reader
    private var buf: Array<Byte>
    private var r: Int64
    private var w: Int64
    private var err: Option<Exception>

    public init(rd: Reader, size: Int64) {
        this.rd = rd
        this.buf = Array<Byte>(size, repeat: 0)
        this.r = 0
        this.w = 0
        this.err = None
    }

    // 报出并清除粘性错误（对齐 bufio.Reader.readErr）
    private func readErr(): Option<Exception> {
        let e = err
        err = None
        return e
    }

    private func fill(): Unit {
        if (r > 0) {
            let n = w - r
            for (i in 0..n) {
                buf[i] = buf[r + i]
            }
            r = 0
            w = n
        }
        if (w >= buf.size) {
            return
        }
        let (n, e) = rd.Read(buf, w, buf.size - w)
        if (n > 0) {
            w += n
        }
        if (e.isSome()) {
            err = e
        } else if (n <= 0) {
            // 契约防御：无进展且无错误，视为 EOF
            err = Some(EOFException())
        }
    }

    public func Buffered(): Int64 {
        return w - r
    }

    // 把已缓冲但未消费的字节按原序倒进堆外块（至多 slab.size 字节）。
    // 缓冲为空时沿用 Read 的粘性错误语义：有历史错误就报出并清除，否则 (0, None)。
    public func DrainRaw(slab: RawSlab): (Int64, Option<Exception>) {
        if (r >= w) {
            return (0, readErr())
        }
        let n = min64(w - r, slab.size)
        CopyArrayToRaw(buf, r, slab.ptr, n)
        r += n
        return (n, None)
    }

    public func Read(p: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            if (r >= w && err.isSome()) {
                return (0, readErr())
            }
            return (0, None)
        }
        if (r < w) {
            let n = min64(w - r, length)
            p[offset..(offset + n)] = buf[r..(r + n)]
            r += n
            return (n, None)
        }
        // 缓冲已空：先报历史错误
        if (err.isSome()) {
            return (0, readErr())
        }
        // 大块直读（对齐 bufio.Reader.Read）：缓冲空且请求不小于内部缓冲时直读底层，
        // 省掉 fill 的填充拷贝。错误仍按粘性语义延后到无进展时再报。
        if (length >= buf.size) {
            let (n, e) = rd.Read(p, offset, length)
            if (e.isSome()) {
                err = e
            } else if (n <= 0) {
                err = Some(EOFException())
            }
            if (n > 0) {
                return (n, None)
            }
            return (0, readErr())
        }
        fill()
        if (r < w) {
            let n = min64(w - r, length)
            p[offset..(offset + n)] = buf[r..(r + n)]
            r += n
            return (n, None)
        }
        if (err.isSome()) {
            return (0, readErr())
        }
        return (0, Some(EOFException())) // 防御：fill 无进展
    }

    // Peek 预读 n 字节但不消费；不足 n 时返回 (可用字节, 错误)。
    // 需要超出内部缓冲的长度时会扩容内部缓冲。
    public func Peek(n: Int64): (Array<Byte>, Option<Exception>) {
        if (n < 0) {
            throw IllegalArgumentException("Peek: negative count")
        }
        if (n > buf.size) {
            let nb = Array<Byte>(n, repeat: 0)
            let buffered = w - r
            nb[0..buffered] = buf[r..(r + buffered)]
            buf = nb
            r = 0
            w = buffered
        }
        while (w - r < n && err.isNone()) {
            fill()
        }
        let avail = min64(w - r, n)
        let out = Array<Byte>(avail, repeat: 0)
        out[0..avail] = buf[r..(r + avail)]
        if (avail < n) {
            if (err.isSome()) {
                return (out, readErr())
            }
            return (out, Some(EOFException())) // 防御
        }
        return (out, None)
    }

    public func Discard(n: Int64): (Int64, Option<Exception>) {
        if (n < 0) {
            throw IllegalArgumentException("Discard: negative count")
        }
        var remain = n
        var skipped: Int64 = 0
        while (remain > 0) {
            if (r >= w) {
                if (err.isSome()) {
                    break
                }
                fill()
                if (r >= w) {
                    break
                }
            }
            let take = min64(w - r, remain)
            r += take
            remain -= take
            skipped += take
        }
        if (skipped < n) {
            if (err.isSome()) {
                return (skipped, readErr())
            }
            return (skipped, Some(EOFException()))
        }
        return (skipped, None)
    }

    public func ReadByte(): (Byte, Option<Exception>) {
        let z: Byte = 0
        if (r >= w) {
            if (err.isSome()) {
                return (z, readErr())
            }
            fill()
            if (r >= w) {
                if (err.isSome()) {
                    return (z, readErr())
                }
                return (z, Some(EOFException()))
            }
        }
        let b = buf[r]
        r += 1
        return (b, None)
    }

    public func UnreadByte(): Unit {
        if (r <= 0) {
            throw IllegalStateException("UnreadByte: no byte to unread")
        }
        r -= 1
    }
}

public class BufferedConn <: ExtendedConn & SlabConn & WriteCloser {
    private let conn: Conn
    private var r: BufferedReader
    private var peeked: Bool
    // 建壳时就把内层链验一遍：合格才允许堆外直传，不合格整条方向回退托管路径。
    private let slabInner: Option<SlabConn>

    init(conn: Conn, r: BufferedReader) {
        this.conn = conn
        this.r = r
        this.peeked = false
        this.slabInner = SlabChain(conn)
    }

    public func NativePeer(): Option<NativeTcpConn> {
        match (slabInner) {
            case Some(s) =>
                return s.NativePeer()
            case None =>
                return None
        }
    }

    // 堆外读：先把本壳已预读未消费的字节按原序倒进 slab（可能多轮，因为
    // Peek 会把内部缓冲扩到任意大），倒空后才转内层原生读。顺序不变、不丢尾。
    public func PendingSlab(slab: RawSlab): (Int64, Option<Exception>) {
        let (pending, derr) = r.DrainRaw(slab)
        if (pending > 0) {
            return (pending, None)
        }
        return (pending, derr)
    }

    public func OnSpliced(n: Int64, asRead: Bool): Unit {
        match (slabInner) {
            case Some(s) =>
                s.OnSpliced(n, asRead)
            case None =>
                let _ = 1
        }
    }

    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        let (pending, derr) = r.DrainRaw(slab)
        if (pending > 0) {
            return (pending, None)
        }
        if (derr.isSome()) {
            return (0, derr)
        }
        match (slabInner) {
            case Some(s) =>
                return s.ReadSlab(slab)
            case None =>
                return (0, Some(Exception("buffered conn: inner is not slab-capable")))
        }
    }

    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        match (slabInner) {
            case Some(s) =>
                return s.WriteSlab(slab, length)
            case None =>
                return Some(Exception("buffered conn: inner is not slab-capable"))
        }
    }

    public func Reader(): BufferedReader {
        return r
    }

    public func ResetPeeked(): Unit {
        peeked = false
    }

    public func Peeked(): Bool {
        return peeked
    }

    public func Peek(n: Int64): (Array<Byte>, Option<Exception>) {
        peeked = true
        return r.Peek(n)
    }

    public func Discard(n: Int64): (Int64, Option<Exception>) {
        return r.Discard(n)
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return r.Read(buffer, offset, length)
    }

    public func ReadByte(): (Byte, Option<Exception>) {
        return r.ReadByte()
    }

    public func UnreadByte(): Unit {
        r.UnreadByte()
    }

    public func Buffered(): Int64 {
        return r.Buffered()
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(buffer, offset, length)
    }

    // 半关闭必须逐层透传：任一壳层漏掉 CloseWrite，Relay 收尾就会退化成整条 Close，
    // 把另一方向还在跑的流量一并掐死。内层不支持时沿用原有"退化 Close"口径。
    public func CloseWrite(): Unit {
        match (conn as WriteCloser) {
            case Some(w) =>
                w.CloseWrite()
            case None =>
                Close()
        }
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): Addr {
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

    public func Upstream(): Any {
        return conn
    }

    public func ReaderReplaceable(): Bool {
        return r.Buffered() == 0
    }

    public func WriterReplaceable(): Bool {
        return true
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        if (r.Buffered() > 0) {
            let (_, err) = buffer.ReadOnceFrom(r)
            return err
        }
        let (_, err) = buffer.ReadOnceFrom(conn)
        return err
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        let (_, err) = buffer.WriteTo(conn)
        return err
    }
}

public func NewBufferedConn(c: Conn): BufferedConn {
    match (c as BufferedConn) {
        case Some(bc) =>
            return bc
        case None =>
            return BufferedConn(c, BufferedReader(c, 4096))
    }
}

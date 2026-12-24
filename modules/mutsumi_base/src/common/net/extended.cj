package mutsumi_base.common.net

import mutsumi_base.common.buf
import mutsumi_base.common.pool.RawSlab

public type ExtendedReader = Reader
public type ExtendedWriter = Writer

public interface ExtendedConn <: Conn & WithUpstream {
    func ReaderReplaceable(): Bool
    func WriterReplaceable(): Bool
    func ReadBuffer(buffer: buf.Buffer): Option<Exception>
    func WriteBuffer(buffer: buf.Buffer): Option<Exception>
}

class WrappedExtendedConn <: ExtendedConn & SlabConn & WriteCloser {
    private let conn: Conn
    // 纯转发壳层：不缓存、不改写字节，所以只要内层整链合格，本层就能直通堆外。
    private let slabInner: Option<SlabConn>

    init(conn: Conn) {
        this.conn = conn
        this.slabInner = SlabChain(conn)
    }

    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        match (slabInner) {
            case Some(s) =>
                return s.ReadSlab(slab)
            case None =>
                return (0, Some(Exception("net: wrapped conn is not slab capable")))
        }
    }

    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        match (slabInner) {
            case Some(s) =>
                return s.WriteSlab(slab, length)
            case None =>
                return Some(Exception("net: wrapped conn is not slab capable"))
        }
    }

    public func NativePeer(): Option<NativeTcpConn> {
        match (slabInner) {
            case Some(s) =>
                return s.NativePeer()
            case None =>
                return None
        }
    }

    public func PendingSlab(slab: RawSlab): (Int64, Option<Exception>) {
        match (slabInner) {
            case Some(s) =>
                return s.PendingSlab(slab)
            case None =>
                return (0, None)
        }
    }

    public func OnSpliced(n: Int64, asRead: Bool): Unit {
        match (slabInner) {
            case Some(s) =>
                s.OnSpliced(n, asRead)
            case None =>
                let _ = 1
        }
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Read(buffer, offset, length)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(buffer, offset, length)
    }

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
        return true
    }

    public func WriterReplaceable(): Bool {
        return true
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        let (_, err) = buffer.ReadOnceFrom(conn)
        return err
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        let (_, err) = buffer.WriteTo(conn)
        return err
    }
}

public func NewExtendedConn(c: Conn): ExtendedConn {
    return WrappedExtendedConn(c)
}

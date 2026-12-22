package mutsumi_base.common.net

import mutsumi_base.common.buf

public type ExtendedReader = Reader
public type ExtendedWriter = Writer

public interface ExtendedConn <: Conn & WithUpstream {
    func ReaderReplaceable(): Bool
    func WriterReplaceable(): Bool
    func ReadBuffer(buffer: buf.Buffer): Option<Exception>
    func WriteBuffer(buffer: buf.Buffer): Option<Exception>
}

class WrappedExtendedConn <: ExtendedConn {
    private let conn: Conn

    init(conn: Conn) {
        this.conn = conn
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Read(buffer, offset, length)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(buffer, offset, length)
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

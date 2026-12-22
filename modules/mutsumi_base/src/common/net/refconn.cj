package mutsumi_base.common.net

import mutsumi_base.common.buf

class refConn <: ExtendedConn {
    let conn: ExtendedConn
    let ref: Any

    init(conn: ExtendedConn, ref: Any) {
        this.conn = conn
        this.ref = ref
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(b, offset, length)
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
        return conn.ReadBuffer(buffer)
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        return conn.WriteBuffer(buffer)
    }
}

public func NewRefConn(conn: Conn, ref: Any): ExtendedConn {
    return refConn(NewExtendedConn(conn), ref)
}

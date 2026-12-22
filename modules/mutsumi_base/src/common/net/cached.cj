package mutsumi_base.common.net

import mutsumi_base.common.buf

private func min64(a: Int64, b: Int64): Int64 {
    if (a < b) {
        return a
    }
    return b
}

public class CachedConn <: ExtendedConn {
    let conn: ExtendedConn
    var data: Array<Byte>

    public init(c: Conn, data: Array<Byte>) {
        this.conn = NewExtendedConn(c)
        this.data = data
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (data.size > 0) {
            let n = min64(data.size, length)
            b[offset..(offset + n)] = data[0..n]
            data = data[n..data.size]
            return (n, None)
        }
        return conn.Read(b, offset, length)
    }

    public func ReadCached(): Option<buf.Buffer> {
        if (data.size > 0) {
            let d = data
            data = Array<Byte>(0, repeat: 0)
            return Some(buf.As(d))
        }
        return None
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
        return data.size == 0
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

public func NewCachedConn(c: Conn, data: Array<Byte>): CachedConn {
    return CachedConn(c, data)
}

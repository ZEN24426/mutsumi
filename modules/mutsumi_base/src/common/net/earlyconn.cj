package mutsumi_base.common.net

import mutsumi_base.common.buf
import mutsumi_base.common.once

class earlyConn <: ExtendedConn {
    let conn: ExtendedConn
    let resFunc: () -> Option<Exception>
    let resOnce: once.Once = once.Once()
    var resErr: Option<Exception> = None

    init(conn: ExtendedConn, resFunc: () -> Option<Exception>) {
        this.conn = conn
        this.resFunc = resFunc
    }

    public func Response(): Option<Exception> {
        resOnce.Do({ =>
            resErr = resFunc()
        })
        return resErr
    }

    public func Success(): Bool {
        return resOnce.Done() && resErr.isNone()
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let e = Response()
        if (e.isSome()) {
            return (0, e)
        }
        return conn.Read(b, offset, length)
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        let e = Response()
        if (e.isSome()) {
            return e
        }
        return conn.ReadBuffer(buffer)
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
        return Success()
    }

    public func ReaderPossiblyReplaceable(): Bool {
        return !Success()
    }

    public func WriterReplaceable(): Bool {
        return true
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        return conn.WriteBuffer(buffer)
    }
}

public func NewEarlyConn(c: Conn, f: () -> Option<Exception>): Conn {
    return earlyConn(NewExtendedConn(c), f)
}

package mutsumi_contract.common.callback

import mutsumi_base.common.buf
import mutsumi_base.common.net
import mutsumi_base.common.context
import mutsumi_contract.constant

class firstWriteCallBackConn <: constant.Conn {
    let conn: constant.Conn
    let callback: (Option<Exception>) -> Unit
    var written: Bool = false

    init(conn: constant.Conn, callback: (Option<Exception>) -> Unit) {
        this.conn = conn
        this.callback = callback
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let (n, err) = conn.Write(b, offset, length)
        if (!written) {
            written = true
            callback(err)
        }
        return (n, err)
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        let err = conn.WriteBuffer(buffer)
        if (!written) {
            written = true
            callback(err)
        }
        return err
    }

    public func Upstream(): Any {
        return conn
    }

    public func WriterReplaceable(): Bool {
        return written
    }

    public func ReaderReplaceable(): Bool {
        return true
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Read(b, offset, length)
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        return conn.ReadBuffer(buffer)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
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

    public func Chains(): constant.Chain {
        return conn.Chains()
    }

    public func ProviderChains(): constant.Chain {
        return conn.ProviderChains()
    }

    public func AppendToChains(adapter: constant.ProxyAdapter): Unit {
        conn.AppendToChains(adapter)
    }

    public func RemoteDestination(): String {
        return conn.RemoteDestination()
    }
}

public func NewFirstWriteCallBackConn(c: constant.Conn, callback: (Option<Exception>) -> Unit): constant.Conn {
    return firstWriteCallBackConn(c, callback)
}

// closeCallbackConn：Close 时触发一次回调（对齐 common/callback/close_callback.go）。
// closeOnce 语义用 closed 标志实现（Cangjie 无 sync.Once，此处回调幂等）。
class closeCallbackConn <: constant.Conn {
    let conn: constant.Conn
    let closeFunc: () -> Unit
    var closed: Bool = false

    init(conn: constant.Conn, closeFunc: () -> Unit) {
        this.conn = conn
        this.closeFunc = closeFunc
    }

    public func Close(): Unit {
        if (!closed) {
            closed = true
            closeFunc()
        }
        conn.Close()
    }

    public func ReaderReplaceable(): Bool {
        return true
    }

    public func WriterReplaceable(): Bool {
        return true
    }

    public func Upstream(): Any {
        return conn
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Read(b, offset, length)
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        return conn.ReadBuffer(buffer)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(b, offset, length)
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        return conn.WriteBuffer(buffer)
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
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

    public func Chains(): constant.Chain {
        return conn.Chains()
    }

    public func ProviderChains(): constant.Chain {
        return conn.ProviderChains()
    }

    public func AppendToChains(adapter: constant.ProxyAdapter): Unit {
        conn.AppendToChains(adapter)
    }

    public func RemoteDestination(): String {
        return conn.RemoteDestination()
    }
}

public func NewCloseCallbackConn(conn: constant.Conn, callback: () -> Unit): constant.Conn {
    return closeCallbackConn(conn, callback)
}

// closeCallbackPacketConn：PacketConn 的 Close 回调包装。
class closeCallbackPacketConn <: constant.PacketConn {
    let conn: constant.PacketConn
    let closeFunc: () -> Unit
    var closed: Bool = false

    init(conn: constant.PacketConn, closeFunc: () -> Unit) {
        this.conn = conn
        this.closeFunc = closeFunc
    }

    public func Close(): Unit {
        if (!closed) {
            closed = true
            closeFunc()
        }
        conn.Close()
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        return conn.ReadFrom(buffer, offset, length)
    }

    public func WaitReadFrom(): net.WaitReadFromResult {
        return conn.WaitReadFrom()
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        return conn.WriteTo(buffer, offset, length, addr)
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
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

    public func Chains(): constant.Chain {
        return conn.Chains()
    }

    public func ProviderChains(): constant.Chain {
        return conn.ProviderChains()
    }

    public func AppendToChains(adapter: constant.ProxyAdapter): Unit {
        conn.AppendToChains(adapter)
    }

    public func RemoteDestination(): String {
        return conn.RemoteDestination()
    }

    public func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Unit {
        conn.ResolveUDP(ctx, metadata)
    }
}

public func NewCloseCallbackPacketConn(conn: constant.PacketConn, callback: () -> Unit): constant.PacketConn {
    return closeCallbackPacketConn(conn, callback)
}

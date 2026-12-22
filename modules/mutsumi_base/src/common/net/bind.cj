package mutsumi_base.common.net

// 对照 mihomo common/net/bind.go。
// NewBindPacketConn：将 PacketConn + 固定远端地址包装为面向连接的 Conn
// （Read 丢弃来源地址、Write 固定发往 rAddr），供 wireguard outbound 等
// 需要 UDP 模拟流的场景使用。

class bindPacketConn <: Conn {
    private let epc: EnhancePacketConn
    private let rAddr: Addr

    init(pc: PacketConn, rAddr: Addr) {
        this.epc = NewEnhancePacketConn(pc)
        this.rAddr = rAddr
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let (n, _, err) = this.epc.ReadFrom(buffer, offset, length)
        return (n, err)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.epc.WriteTo(buffer, offset, length, this.rAddr)
    }

    public func Close(): Unit {
        this.epc.Close()
    }

    public func LocalAddr(): Addr {
        return this.epc.LocalAddr()
    }

    public func RemoteAddr(): Addr {
        return this.rAddr
    }

    public func SetDeadline(t: Int64): Unit {
        this.epc.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.epc.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.epc.SetWriteDeadline(t)
    }
}

public func NewBindPacketConn(pc: PacketConn, rAddr: Addr): Conn {
    return bindPacketConn(pc, rAddr)
}

package mutsumi_base.common.net

// 对照 mihomo common/net/packet（packet.go / packet_sing.go）。
// 作用：将任意 PacketConn 包装为 EnhancePacketConn（提供 WaitReadFrom
// 语义：pool 缓冲分配 + 数据报读取 + Put 回收闭包）。
// 底层已是 EnhancePacketConn 时原样返回；Go 版对 *net.UDPConn 的
// syscall 零拷贝特化在 MiaoMeng 侧由 socket 适配层自行实现，此处不区分。

import mutsumi_base.common.pool

class EnhancePacketConnImpl <: EnhancePacketConn {
    private let pc: PacketConn

    init(pc: PacketConn) {
        this.pc = pc
    }

    public func WaitReadFrom(): WaitReadFromResult {
        let readBuf = pool.Get(pool.UDPBufferSize)
        let put: () -> Unit = { => let _ = pool.Put(readBuf) }
        let (n, addr, err) = this.pc.ReadFrom(readBuf, 0, pool.UDPBufferSize)
        if (n > 0) {
            return WaitReadFromResult(readBuf[0..n], put, addr, err)
        }
        let _ = pool.Put(readBuf)
        return WaitReadFromResult(Array<Byte>(0, repeat: 0), { => }, addr, err)
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Addr, Option<Exception>) {
        return this.pc.ReadFrom(buffer, offset, length)
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: Addr): (Int64, Option<Exception>) {
        return this.pc.WriteTo(buffer, offset, length, addr)
    }

    public func LocalAddr(): Addr {
        return this.pc.LocalAddr()
    }

    public func Close(): Unit {
        this.pc.Close()
    }

    public func SetDeadline(t: Int64): Unit {
        this.pc.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.pc.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.pc.SetWriteDeadline(t)
    }
}

public func NewEnhancePacketConn(pc: PacketConn): EnhancePacketConn {
    if (let Some(e) <- (pc as EnhancePacketConn)) {
        return e
    }
    return EnhancePacketConnImpl(pc)
}

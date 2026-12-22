package mutsumi_proto.transport.vless

// 对照 mihomo transport/vless/packet.go。
// PacketConn：UDP over vless 的长度前缀帧（[BE16 len][payload]）。
// 连接型语义：WriteTo 忽略 addr（目标由 vless 请求头承载），写长度前缀帧；
// ReadFrom 读长度前缀帧，addr 恒为构造时的 rAddr。

import mutsumi_base.common.io
import mutsumi_base.common.net

public class vlessPacketConn <: net.PacketConn {
    private let conn: net.Conn
    private let rAddr: net.Addr

    public init(conn: net.Conn, rAddr: net.Addr) {
        this.conn = conn
        this.rAddr = rAddr
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        let lenBuf = Array<Byte>(2, repeat: 0)
        lenBuf[0] = UInt8((UInt32(length) >> 8) & 0xff)
        lenBuf[1] = UInt8(UInt32(length) & 0xff)
        let err1 = writeAll(conn, lenBuf)
        if (err1.isSome()) {
            return (0, err1)
        }
        // 帧载荷直写（绕开 Array 切片拷贝：直接写 buffer 的 offset..length 段）
        let (_, err2) = conn.Write(buffer, offset, length)
        if (err2.isSome()) {
            return (0, err2)
        }
        return (length, None)
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64,
        length: Int64): (Int64, net.Addr, Option<Exception>) {
        let lenBuf = Array<Byte>(2, repeat: 0)
        let (_, err) = io.ReadFull(conn, lenBuf, 0, 2)
        if (err.isSome()) {
            return (0, rAddr, err)
        }
        let pktLen = Int64(lenBuf[0]) << 8 | Int64(lenBuf[1])
        if (length < pktLen) {
            return (0, rAddr, Some(Exception("short buffer")))
        }
        let (n, rerr) = io.ReadFull(conn, buffer, offset, pktLen)
        if (rerr.isSome()) {
            return (n, rAddr, rerr)
        }
        return (n, rAddr, None)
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

    public func Close(): Unit {
        conn.Close()
    }
}

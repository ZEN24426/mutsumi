package mutsumi_inbound.listener.vless

// 对齐 mihomo listener/sing_vless/service.go 的 serverConn/serverPacketConn（批 37）。
//
// 差异：
//   - Go serverConn 内嵌 N.ExtendedConn（FrontHeadroom/ReadWaiter 等缓冲池钩子），
//     Cangjie 侧直接实现 net.Conn（首写前缀响应头 [Ver 0x00, 0x00]）
//   - Go serverPacketConn（ReadWaiter/ReadFrom/WriteTo/ReadPacket/WritePacket 五套
//     读形态）→ Cangjie 侧读循环在 server.cj handleUDPConn 内联，本文件仅承载
//     Packet（tunnel.HandleUDPPacket 载荷）与帧写出 helper
//   - WriteTo 的 addr 参数被上游忽略（目标固定为请求头 destination），本实现同

import std.sync.Mutex

import mutsumi_base.common.net
import mutsumi_contract.constant

// VlessServerConn：TCP 服务端连接包装（响应头由 NewConnection 统一预写）。
public class VlessServerConn <: net.Conn {
    private let inner: net.Conn

    init(inner!: net.Conn) {
        this.inner = inner
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.inner.Read(buffer, offset, length)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.inner.Write(buffer, offset, length)
    }

    public func Close(): Unit {
        this.inner.Close()
    }

    public func LocalAddr(): net.Addr {
        return this.inner.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.inner.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.inner.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.inner.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.inner.SetWriteDeadline(t)
    }
}

// Packet：vless UDP 入站包（tunnel.HandleUDPPacket 载荷）。
// WriteBack 写 [BE16 len][payload] 帧（目标固定，addr 参数忽略——上游 serverPacketConn.WriteTo 同）。
class Packet <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let conn: net.Conn
    private let writeMu: Mutex
    private let rAddr: net.Addr
    private let inAddr: net.Addr
    private let payload: Array<Byte>

    init(conn!: net.Conn, writeMu!: Mutex, rAddr!: net.Addr, inAddr!: net.Addr,
        payload!: Array<Byte>) {
        this.conn = conn
        this.writeMu = writeMu
        this.rAddr = rAddr
        this.inAddr = inAddr
        this.payload = payload
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    // WriteBack 以 addr 为源（ip, port）写回 UDP 报文（vless UDP 帧：[BE16 len][payload]）。
    // 差异：Go net.Addr 可 nil 校验；Cangjie 接口非空，省略。
    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        this.writeMu.lock()
        try {
            let out = Array<Byte>(2 + b.size, repeat: 0)
            out[0] = UInt8((b.size >> 8) & 0xFF)
            out[1] = UInt8(b.size & 0xFF)
            for (i in 0..b.size) {
                out[2 + i] = b[i]
            }
            let (n, err) = this.conn.Write(out, 0, out.size)
            if (err.isSome()) {
                return (0, err)
            }
            return (b.size, None)
        } finally {
            this.writeMu.unlock()
        }
    }

    // LocalAddr：UDP 包的来源 IP/Port（SNAT 键：CustomAddr(uuid)）。
    public func LocalAddr(): net.Addr {
        return this.rAddr
    }

    public func Drop(): Unit {
    }

    public func InAddr(): net.Addr {
        return this.inAddr
    }
}

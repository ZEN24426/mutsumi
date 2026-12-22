package mutsumi_inbound.listener.tunnel

// 对齐 mihomo listener/tunnel/packet.go（LT UDP 回包，无 SOCKS 头，目标恒定）。

import mutsumi_base.common.net
import mutsumi_base.common.pool
import mutsumi_contract.constant

class PacketImpl <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let pc: net.PacketConn
    private let rAddr: net.Addr
    private var payload: Array<Byte>

    init(pc: net.PacketConn, rAddr: net.Addr, payload: Array<Byte>) {
        this.pc = pc
        this.rAddr = rAddr
        this.payload = payload
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    // WriteBack write UDP packet with source(ip, port) = `addr`
    // 注：与 socks 包不同，LT 的 WriteBack 不加 SOCKS 头（目标在 NewUDP 时固定）。
    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        return this.pc.WriteTo(b, 0, b.size, this.rAddr)
    }

    // LocalAddr returns the source IP/Port of UDP Packet
    public func LocalAddr(): net.Addr {
        return this.rAddr
    }

    public func Drop(): Unit {
        let _ = pool.Put(this.payload)
        this.payload = Array<Byte>(0, repeat: 0)
    }

    public func InAddr(): net.Addr {
        return this.pc.LocalAddr()
    }
}

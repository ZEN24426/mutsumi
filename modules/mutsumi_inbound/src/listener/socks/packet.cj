package mutsumi_inbound.listener.socks

// 对齐 mihomo listener/socks/utils.go 的 packet 结构（UDP 回包加 SOCKS5 头）。

import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

class socksPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let pc: net.PacketConn
    private let rAddr: net.Addr
    private var payload: Array<Byte>
    private var putFn: Option<() -> Unit>

    init(pc!: net.PacketConn, rAddr!: net.Addr, payload!: Array<Byte>, put!: () -> Unit) {
        this.pc = pc
        this.rAddr = rAddr
        this.payload = payload
        this.putFn = Some(put)
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    // WriteBack：以 addr 为源（ip, port）写回 UDP 报文（加 SOCKS5 UDP 头）。
    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        match (socks5.ParseAddrToSocksAddr(addr)) {
            case Some(socksAddr) =>
                let (packet, err) = socks5.EncodeUDPPacket(socksAddr, b)
                if (err.isSome()) {
                    return (0, err)
                }
                return this.pc.WriteTo(packet, 0, packet.size, this.rAddr)
            case None =>
                return (0, Some(socks5.ErrAddressNotSupported))
        }
    }

    // LocalAddr：UDP 包的来源 IP/Port。
    public func LocalAddr(): net.Addr {
        return this.rAddr
    }

    public func Drop(): Unit {
        match (this.putFn) {
            case Some(put) =>
                put()
                this.putFn = None
            case None =>
                ()
        }
        this.payload = Array<Byte>(0, repeat: 0)
    }

    public func InAddr(): net.Addr {
        return this.pc.LocalAddr()
    }
}

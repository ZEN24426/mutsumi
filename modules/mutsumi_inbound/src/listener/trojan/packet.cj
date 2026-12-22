package mutsumi_inbound.listener.trojan

// 对齐 mihomo listener/trojan/packet.go。
// 差异：Go put 回收闭包 → WaitReadFromResult.Put 已在 handleConn 循环消费，
// 本类仅持数据快照；InAddr 透传 pc.LocalAddr()。

import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_proto.transport.trojan

// Packet：trojan UDP 入站包（tunnel.HandleUDPPacket 载荷）。
class Packet <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let pc: trojan.PacketConn
    private let rAddr: net.Addr
    private let payload: Array<Byte>

    init(pc!: trojan.PacketConn, rAddr!: net.Addr, payload!: Array<Byte>) {
        this.pc = pc
        this.rAddr = rAddr
        this.payload = payload
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    // WriteBack 以 addr 为源（ip, port）写回 UDP 报文（trojan 帧封装由 pc.WriteTo 完成）。
    // 差异：Go net.Addr 可 nil 校验；Cangjie 接口非空，省略。
    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        return this.pc.WriteTo(b, 0, b.size, addr)
    }

    // LocalAddr：UDP 包的来源 IP/Port（SNAT 键：CustomAddr(uuid)）。
    public func LocalAddr(): net.Addr {
        return this.rAddr
    }

    public func Drop(): Unit {
    }

    public func InAddr(): net.Addr {
        return this.pc.LocalAddr()
    }
}

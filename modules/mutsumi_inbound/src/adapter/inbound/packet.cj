package mutsumi_inbound.adapter.inbound

// 批 178（#123 边 3 / 任务 #134）：定义已下沉 `mutsumi_proto.transport.socks5`（与 `transport.smux` 同属
// mutsumi-proto）。本件只留"再导出别名 + 单行转调壳"，为的是让 25 个 import 者的 108 处 `inbound.*`
// 限定名零改动 —— Cangjie 的包不会自动再导出 import 进来的类型，别名必须显式写；实测与判据口径见
// records/EDGE3-VISIBILITY-133.md（含坑 562：别名只消源码边、不消符号边）。

import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

// NewPacket：PacketAdapter 生成器（UDP 入站）。实现体在 `transport/socks5/packet.cj`。
public func NewPacket(target: socks5.Addr, packet: constant.UDPPacket, source: constant.Type,
    additions: Array<Addition>): (constant.UDPPacket, constant.Metadata) {
    return socks5.NewPacket(target, packet, source, additions)
}


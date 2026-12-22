package mutsumi_proto.transport.socks5

// 批 178（#123 边 3 / 任务 #134）自 `adapter/inbound` 下沉至此：本包与 `transport.smux` 同属
// mutsumi-proto，smux 侧因此不再向上引 `adapter.inbound`（判据见 records/EDGE3-VISIBILITY-133.md §九）。

// 对齐 mihomo adapter/inbound/packet.go。

import mutsumi_base.common.net
import mutsumi_contract.constant

// NewPacket：PacketAdapter 生成器（UDP 入站）。
public func NewPacket(target: Addr, packet: constant.UDPPacket, source: constant.Type,
    additions: Array<Addition>): (constant.UDPPacket, constant.Metadata) {
    let metadata = parseSocksAddr(target)
    metadata.NetWork = constant.NetWork.UDP
    metadata.Type = source
    metadata.RawSrcAddr = packet.LocalAddr()
    if (let Some(ua) <- metadata.UDPAddr()) {
        let dst: net.Addr = ua
        metadata.RawDstAddr = Some(dst)
    }
    ApplyAdditions(metadata, [WithSrcAddr(packet.LocalAddr())])
    if (let Some(p) <- (packet as constant.UDPPacketInAddr)) {
        ApplyAdditions(metadata, [WithInAddr(p.InAddr())])
    }
    ApplyAdditions(metadata, additions)

    return (packet, metadata)
}

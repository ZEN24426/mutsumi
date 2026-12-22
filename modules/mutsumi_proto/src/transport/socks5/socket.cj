package mutsumi_proto.transport.socks5

// 批 178（#123 边 3 / 任务 #134）自 `adapter/inbound` 下沉至此：本包与 `transport.smux` 同属
// mutsumi-proto，smux 侧因此不再向上引 `adapter.inbound`（判据见 records/EDGE3-VISIBILITY-133.md §九）。

// 对齐 mihomo adapter/inbound/socket.go。

import mutsumi_base.common.net
import mutsumi_contract.constant

// NewSocket：接收 TCP 入站，返回 (Conn, Metadata)。
public func NewSocket(target: Addr, conn: net.Conn, source: constant.Type,
    additions: Array<Addition>): (net.Conn, constant.Metadata) {
    let metadata = parseSocksAddr(target)
    metadata.NetWork = constant.NetWork.TCP
    metadata.Type = source
    ApplyAdditions(metadata, [WithSrcAddr(conn.RemoteAddr()), WithInAddr(conn.LocalAddr())])
    ApplyAdditions(metadata, additions)
    return (conn, metadata)
}

// 批 178（#123 边 3 / 任务 #134）自 `adapter/inbound` 下沉至此：本包与 `transport.smux` 同属
// mutsumi-proto，smux 侧因此不再向上引 `adapter.inbound`（判据见 records/EDGE3-VISIBILITY-133.md §九）。

package mutsumi_proto.transport.socks5

// parseSocksAddr / trimFQDN：自 `adapter/inbound/util.cj` 随 socket.cj / packet.cj 一起下沉，
// 它本来就只吃 `Addr` 与 `constant.Metadata`，放在 inbound 侧才是错位。

import mutsumi_base.common.netip
import mutsumi_contract.constant

public func trimFQDN(host: String): String {
    var h = host
    while (h.endsWith(".")) {
        let arr = h.toArray()
        h = String.fromUtf8(arr[0..arr.size - 1])
    }
    return h
}
public func parseSocksAddr(target: Addr): constant.Metadata {
    let metadata = constant.Metadata()
    let t = target.B

    match (t[0]) {
        case atyp =>
            if (atyp == AtypDomainName) {
                // Convert before arithmetic so long domain lengths cannot overflow a byte.
                let domainEnd = 2 + Int64(t[1])
                // trim for FQDN
                metadata.Host = trimFQDN(String.fromUtf8(t[2..domainEnd]))
                metadata.DstPort = UInt16((Int64(t[domainEnd]) << 8) | Int64(t[domainEnd + 1]))
            } else if (atyp == AtypIPv4) {
                metadata.DstIP = netip.AddrFrom4(t[1..1 + 4])
                metadata.DstPort = UInt16((Int64(t[5]) << 8) | Int64(t[6]))
            } else if (atyp == AtypIPv6) {
                metadata.DstIP = netip.AddrFrom16(t[1..1 + 16])
                metadata.DstPort = UInt16((Int64(t[17]) << 8) | Int64(t[18]))
            }
    }
    metadata.DstIP = metadata.DstIP.Unmap()

    return metadata
}

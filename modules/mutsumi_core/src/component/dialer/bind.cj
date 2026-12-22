// 对照 mihomo component/dialer/bind.go（102 行）：
//   - LookupLocalPrefixFromIfaceName（≈ LookupLocalAddrFromIfaceName :12）：
//     解析接口并按 network/destination 族选源地址前缀；
//     差异：Go 返回 net.Addr（&net.TCPAddr/&net.UDPAddr），Cangjie common/net
//     无 TCPAddr 且消费面（UDP fallbackBind）仅需地址本体——返回 netip.Prefix。
//   - fallbackBind 接线在 dialer.cj dialUDP/listenPacket：
//     UdpSocket 无 bindToDevice（netprobe 实测仅 TCP 有），UDP 接口绑定总走
//     fallback 路径（对照上游 bind_others.go fallbackBindIfaceToDialer/
//     fallbackBindIfaceToListenConfig；TCP 主路径 bindToDevice 对应 Linux
//     bind_linux.go SO_BINDTODEVICE，已在 dialer.cj dialContext/Listen 接线）。
package mutsumi_core.component.dialer

import mutsumi_base.common.netip
import mutsumi_core.component.iface

// LookupLocalPrefixFromIfaceName：解析接口并选源地址前缀（bind.go:12）。
// network 后缀 "4"/"6" 强制族（udp4/tcp4 → IPv4；tcp6/udp6 → IPv6）；
// 裸 network 且 destination 有效按其族；否则 IPv4（上游 default 分支）。
public func LookupLocalPrefixFromIfaceName(ifaceName: String, network: String, destination: netip.Addr): (Option<netip.Prefix>, Option<Exception>) {
    let (ifaceOpt, err) = iface.ResolveInterface(ifaceName)
    if (err.isSome()) {
        return (None, err)
    }
    let ifaceObj = ifaceOpt.getOrThrow()
    let dest = destination.Unmap()
    if (network.endsWith("4")) {
        return ifaceObj.PickIPv4Addr(dest)
    }
    if (network.endsWith("6")) {
        return ifaceObj.PickIPv6Addr(dest)
    }
    if (dest.IsValid()) {
        if (dest.Is4()) {
            return ifaceObj.PickIPv4Addr(dest)
        }
        return ifaceObj.PickIPv6Addr(dest)
    }
    return ifaceObj.PickIPv4Addr(dest)
}

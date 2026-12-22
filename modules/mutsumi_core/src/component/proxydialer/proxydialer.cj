package mutsumi_core.component.proxydialer

// 对照 mihomo component/proxydialer/proxydialer.go。
// 将代理（ProxyAdapter）适配为通用 Dialer，供 wireguard 等出站
// 经代理转发流量；statistic 开启时连接计入 DefaultManager。

import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_core.tunnel.statistic

class proxyDialer <: constant.Dialer {
    private let proxy: constant.ProxyAdapter
    // 字段名不可用 statistic：会遮蔽包段名 mutsumi_core.tunnel.statistic
    private let statisticEnabled: Bool

    init(proxy: constant.ProxyAdapter, statistic: Bool) {
        this.proxy = proxy
        this.statisticEnabled = statistic
    }

    public func DialContext(ctx: context.Context, network: String, address: String): net.Conn {
        let currentMeta = constant.Metadata()
        currentMeta.Type = constant.Type.INNER
        currentMeta.SetRemoteAddress(address)
        if (network.contains("udp")) { // wireguard outbound 使用
            let pc = this.listenPacket(ctx, currentMeta)
            if (!currentMeta.Resolved()) { // 不应发生（除非代理实现有误），兜底解析
                pc.ResolveUDP(ctx, currentMeta)
            }
            match (currentMeta.UDPAddr()) {
                case Some(rAddr) =>
                    return net.NewBindPacketConn(pc, rAddr)
                case None =>
                    pc.Close()
                    throw IllegalArgumentException("proxyDialer: udp metadata unresolved")
            }
        }
        var conn: constant.Conn = this.proxy.DialContext(ctx, currentMeta)
        if (this.statisticEnabled) {
            conn = statistic.NewTCPTracker(conn, statistic.DefaultManager, currentMeta, None, 0, 0, false)
        }
        return conn
    }

    public func ListenPacket(ctx: context.Context, network: String, address: String, rAddrPort: netip.AddrPort): net.PacketConn {
        if (!network.startsWith("udp")) {
            throw IllegalArgumentException("proxyDialer only support udp network, but got: ${network}")
        }
        let currentMeta = constant.Metadata()
        currentMeta.Type = constant.Type.INNER
        currentMeta.DstIP = rAddrPort.addr
        currentMeta.DstPort = rAddrPort.Port()
        return this.listenPacket(ctx, currentMeta)
    }

    private func listenPacket(ctx: context.Context, currentMeta: constant.Metadata): constant.PacketConn {
        currentMeta.NetWork = constant.NetWork.UDP
        var pc: constant.PacketConn = this.proxy.ListenPacketContext(ctx, currentMeta)
        if (this.statisticEnabled) {
            pc = statistic.NewUDPTracker(pc, statistic.DefaultManager, currentMeta, None, 0, 0, false)
        }
        return pc
    }
}

public func New(proxy: constant.ProxyAdapter, statistic: Bool): constant.Dialer {
    return proxyDialer(proxy, statistic)
}

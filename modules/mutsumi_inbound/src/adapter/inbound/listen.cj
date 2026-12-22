package mutsumi_inbound.adapter.inbound

// 对齐 mihomo adapter/inbound/listen.go。
// 差异：TFO 依赖专属网络栈 [-]（std.net connect 无 early data）；MPTCP 批 42 接通
// （ListenConfig.options() 经 dialer.WithMPTCP → dialer.Listen bind 前窗口
// setsockopt TCP_MULTIPATH_TCP，尽力而为）；routeMark 经 dialer.WithRoutingMark
// 传给 dialer.Listen/ListenPacket 实现。

import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.dialer
import mutsumi_contract.constant

public class ListenConfig <: constant.InboundListenConfig {
    private var routeMark: Int32 = 0

    public func SetRouteMark(mark: Int32): Unit {
        this.routeMark = mark
    }

    private func options(): Array<dialer.DialOption> {
        // MPTCP：上游 listenConfig() 构造时 mptcp.SetNetListenConfig(&lc, MPTCP())
        // 注入全局开关——这里转为 dialer 选项（dialer.Listen 在 bind 前窗口设置）
        if (MPTCP()) {
            return [dialer.WithMPTCP(true)]
        }
        if (this.routeMark != 0) {
            return [dialer.WithRoutingMark(this.routeMark)]
        }
        return Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0))
    }

    public func Listen(ctx: context.Context, network: String, address: String): net.Listener {
        let addr = preResolve(network, address)
        let (l, err) = dialer.Listen(ctx, network, addr, this.options())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        return l.getOrThrow()
    }

    public func ListenPacket(ctx: context.Context, network: String, address: String): net.PacketConn {
        let addr = preResolve(network, address)
        // rAddrPort 传非法值：inbound 监听不按目标选接口（对照上游无该参数）
        let (pc, err) = dialer.ListenPacket(ctx, network, addr,
            netip.AddrPortFrom(netip.Addr(), 0), this.options())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        return pc.getOrThrow()
    }
}

public func NewListenConfig(): ListenConfig {
    return ListenConfig()
}

// === TFO/MPTCP 全局开关（上游 tfo.go/mptcp.go 包级变量）===
// TFO：std.net connect 无 early data [-]，仅承载全局状态（executor 写入读取）。
// MPTCP：批 42 接通——ListenConfig.options() 消费（executor.updateGeneral 写入、
// GetGeneral 读取）。

var inboundTfo = false
var inboundMPTCP = false

// SetTfo 设置入站 TCP Fast Open。
public func SetTfo(v: Bool): Unit {
    inboundTfo = v
}

// Tfo 返回入站 TCP Fast Open。
public func Tfo(): Bool {
    return inboundTfo
}

// SetMPTCP 设置入站 Multipath TCP。
public func SetMPTCP(v: Bool): Unit {
    inboundMPTCP = v
}

// MPTCP 返回入站 Multipath TCP。
public func MPTCP(): Bool {
    return inboundMPTCP
}

func preResolve(network: String, address: String): String {
    // 同 Go net.Resolver.internetAddrList，但过滤域名避免触发解析
    var host = ""
    var port = ""
    try {
        let hp = net.SplitHostPort(address)
        host = hp.Host
        port = hp.Port
    } catch (e: Exception) {
        return address
    }
    match (network) {
        case n =>
            if (n == "tcp" || n == "tcp4" || n == "tcp6" || n == "udp" || n == "udp4" ||
                n == "udp6" || n == "ip" || n == "ip4" || n == "ip6") {
                if (host == "localhost") {
                    if (n == "tcp6" || n == "udp6" || n == "ip6") {
                        return net.JoinHostPort("::1", port)
                    }
                    return net.JoinHostPort("127.0.0.1", port)
                }
                if (host == "") {
                    // internetAddrList 可处理该特例
                    return address
                }
                if (netip.ParseAddr(host).isNone()) {
                    // not ip
                    throw IllegalArgumentException("invalid network address: ${address}")
                }
            }
            return address
    }
}

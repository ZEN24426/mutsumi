package mutsumi_core.component.proxydialer

// 对照 mihomo component/proxydialer/slowdown.go。
// SlowDownDialer：给任意 Dialer 套上通用退避——连续失败超过阈值后
// 先等待退避时长再拨号。与 Go 版差异：slowdown.Do 返回 Option<T>。

import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.slowdown
import mutsumi_contract.constant

public class SlowDownDialer <: constant.Dialer {
    public let Dialer: constant.Dialer
    public let Slowdown: slowdown.SlowDown

    public init(dialer: constant.Dialer, sd: slowdown.SlowDown) {
        this.Dialer = dialer
        this.Slowdown = sd
    }

    public func DialContext(ctx: context.Context, network: String, address: String): net.Conn {
        // MiaoMeng Dialer 以异常表错，需捕获转 (Option, Option) 供 Do 计数
        let fn: () -> (Option<net.Conn>, Option<Exception>) = { =>
            try {
                (Some(this.Dialer.DialContext(ctx, network, address)), None)
            } catch (e: Exception) {
                (None, Some(e))
            }
        }
        match (slowdown.Do(this.Slowdown, ctx, fn)) {
            case (Some(Some(c)), None) =>
                return c
            case (_, Some(e)) =>
                throw e
            case _ =>
                throw IllegalStateException("slowdown: no result without error")
        }
    }

    public func ListenPacket(ctx: context.Context, network: String, address: String, rAddrPort: netip.AddrPort): net.PacketConn {
        let fn: () -> (Option<net.PacketConn>, Option<Exception>) = { =>
            try {
                (Some(this.Dialer.ListenPacket(ctx, network, address, rAddrPort)), None)
            } catch (e: Exception) {
                (None, Some(e))
            }
        }
        match (slowdown.Do(this.Slowdown, ctx, fn)) {
            case (Some(Some(pc)), None) =>
                return pc
            case (_, Some(e)) =>
                throw e
            case _ =>
                throw IllegalStateException("slowdown: no result without error")
        }
    }
}

public func NewSlowDownDialer(d: constant.Dialer, sd: slowdown.SlowDown): SlowDownDialer {
    return SlowDownDialer(d, sd)
}

package mutsumi_core.tunnel

// 对照 mihomo tunnel/status.go。
// TunnelStatus 隧道运行状态机：Suspend（挂起，不处理任何入站）→
// Inner（仅处理 INNER 出站拨号）→ Running（全量处理）。
// 注：上游 mode.go 的 TunnelMode 已于十七批前置于 constant/tunnel.cj
// （config 与 tunnel 相互引用，MiaoMeng 统一收敛到 constant 包），
// 本文件不重复定义。

import mutsumi_base.common.utils

public enum TunnelStatus {
    Suspend | Inner | Running

    public func toString(): String {
        match (this) {
            case TunnelStatus.Suspend =>
                return "suspend"
            case TunnelStatus.Inner =>
                return "inner"
            case TunnelStatus.Running =>
                return "running"
        }
    }

    public operator func ==(other: TunnelStatus): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: TunnelStatus): Bool {
        return toString() != other.toString()
    }
}

// 对齐上游 TunnelStatus.UnmarshalText：大小写不敏感，非法值报 "invalid status"
public func ParseTunnelStatus(data: String): TunnelStatus {
    match (utils.ToLower(data)) {
        case "suspend" =>
            return TunnelStatus.Suspend
        case "inner" =>
            return TunnelStatus.Inner
        case "running" =>
            return TunnelStatus.Running
        case _ =>
            throw IllegalArgumentException("invalid status")
    }
}

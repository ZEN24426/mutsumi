package mutsumi_contract.constant

import mutsumi_base.common.net
import mutsumi_base.common.utils

type NatTableT = NatTable

// TunnelMode 对齐上游 tunnel/mode.go 的 TunnelMode（Global/Rule/Direct）。
// 因 Cangjie 禁止包循环依赖而置于 constant 包（上游位于 tunnel 包，
// config 与 tunnel 互相引用，MiaoMeng 统一收敛到 constant）。
public enum TunnelMode {
    Global | Rule | Direct

    public func toString(): String {
        match (this) {
            case TunnelMode.Global =>
                return "global"
            case TunnelMode.Rule =>
                return "rule"
            case TunnelMode.Direct =>
                return "direct"
        }
    }

    public operator func ==(other: TunnelMode): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: TunnelMode): Bool {
        return toString() != other.toString()
    }
}

// 对齐上游 TunnelMode.UnmarshalText：大小写不敏感，非法值报 "invalid mode"
public func ParseTunnelMode(data: String): TunnelMode {
    match (utils.ToLower(data)) {
        case "global" =>
            return TunnelMode.Global
        case "rule" =>
            return TunnelMode.Rule
        case "direct" =>
            return TunnelMode.Direct
        case _ =>
            throw IllegalArgumentException("invalid mode")
    }
}

public interface Tunnel {
    func HandleTCPConn(conn: net.Conn, metadata: Metadata): Unit
    func HandleUDPPacket(packet: UDPPacket, metadata: Metadata): Unit
    func NatTable(): NatTableT
}

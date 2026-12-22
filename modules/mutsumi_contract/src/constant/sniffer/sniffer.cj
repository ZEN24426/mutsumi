package mutsumi_contract.constant.sniffer

import mutsumi_contract.constant

// SniffResult：嗅探结果三态（对齐 Go 版 (string, error) 契约）。
// Go 以 errNeedAtLeastData{length} 表达"数据不足、需至少 length 字节"，
// 其余错误一律视为永久拒绝；Cangjie 无错误包装链（errors.As），
// 改用显式枚举：Host=成功，NeedMore=需更多数据（携带最小长度），
// Fail=永久失败（不区分原因，dispatcher 对非 NeedMore 错误同此处理）。
public enum SniffResult {
    Host(String) | NeedMore(Int64) | Fail
}

public interface Sniffer {
    func SupportNetwork(): constant.NetWork
    // SniffData 不得修改输入 bytes
    func SniffData(bytes: Array<Byte>): SniffResult
    func Protocol(): String
    func SupportPort(port: UInt16): Bool
}

public type ReplaceDomain = (constant.Metadata, String) -> Unit

public interface MultiPacketSniffer {
    func WrapperSender(packetSender: constant.PacketSender, replaceDomain: ReplaceDomain): constant.PacketSender
}

public enum Type <: Equatable<Type> & Hashable {
    TLS | HTTP | QUIC

    public func toString(): String {
        match (this) {
            case Type.TLS =>
                return "TLS"
            case Type.HTTP =>
                return "HTTP"
            case Type.QUIC =>
                return "QUIC"
        }
    }

    public func hashCode(): Int64 {
        return toString().hashCode()
    }

    public operator func ==(other: Type): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: Type): Bool {
        return toString() != other.toString()
    }
}

public let List: Array<Type> = [Type.TLS, Type.HTTP, Type.QUIC]

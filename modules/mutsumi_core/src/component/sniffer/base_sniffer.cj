package mutsumi_core.component.sniffer

// 对照 mihomo component/sniffer/base_sniffer.go。
// Cangjie 无结构体嵌入，BaseSniffer 以组合方式由各协议嗅探器持有，
// Sniffer 接口方法在各嗅探器中显式委托。

import mutsumi_base.common.utils.{IntRanges, NewUInt16Ranges, NewUInt16RangesFromList}
import mutsumi_contract.constant

public class BaseSniffer {
    protected let ports: IntRanges<UInt16>
    protected let supportNetworkType: constant.NetWork

    public init(ports: IntRanges<UInt16>, networkType: constant.NetWork) {
        this.ports = ports
        this.supportNetworkType = networkType
    }

    public func Protocol(): String {
        return "unknown"
    }

    public func SupportNetwork(): constant.NetWork {
        return this.supportNetworkType
    }

    public func SupportPort(port: UInt16): Bool {
        return this.ports.Check(port)
    }

    // DefaultPorts：嗅探器构造时 ports 为空则回退默认端口。
    static func withDefaultPorts(ports: IntRanges<UInt16>, defaultPort: UInt16): IntRanges<UInt16> {
        if (ports.isEmpty()) {
            return NewUInt16RangesFromList([defaultPort.toString()])
        }
        return ports
    }
}

package mutsumi_core.component.sniffer

// 对齐 mihomo component/sniffer 的 Config/SnifferConfig 数据结构
// （dispatcher.go 的 Config、base_sniffer.go 的 SnifferConfig）。
// 差异：协议嗅探器本体（tls/http/quic，约 1900 行）未移植 [-]；
// 本文件仅提供 config 包 parseSniffer 所需的数据结构。

import std.collection.HashMap

import mutsumi_base.common.utils.{IntRanges, NewUInt16Ranges}
import mutsumi_contract.constant.{DomainMatcher, IpMatcher}
import mutsumi_contract.constant.sniffer.Type

public class SnifferConfig {
    public var OverrideDest: Bool = false
    public var Ports: IntRanges<UInt16> = NewUInt16Ranges("*")

    public init() {
    }
}

public class Config {
    public var Enable: Bool = false
    public var Sniffers: HashMap<Type, SnifferConfig> = HashMap<Type, SnifferConfig>()
    public var ForceDomain: Array<DomainMatcher> = Array<DomainMatcher>()
    public var SkipSrcAddress: Array<IpMatcher> = Array<IpMatcher>()
    public var SkipDstAddress: Array<IpMatcher> = Array<IpMatcher>()
    public var SkipDomain: Array<DomainMatcher> = Array<DomainMatcher>()
    public var ForceDnsMapping: Bool = false
    public var ParsePureIp: Bool = false

    public init() {
    }
}

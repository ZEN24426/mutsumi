package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/tun.go 的 Tun 结构。
// 差异：Sort/Equal 方法未移植（[-] 由后续 listener 批次按需补充）；
// MuxOption 无对应字段（tuic.go 中 sing.MuxOption 未移植）。

import std.collection.ArrayList

import mutsumi_schema.common.json.Tag
import mutsumi_base.common.netip
import mutsumi_contract.constant.TUNStack

public class Tun {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["device"]
    public var Device: String = ""
    @Tag["stack"]
    public var Stack: TUNStack = TUNStack.TunGvisor
    @Tag["dns-mode"]
    public var DNSMode: String = ""
    @Tag["dns-hijack"]
    public var DNSHijack: ArrayList<String> = ArrayList<String>()
    @Tag["auto-route"]
    public var AutoRoute: Bool = false
    @Tag["auto-detect-interface"]
    public var AutoDetectInterface: Bool = false

    @Tag["mtu"]
    public var MTU: UInt32 = 0
    @Tag["gso"]
    public var GSO: Bool = false
    @Tag["gso-max-size"]
    public var GSOMaxSize: UInt32 = 0
    @Tag["inet4-address"]
    public var Inet4Address: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["inet6-address"]
    public var Inet6Address: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["iproute2-table-index"]
    public var IPRoute2TableIndex: Int64 = 0
    @Tag["iproute2-rule-index"]
    public var IPRoute2RuleIndex: Int64 = 0
    @Tag["auto-redirect"]
    public var AutoRedirect: Bool = false
    @Tag["auto-redirect-input-mark"]
    public var AutoRedirectInputMark: UInt32 = 0
    @Tag["auto-redirect-output-mark"]
    public var AutoRedirectOutputMark: UInt32 = 0
    @Tag["auto-redirect-iproute2-fallback-rule-index"]
    public var AutoRedirectIPRoute2FallbackRuleIndex: Int64 = 0
    @Tag["loopback-address"]
    public var LoopbackAddress: ArrayList<netip.Addr> = ArrayList<netip.Addr>()
    @Tag["strict-route"]
    public var StrictRoute: Bool = false
    @Tag["route-address"]
    public var RouteAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["route-address-set"]
    public var RouteAddressSet: ArrayList<String> = ArrayList<String>()
    @Tag["route-exclude-address"]
    public var RouteExcludeAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["route-exclude-address-set"]
    public var RouteExcludeAddressSet: ArrayList<String> = ArrayList<String>()
    @Tag["include-interface"]
    public var IncludeInterface: ArrayList<String> = ArrayList<String>()
    @Tag["exclude-interface"]
    public var ExcludeInterface: ArrayList<String> = ArrayList<String>()
    @Tag["include-uid"]
    public var IncludeUID: ArrayList<UInt32> = ArrayList<UInt32>()
    @Tag["include-uid-range"]
    public var IncludeUIDRange: ArrayList<String> = ArrayList<String>()
    @Tag["exclude-uid"]
    public var ExcludeUID: ArrayList<UInt32> = ArrayList<UInt32>()
    @Tag["exclude-uid-range"]
    public var ExcludeUIDRange: ArrayList<String> = ArrayList<String>()
    @Tag["exclude-src-port"]
    public var ExcludeSrcPort: ArrayList<UInt16> = ArrayList<UInt16>()
    @Tag["exclude-src-port-range"]
    public var ExcludeSrcPortRange: ArrayList<String> = ArrayList<String>()
    @Tag["exclude-dst-port"]
    public var ExcludeDstPort: ArrayList<UInt16> = ArrayList<UInt16>()
    @Tag["exclude-dst-port-range"]
    public var ExcludeDstPortRange: ArrayList<String> = ArrayList<String>()
    @Tag["include-android-user"]
    public var IncludeAndroidUser: ArrayList<Int64> = ArrayList<Int64>()
    @Tag["include-package"]
    public var IncludePackage: ArrayList<String> = ArrayList<String>()
    @Tag["exclude-package"]
    public var ExcludePackage: ArrayList<String> = ArrayList<String>()
    @Tag["include-mac-address"]
    public var IncludeMACAddress: ArrayList<String> = ArrayList<String>()
    @Tag["exclude-mac-address"]
    public var ExcludeMACAddress: ArrayList<String> = ArrayList<String>()
    @Tag["endpoint-independent-nat"]
    public var EndpointIndependentNat: Bool = false
    @Tag["udp-timeout"]
    public var UDPTimeout: Int64 = 0
    @Tag["icmp-timeout"]
    public var ICMPTimeout: Int64 = 0
    @Tag["disable-icmp-forwarding"]
    public var DisableICMPForwarding: Bool = false
    @Tag["congestion-controller"]
    public var CongestionController: String = ""
    @Tag["file-descriptor"]
    public var FileDescriptor: Int64 = 0

    @Tag["inet4-route-address"]
    public var Inet4RouteAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["inet6-route-address"]
    public var Inet6RouteAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["inet4-route-exclude-address"]
    public var Inet4RouteExcludeAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["inet6-route-exclude-address"]
    public var Inet6RouteExcludeAddress: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()

    // darwin 专用配置
    @Tag["recvmsgx"]
    public var RecvMsgX: Bool = false
    @Tag["sendmsgx"]
    public var SendMsgX: Bool = false

    // gvisor 专用配置（非公开选项）
    @Tag["processors-per-channel"]
    public var ProcessorsPerChannel: Int64 = 0

    public init() {
    }
}

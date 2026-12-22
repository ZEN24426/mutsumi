package mortis_ctl.config

// 对照 mihomo config/config.go 的 Raw* 系列 + DefaultRawConfig + UnmarshalRawConfig。
// 差异说明：
// 1. 上游 DefaultRawConfig 用工厂函数填默认值后交给 yaml.Unmarshal 合并解码；
//    MiaoMeng structure 解码器对嵌套 struct 构造全新实例（不合并既有值），
//    故默认值必须内聚到各字段初始化器，DefaultRawConfig() 退化为 RawConfig()。
// 2. 枚举字段（mode/log-level/find-process-mode/stack/enhanced-mode/
//    fake-ip-filter-mode）以 String 承载：std.reflect 无法为 enum 创建 TypeInfo
//    （TypeInfo.of<enum> 抛 ReflectException），枚举解析延迟到 parse* 阶段
//    （对齐上游 TextUnmarshaler 的效果，错误信息在 parse 阶段给出）。
// 3. age armor 加密配置不支持解密（[-]：component/age 未移植），检测到
//    armor 头部即报 "decrypt config error"。
// 4. NameServerPolicy 等 *orderedmap 字段用 OrderedMap<String, Any> 保序承载。

import std.collection.{ArrayList, HashMap}

import mutsumi_schema.common.json.Tag
import mutsumi_base.common.netip
import mutsumi_base.common.orderedmap.OrderedMap
import mutsumi_base.common.utils.{IsAnyMap, AnyMapPairs}
import mutsumi_schema.common.structure
import mutsumi_schema.common.yaml
import mutsumi_core.component.geodata
import mutsumi_core.component.process
import mutsumi_contract.constant
import mutsumi_inbound.listener.config.Tunnel
import mutsumi_log.log

// age armor 头部（上游 component/age FileHeader = armor.Header）
public let AgeFileHeader: String = "-----BEGIN AGE ENCRYPTED FILE-----"

// === RawCors ===

public class RawCors {
    @Tag["allow-origins"]
    public var AllowOrigins: ArrayList<String> = ArrayList<String>(["*"])
    @Tag["allow-private-network"]
    public var AllowPrivateNetwork: Bool = true

    public init() {
    }
}

// === RawDNS ===

public class RawDNS {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["prefer-h3"]
    public var PreferH3: Bool = false
    @Tag["ipv6"]
    public var IPv6: Bool = false
    @Tag["ipv6-timeout"]
    public var IPv6Timeout: UInt64 = 100
    @Tag["use-hosts"]
    public var UseHosts: Bool = true
    @Tag["use-system-hosts"]
    public var UseSystemHosts: Bool = true
    @Tag["respect-rules"]
    public var RespectRules: Bool = false
    @Tag["nameserver"]
    public var NameServer: ArrayList<String> = ArrayList<String>()
    @Tag["fallback"]
    public var Fallback: ArrayList<String> = ArrayList<String>()
    @Tag["fallback-filter"]
    public var FallbackFilter: RawFallbackFilter = RawFallbackFilter()
    @Tag["fallback-lazy-query"]
    public var FallbackLazyQuery: Bool = false
    @Tag["listen"]
    public var Listen: String = ""
    @Tag["listen-routing-mark"]
    public var ListenRoutingMark: Int64 = 0
    @Tag["enhanced-mode"]
    public var EnhancedMode: String = "redir-host"
    @Tag["fake-ip-range"]
    public var FakeIPRange: String = "198.18.0.1/16"
    @Tag["fake-ip-range6"]
    public var FakeIPRange6: String = ""
    @Tag["fake-ip-filter"]
    public var FakeIPFilter: ArrayList<String> = ArrayList<String>([
        "dns.msftncsi.com",
        "www.msftncsi.com",
        "www.msftconnecttest.com",
    ])
    @Tag["fake-ip-filter-mode"]
    public var FakeIPFilterMode: String = "blacklist"
    @Tag["fake-ip-disable-mapping"]
    public var FakeIPDisableMapping: Bool = false
    @Tag["fake-ip-ttl"]
    public var FakeIPTTL: Int64 = 1
    @Tag["default-nameserver"]
    public var DefaultNameserver: ArrayList<String> = ArrayList<String>([
        "114.114.114.114",
        "223.5.5.5",
        "8.8.8.8",
        "1.0.0.1",
    ])
    @Tag["cache-algorithm"]
    public var CacheAlgorithm: String = ""
    @Tag["cache-max-size"]
    public var CacheMaxSize: Int64 = 0
    @Tag["nameserver-policy"]
    public var NameServerPolicy: OrderedMap<String, Any> = OrderedMap<String, Any>()
    @Tag["proxy-server-nameserver"]
    public var ProxyServerNameserver: ArrayList<String> = ArrayList<String>()
    @Tag["proxy-server-nameserver-policy"]
    public var ProxyServerNameserverPolicy: OrderedMap<String, Any> = OrderedMap<String, Any>()
    @Tag["direct-nameserver"]
    public var DirectNameServer: ArrayList<String> = ArrayList<String>()
    @Tag["direct-nameserver-follow-policy"]
    public var DirectNameServerFollowPolicy: Bool = false

    public init() {
    }
}

public class RawFallbackFilter {
    @Tag["geoip"]
    public var GeoIP: Bool = true
    @Tag["geoip-code"]
    public var GeoIPCode: String = "CN"
    @Tag["ipcidr"]
    public var IPCIDR: ArrayList<String> = ArrayList<String>()
    @Tag["domain"]
    public var Domain: ArrayList<String> = ArrayList<String>()
    @Tag["geosite"]
    public var GeoSite: ArrayList<String> = ArrayList<String>()

    public init() {
    }
}

// === RawClashForAndroid ===

public class RawClashForAndroid {
    @Tag["append-system-dns"]
    public var AppendSystemDNS: Bool = false
    @Tag["ui-subtitle-pattern"]
    public var UiSubtitlePattern: String = ""

    public init() {
    }
}

// === RawNTP ===

public class RawNTP {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["server"]
    public var Server: String = "time.apple.com"
    @Tag["port"]
    public var Port: Int64 = 123
    @Tag["interval"]
    public var Interval: Int64 = 30
    @Tag["dialer-proxy"]
    public var DialerProxy: String = ""
    @Tag["write-to-system"]
    public var WriteToSystem: Bool = false

    public init() {
    }
}

// === RawTun ===

public class RawTun {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["device"]
    public var Device: String = ""
    @Tag["stack"]
    public var Stack: String = "mips"
    @Tag["dns-mode"]
    public var DNSMode: String = ""
    @Tag["dns-hijack"]
    public var DNSHijack: ArrayList<String> = ArrayList<String>(["0.0.0.0:53"])
    @Tag["auto-route"]
    public var AutoRoute: Bool = true
    @Tag["auto-detect-interface"]
    public var AutoDetectInterface: Bool = true
    @Tag["mtu"]
    public var MTU: UInt32 = 0
    @Tag["gso"]
    public var GSO: Bool = false
    @Tag["gso-max-size"]
    public var GSOMaxSize: UInt32 = 0
    @Tag["inet6-address"]
    public var Inet6Address: ArrayList<netip.Prefix> =
        ArrayList<netip.Prefix>([netip.MustParsePrefix("fdfe:dcba:9876::1/126")])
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
    // darwin special config
    @Tag["recvmsgx"]
    public var RecvMsgX: Bool = true
    @Tag["sendmsgx"]
    public var SendMsgX: Bool = false
    // gvisor special config (Non-public option; do not include it in the document.)
    @Tag["processors-per-channel"]
    public var ProcessorsPerChannel: Int64 = 1

    public init() {
    }
}

// === RawTuicServer ===

public class RawTuicServer {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["listen"]
    public var Listen: String = ""
    @Tag["token"]
    public var Token: ArrayList<String> = ArrayList<String>()
    @Tag["users"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["certificate"]
    public var Certificate: String = ""
    @Tag["private-key"]
    public var PrivateKey: String = ""
    @Tag["congestion-controller"]
    public var CongestionController: String = ""
    @Tag["max-idle-time"]
    public var MaxIdleTime: Int64 = 15000
    @Tag["authentication-timeout"]
    public var AuthenticationTimeout: Int64 = 1000
    @Tag["alpn"]
    public var ALPN: ArrayList<String> = ArrayList<String>(["h3"])
    @Tag["max-udp-relay-packet-size"]
    public var MaxUdpRelayPacketSize: Int64 = 1500
    @Tag["cwnd"]
    public var CWND: Int64 = 0

    public init() {
    }
}

// === RawIPTables ===

public class RawIPTables {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["inbound-interface"]
    public var InboundInterface: String = "lo"
    @Tag["bypass"]
    public var Bypass: ArrayList<String> = ArrayList<String>()
    @Tag["dns-redirect"]
    public var DnsRedirect: Bool = true

    public init() {
    }
}

// === RawExperimental ===

public class RawExperimental {
    @Tag["fingerprints"]
    public var Fingerprints: ArrayList<String> = ArrayList<String>()
    @Tag["quic-go-disable-gso"]
    public var QUICGoDisableGSO: Bool = false
    @Tag["quic-go-disable-ecn"]
    public var QUICGoDisableECN: Bool = true
    @Tag["dialer-ip4p-convert"]
    public var IP4PEnable: Bool = false

    public init() {
    }
}

// === RawProfile ===

public class RawProfile {
    @Tag["store-selected"]
    public var StoreSelected: Bool = true
    @Tag["store-fake-ip"]
    public var StoreFakeIP: Bool = false

    public init() {
    }
}

// === RawGeoXUrl ===

public class RawGeoXUrl {
    @Tag["geoip"]
    public var GeoIp: String = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"
    @Tag["mmdb"]
    public var Mmdb: String = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
    @Tag["asn"]
    public var ASN: String = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
    @Tag["geosite"]
    public var GeoSite: String = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"

    public init() {
    }
}

// === RawSniffer / RawSniffingConfig ===

public class RawSniffer {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["override-destination"]
    public var OverrideDest: Bool = true
    @Tag["sniffing"]
    public var Sniffing: ArrayList<String> = ArrayList<String>()
    @Tag["force-domain"]
    public var ForceDomain: ArrayList<String> = ArrayList<String>()
    @Tag["skip-src-address"]
    public var SkipSrcAddress: ArrayList<String> = ArrayList<String>()
    @Tag["skip-dst-address"]
    public var SkipDstAddress: ArrayList<String> = ArrayList<String>()
    @Tag["skip-domain"]
    public var SkipDomain: ArrayList<String> = ArrayList<String>()
    @Tag["port-whitelist"]
    public var Ports: ArrayList<String> = ArrayList<String>()
    @Tag["force-dns-mapping"]
    public var ForceDnsMapping: Bool = true
    @Tag["parse-pure-ip"]
    public var ParsePureIp: Bool = true
    @Tag["sniff"]
    public var Sniff: HashMap<String, RawSniffingConfig> = HashMap<String, RawSniffingConfig>()

    public init() {
    }
}

public class RawSniffingConfig {
    @Tag["ports"]
    public var Ports: ArrayList<String> = ArrayList<String>()
    @Tag["override-destination"]
    public var OverrideDest: structure.OptVal<Bool> = structure.OptVal<Bool>()

    public init() {
    }
}

// === RawTLS ===

public class RawTLS {
    @Tag["certificate"]
    public var Certificate: String = ""
    @Tag["private-key"]
    public var PrivateKey: String = ""
    @Tag["client-auth-type"]
    public var ClientAuthType: String = ""
    @Tag["client-auth-cert"]
    public var ClientAuthCert: String = ""
    @Tag["ech-key"]
    public var EchKey: String = ""
    @Tag["custom-certifactes"]
    public var CustomTrustCert: ArrayList<String> = ArrayList<String>()

    public init() {
    }
}

// === RawConfig ===

public class RawConfig {
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["socks-port"]
    public var SocksPort: Int64 = 0
    @Tag["redir-port"]
    public var RedirPort: Int64 = 0
    @Tag["tproxy-port"]
    public var TProxyPort: Int64 = 0
    @Tag["mixed-port"]
    public var MixedPort: Int64 = 0
    @Tag["ss-config"]
    public var ShadowSocksConfig: String = ""
    @Tag["vmess-config"]
    public var VmessConfig: String = ""
    @Tag["inbound-tfo"]
    public var InboundTfo: Bool = false
    @Tag["inbound-mptcp"]
    public var InboundMPTCP: Bool = false
    @Tag["authentication"]
    public var Authentication: ArrayList<String> = ArrayList<String>()
    @Tag["skip-auth-prefixes"]
    public var SkipAuthPrefixes: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["lan-allowed-ips"]
    public var LanAllowedIPs: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>([
        netip.MustParsePrefix("0.0.0.0/0"),
        netip.MustParsePrefix("::/0"),
    ])
    @Tag["lan-disallowed-ips"]
    public var LanDisAllowedIPs: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    @Tag["allow-lan"]
    public var AllowLan: Bool = false
    @Tag["bind-address"]
    public var BindAddress: String = "*"
    @Tag["mode"]
    public var Mode: String = "rule"
    @Tag["unified-delay"]
    public var UnifiedDelay: Bool = false
    @Tag["log-level"]
    public var LogLevel: String = "info"
    @Tag["ipv6"]
    public var IPv6: Bool = true
    @Tag["external-controller"]
    public var ExternalController: String = ""
    @Tag["external-controller-routing-mark"]
    public var ExternalControllerRoutingMark: Int64 = 0
    @Tag["external-controller-pipe"]
    public var ExternalControllerPipe: String = ""
    @Tag["external-controller-unix"]
    public var ExternalControllerUnix: String = ""
    @Tag["external-controller-tls"]
    public var ExternalControllerTLS: String = ""
    @Tag["external-controller-cors"]
    public var ExternalControllerCors: RawCors = RawCors()
    @Tag["external-ui"]
    public var ExternalUI: String = ""
    @Tag["external-ui-url"]
    public var ExternalUIURL: String = "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip"
    @Tag["external-ui-name"]
    public var ExternalUIName: String = ""
    @Tag["external-doh-server"]
    public var ExternalDohServer: String = ""
    @Tag["secret"]
    public var Secret: String = ""
    @Tag["interface-name"]
    public var Interface: String = ""
    @Tag["routing-mark"]
    public var RoutingMark: Int64 = 0
    @Tag["tunnels"]
    public var Tunnels: ArrayList<Tunnel> = ArrayList<Tunnel>()
    @Tag["geo-auto-update"]
    public var GeoAutoUpdate: Bool = false
    @Tag["geo-update-interval"]
    public var GeoUpdateInterval: Int64 = 24
    @Tag["geodata-mode"]
    public var GeodataMode: Bool = geodata.GeodataMode()
    @Tag["geodata-loader"]
    public var GeodataLoader: String = "memconservative"
    @Tag["geosite-matcher"]
    public var GeositeMatcher: String = ""
    @Tag["tcp-concurrent"]
    public var TCPConcurrent: Bool = false
    @Tag["find-process-mode"]
    public var FindProcessMode: String = "strict"
    @Tag["global-client-fingerprint"]
    public var GlobalClientFingerprint: String = ""
    @Tag["global-ua"]
    public var GlobalUA: String = "clash.meta/${constant.Version}"
    @Tag["etag-support"]
    public var ETagSupport: Bool = true
    @Tag["keep-alive-idle"]
    public var KeepAliveIdle: Int64 = 0
    @Tag["keep-alive-interval"]
    public var KeepAliveInterval: Int64 = 0
    @Tag["disable-keep-alive"]
    public var DisableKeepAlive: Bool = false
    @Tag["proxy-providers"]
    public var ProxyProvider: HashMap<String, HashMap<String, Any>> = HashMap<String, HashMap<String, Any>>()
    @Tag["rule-providers"]
    public var RuleProvider: HashMap<String, HashMap<String, Any>> = HashMap<String, HashMap<String, Any>>()
    @Tag["proxies"]
    public var Proxy: ArrayList<HashMap<String, Any>> = ArrayList<HashMap<String, Any>>()
    @Tag["proxy-groups"]
    public var ProxyGroup: ArrayList<HashMap<String, Any>> = ArrayList<HashMap<String, Any>>()
    @Tag["rules"]
    public var Rule: ArrayList<String> = ArrayList<String>()
    @Tag["sub-rules"]
    public var SubRules: HashMap<String, ArrayList<String>> = HashMap<String, ArrayList<String>>()
    @Tag["listeners"]
    public var Listeners: ArrayList<HashMap<String, Any>> = ArrayList<HashMap<String, Any>>()
    @Tag["hosts"]
    public var Hosts: HashMap<String, Any> = HashMap<String, Any>()
    @Tag["dns"]
    public var DNS: RawDNS = RawDNS()
    @Tag["ntp"]
    public var NTP: RawNTP = RawNTP()
    @Tag["tun"]
    public var Tun: RawTun = RawTun()
    @Tag["tuic-server"]
    public var TuicServer: RawTuicServer = RawTuicServer()
    @Tag["iptables"]
    public var IPTables: RawIPTables = RawIPTables()
    @Tag["experimental"]
    public var Experimental: RawExperimental = RawExperimental()
    @Tag["profile"]
    public var Profile: RawProfile = RawProfile()
    @Tag["geox-url"]
    public var GeoXUrl: RawGeoXUrl = RawGeoXUrl()
    @Tag["sniffer"]
    public var Sniffer: RawSniffer = RawSniffer()
    @Tag["tls"]
    public var TLS: RawTLS = RawTLS()
    @Tag["clash-for-android"]
    public var ClashForAndroid: RawClashForAndroid = RawClashForAndroid()

    public init() {
    }
}

// DefaultRawConfig 返回带默认值的 RawConfig。
// 差异：上游在工厂函数中填全部默认值；MiaoMeng 因嵌套 struct 解码构造全新实例，
// 默认值已内聚到各字段初始化器，工厂退化为直接构造。
public func DefaultRawConfig(): RawConfig {
    return RawConfig()
}

// registerConfigTextDecoders 注册 config 解码所需的文本解码器（幂等）。
// 注意：枚举字段一律以 String 承载（std.reflect 无法为 enum 创建 TypeInfo ——
// TypeInfo.of<enum> 直接抛 ReflectException，见 2026-12-02 实测），枚举解析
// 延迟到 parse* 阶段经 Parse* 函数完成。
// 注册键同时提供全限定名与简单名两种形式。
private var textDecodersRegistered: Bool = false

public func registerConfigTextDecoders(): Unit {
    if (textDecodersRegistered) {
        return
    }
    textDecodersRegistered = true
    structure.RegisterTextDecoder("mutsumi_base.common.netip.Prefix", { s: String => netip.MustParsePrefix(s) })
    structure.RegisterTextDecoder("Prefix", { s: String => netip.MustParsePrefix(s) })
    structure.RegisterTextDecoder("mutsumi_base.common.netip.Addr", { s: String => netip.MustParseAddr(s) })
    structure.RegisterTextDecoder("Addr", { s: String => netip.MustParseAddr(s) })
}

// 上游 mode / log-level / find-process-mode / dns.enhanced-mode /
// dns.fake-ip-filter-mode / tun.stack 是带 UnmarshalText 的类型，非法值在
// yaml.Unmarshal 阶段即失败：错误行**先于** ParseRawConfig 的
// "Start initial configuration in progress"，且多个非法值时按文档键序取第一个
// （`mode` 与 `log-level` 同错报 mode；`log-level` 写在前面就报 log-level）。
// 类型错（如 geodata-mode: notbool）在上游是 terror 汇总、解码结束才返回，
// 所以枚举错优先于类型错。本端枚举以 String 承载（见文件头注 2）、校验推迟到
// parse* 阶段，故这里在 Decode 之前按同一顺序补一次预校验。
private func rawEnumText(v: Any): Option<String> {
    if (v is String) {
        return Some((v as String).getOrThrow())
    }
    if (v is Int64) {
        return Some("${(v as Int64).getOrThrow()}")
    }
    if (v is Bool) {
        if ((v as Bool).getOrThrow()) {
            return Some("true")
        }
        return Some("false")
    }
    if (v is UInt64) {
        return Some("${(v as UInt64).getOrThrow()}")
    }
    if (v is Float64) {
        return Some("${(v as Float64).getOrThrow()}")
    }
    // JsonNull（上游 null 标签在 prepare 里提前返回、不调 UnmarshalText）/
    // 映射 / 序列（上游非 ScalarNode 不走 TextUnmarshaler）：交给解码器按类型错处理
    return None
}

// precheckEnumKey 按上游 TextUnmarshaler 的语义跑一次枚举解析，非法则返回该异常。
private func precheckEnumKey(key: String, val: Any): Option<Exception> {
    if (let Some(s) <- rawEnumText(val)) {
        try {
            match (key) {
                case "mode" =>
                    let _ = constant.ParseTunnelMode(s)
                case "log-level" =>
                    let _ = log.ParseLogLevel(s)
                case "find-process-mode" =>
                    let _ = process.ParseFindProcessMode(s)
                case "enhanced-mode" =>
                    let _ = constant.ParseDNSMode(s)
                case "fake-ip-filter-mode" =>
                    let _ = constant.ParseFilterMode(s)
                case "stack" =>
                    let _ = constant.ParseTUNStack(s)
                case _ =>
                    ()
            }
        } catch (e: Exception) {
            return Some(e)
        }
    }
    return None
}

private let PrecheckEnumTopKeys: Array<String> = ["mode", "log-level", "find-process-mode"]
private let PrecheckEnumDnsKeys: Array<String> = ["enhanced-mode", "fake-ip-filter-mode"]
private let PrecheckEnumTunKeys: Array<String> = ["stack"]

private func hasKey(table: Array<String>, k: String): Bool {
    for (name in table) {
        if (name == k) {
            return true
        }
    }
    return false
}

// 按文档键序扫一遍顶层与 dns/tun 两段，命中第一个非法枚举即返回（上游语义）。
public func PrecheckRawEnums(v: Any): Option<Exception> {
    if (!IsAnyMap(v)) {
        return None
    }
    for ((k, val) in AnyMapPairs(v)) {
        if (hasKey(PrecheckEnumTopKeys, k)) {
            if (let Some(e) <- precheckEnumKey(k, val)) {
                return Some(e)
            }
        } else if (k == "dns" && IsAnyMap(val)) {
            for ((dk, dv) in AnyMapPairs(val)) {
                if (hasKey(PrecheckEnumDnsKeys, dk)) {
                    if (let Some(e) <- precheckEnumKey(dk, dv)) {
                        return Some(e)
                    }
                }
            }
        } else if (k == "tun" && IsAnyMap(val)) {
            for ((tk, tv) in AnyMapPairs(val)) {
                if (hasKey(PrecheckEnumTunKeys, tk)) {
                    if (let Some(e) <- precheckEnumKey(tk, tv)) {
                        return Some(e)
                    }
                }
            }
        }
    }
    return None
}

// UnmarshalRawConfig 解码 yaml 配置到 RawConfig（带默认值）。
// 返回 (rawCfg, err)；age armor 配置报 "decrypt config error"。
public func UnmarshalRawConfig(buf: Array<Byte>): (RawConfig, Option<Exception>) {
    registerConfigTextDecoders()
    let rawCfg = DefaultRawConfig()
    let text = String.fromUtf8(buf)
    // age armor 检测：非 armor 原样返回（上游 age.DecryptBytes 语义），armor 报错
    if (text.startsWith(AgeFileHeader)) {
        return (rawCfg, Some(Exception("decrypt config error: age decrypt not supported")))
    }
    var v: Any
    var rootPos = yaml.NewNullPos()
    try {
        let (val, rp) = yaml.UnmarshalOrderedWithPos(text)
        v = val
        rootPos = rp
    } catch (e: Exception) {
        return (rawCfg, Some(e))
    }
    // 上游口径的类型错/重复键/fatal 文案预检（批 160-B，见 goyaml160.cj）。
    // 预检通过即意味着上游能干净解码，后续 structure 不再自行抛类型错。
    if (let Some(msg) <- CheckRawConfigYaml(rootPos)) {
        return (rawCfg, Some(Exception(msg)))
    }
    if (let Some(e) <- PrecheckRawEnums(v)) {
        return (rawCfg, Some(e))
    }
    // WeaklyTypedInput 对齐 go-yaml v3 标量宽松语义（int 标量可入 String 字段，如
    // sniffer.sniff.TLS.ports: [443]）；JSONMode 维持 Int64→Uint 等既有转换
    let dec = structure.NewDecoder(structure.Option(TagName: "yaml", WeaklyTypedInput: true,
        JSONMode: true, GoYamlMode: true))
    try {
        dec.Decode(v, rawCfg)
    } catch (e: Exception) {
        return (rawCfg, Some(e))
    }
    return (rawCfg, None)
}

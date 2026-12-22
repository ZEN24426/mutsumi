package mortis_ctl.config

// 对照 mihomo config/config.go 的结果结构（General/Inbound/.../Config）与全部
// parse* 子解析器。差异说明：
// 1. Go 的 struct 内嵌（General 内嵌 Inbound）在 Cangjie 用显式字段 Inbound 承载，
//    访问路径为 general.Inbound.Tun（上游 general.Tun）。
// 2. parseProxies 已回补（二十一批，adapter/provider/outboundgroup 组件就绪）；
//    parseListeners 仍依赖 listener 组件（未移植 [-]），直接抛异常。
// 3. temporaryUpdateGeneral 为上游 go:linkname hack，此处直接内联（批 158：
//    仅 geodata 7 全局，parse 结束后回滚；UA/ETag 临时项仍未复刻）。
// 4. dns.ParseNameServer wireguard init hook 跳过（wireguard 未移植）。
// 5. 各子解析器失败抛 IllegalArgumentException；顶层 Parse/ParseRawConfig 捕获
//    转为 (Option<Config>, Option<Exception>)。
// 6. AuthUser 内聚于本包（上游 component/auth 未移植，仅 hub 需要）。

import std.collection.{ArrayList, HashMap}
import std.sort.sort
import std.time.DateTime

import mutsumi_outbound.adapter.{NewProxy, ParseProxy, ProxyOption}
import mutsumi_outbound.adapter.outbound
import mutsumi_outbound.adapter.outboundgroup
import mutsumi_outbound.adapter.provider
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.orderedmap.OrderedMap
import mutsumi_base.common.url
import mutsumi_base.common.utils
import mutsumi_core.component.cidr
import mutsumi_core.component.fakeip
import mutsumi_core.component.geodata
import mutsumi_core.component.process
import mutsumi_core.component.resolver
import mutsumi_core.component.sniffer
import mutsumi_core.component.trie
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_contract.constant.sniffer as snifferTypes
import mutsumi_core.dns
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.inbound as IN
import mutsumi_log.log
import mutsumi_core.rules as R
import mutsumi_core.rules.common as RC
import mutsumi_core.rules.provider as RP
import mutsumi_core.rules.wrapper as RW

// === AuthUser（上游 component/auth/auth.go）===

// AuthUser 内聚于 config 包：MiaoMeng 未建 auth 包（listener/reality 等未移植 [-]）。
public struct AuthUser {
    public let User: String
    public let Pass: String

    public init(user!: String, pass!: String) {
        User = user
        Pass = pass
    }
}

// === 结果结构 ===

// Inbound config（上游内嵌于 General，此处为独立结构）
public class Inbound {
    public var Port: Int64 = 0
    public var SocksPort: Int64 = 0
    public var RedirPort: Int64 = 0
    public var TProxyPort: Int64 = 0
    public var MixedPort: Int64 = 0
    public var Tun: LC.Tun = LC.Tun()
    public var TuicServer: LC.TuicServer = LC.TuicServer()
    public var ShadowSocksConfig: String = ""
    public var VmessConfig: String = ""
    public var Authentication: ArrayList<String> = ArrayList<String>()
    public var SkipAuthPrefixes: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public var LanAllowedIPs: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public var LanDisAllowedIPs: ArrayList<netip.Prefix> = ArrayList<netip.Prefix>()
    public var AllowLan: Bool = false
    public var BindAddress: String = ""
    public var InboundTfo: Bool = false
    public var InboundMPTCP: Bool = false

    public init() {
    }
}

// General config
public class General {
    // 上游内嵌 Inbound；Cangjie 显式字段承载
    public var Inbound: Inbound = Inbound()
    public var Mode: constant.TunnelMode = constant.TunnelMode.Rule
    public var UnifiedDelay: Bool = false
    public var LogLevel: log.LogLevel = log.LogLevel.INFO
    public var IPv6: Bool = false
    public var Interface: String = ""
    public var RoutingMark: Int64 = 0
    public var GeoXUrl: GeoXUrl = GeoXUrl()
    public var GeoAutoUpdate: Bool = false
    public var GeoUpdateInterval: Int64 = 0
    public var GeodataMode: Bool = false
    public var GeodataLoader: String = ""
    public var GeositeMatcher: String = ""
    public var TCPConcurrent: Bool = false
    public var FindProcessMode: process.FindProcessMode = process.FindProcessMode.FindProcessStrict
    public var Sniffing: Bool = false
    public var GlobalUA: String = ""
    public var ETagSupport: Bool = false
    public var KeepAliveIdle: Int64 = 0
    public var KeepAliveInterval: Int64 = 0
    public var DisableKeepAlive: Bool = false

    public init() {
    }
}

// GeoXUrl config
public class GeoXUrl {
    public var GeoIp: String = ""
    public var Mmdb: String = ""
    public var ASN: String = ""
    public var GeoSite: String = ""

    public init() {
    }
}

// Controller config
public class Controller {
    public var ExternalController: String = ""
    public var ExternalControllerTLS: String = ""
    public var ExternalControllerUnix: String = ""
    public var ExternalControllerPipe: String = ""
    public var ExternalControllerRoutingMark: Int64 = 0
    public var ExternalUI: String = ""
    public var ExternalUIURL: String = ""
    public var ExternalUIName: String = ""
    public var ExternalDohServer: String = ""
    public var Secret: String = ""
    public var Cors: Cors = Cors()

    public init() {
    }
}

public class Cors {
    public var AllowOrigins: Array<String> = Array<String>(0, repeat: "")
    public var AllowPrivateNetwork: Bool = false

    public init() {
    }
}

// Experimental config
public class Experimental {
    public var QUICGoDisableGSO: Bool = false
    public var QUICGoDisableECN: Bool = false
    public var IP4PEnable: Bool = false

    public init() {
    }
}

// IPTables config
public class IPTables {
    public var Enable: Bool = false
    public var InboundInterface: String = ""
    public var Bypass: Array<String> = Array<String>(0, repeat: "")
    public var DnsRedirect: Bool = false

    public init() {
    }
}

// NTP config
public class NTP {
    public var Enable: Bool = false
    public var Server: String = ""
    public var Port: Int64 = 0
    public var Interval: Int64 = 0
    public var DialerProxy: String = ""
    public var WriteToSystem: Bool = false

    public init() {
    }
}

// DNS config
public class DNS {
    public var Enable: Bool = false
    public var PreferH3: Bool = false
    public var IPv6: Bool = false
    public var IPv6Timeout: UInt64 = 0
    public var UseHosts: Bool = false
    public var UseSystemHosts: Bool = false
    public var NameServer: Array<dns.NameServer> = emptyNameServers()
    public var Fallback: Array<dns.NameServer> = emptyNameServers()
    public var FallbackIPFilter: Array<constant.IpMatcher> = emptyIpMatchers()
    public var FallbackDomainFilter: Array<constant.DomainMatcher> = emptyDomainMatchers()
    public var FallbackLazyQuery: Bool = false
    public var Listen: String = ""
    public var ListenRoutingMark: Int64 = 0
    public var EnhancedMode: constant.DNSMode = constant.DNSMode.DNSNormal
    public var DefaultNameserver: Array<dns.NameServer> = emptyNameServers()
    public var CacheAlgorithm: String = ""
    public var CacheMaxSize: Int64 = 0
    public var FakeIPRange: netip.Prefix = netip.PrefixFrom(netip.Addr(), -1)
    public var FakeIPPool: Option<fakeip.Pool> = None
    public var FakeIPRange6: netip.Prefix = netip.PrefixFrom(netip.Addr(), -1)
    public var FakeIPPool6: Option<fakeip.Pool> = None
    public var FakeIPSkipper: Option<fakeip.Skipper> = None
    public var FakeIPTTL: Int64 = 0
    public var FakeIPDisableMapping: Bool = false
    public var NameServerPolicy: Array<dns.Policy> = emptyPolicies()
    public var ProxyServerNameserver: Array<dns.NameServer> = emptyNameServers()
    public var ProxyServerPolicy: Array<dns.Policy> = emptyPolicies()
    public var DirectNameServer: Array<dns.NameServer> = emptyNameServers()
    public var DirectFollowPolicy: Bool = false

    public init() {
    }
}

// Profile config
public class Profile {
    public var StoreSelected: Bool = false
    public var StoreFakeIP: Bool = false

    public init() {
    }
}

// TLS config
public class TLS {
    public var Certificate: String = ""
    public var PrivateKey: String = ""
    public var ClientAuthType: String = ""
    public var ClientAuthCert: String = ""
    public var EchKey: String = ""
    public var CustomTrustCert: Array<String> = Array<String>(0, repeat: "")

    public init() {
    }
}

// Config is mihomo config manager
public class Config {
    public var General: General = General()
    public var Controller: Controller = Controller()
    public var Experimental: Experimental = Experimental()
    public var IPTables: IPTables = IPTables()
    public var NTP: NTP = NTP()
    public var DNS: DNS = DNS()
    public var Hosts: trie.DomainTrie<resolver.HostValue> = trie.DomainTrie<resolver.HostValue>()
    public var Profile: Profile = Profile()
    public var Rules: Array<constant.Rule> = emptyRules()
    public var SubRules: HashMap<String, Array<constant.Rule>> = HashMap<String, Array<constant.Rule>>()
    public var Users: Array<AuthUser> = Array<AuthUser>(0, repeat: AuthUser(user: "", pass: ""))
    public var Proxies: HashMap<String, constant.Proxy> = HashMap<String, constant.Proxy>()
    public var Listeners: HashMap<String, constant.InboundListener> =
        HashMap<String, constant.InboundListener>()
    public var Providers: HashMap<String, P.ProxyProvider> = HashMap<String, P.ProxyProvider>()
    public var RuleProviders: HashMap<String, P.RuleProvider> = HashMap<String, P.RuleProvider>()
    public var Tunnels: Array<LC.Tunnel> = Array<LC.Tunnel>(0, repeat: LC.Tunnel())
    public var Sniffer: sniffer.Config = sniffer.Config()
    public var TLS: TLS = TLS()

    public init() {
    }
}

func emptyNameServers(): Array<dns.NameServer> {
    return ArrayList<dns.NameServer>().toArray()
}

func emptyPolicies(): Array<dns.Policy> {
    return ArrayList<dns.Policy>().toArray()
}

func emptyIpMatchers(): Array<constant.IpMatcher> {
    return ArrayList<constant.IpMatcher>().toArray()
}

func emptyDomainMatchers(): Array<constant.DomainMatcher> {
    return ArrayList<constant.DomainMatcher>().toArray()
}

func emptyRules(): Array<constant.Rule> {
    return ArrayList<constant.Rule>().toArray()
}

// === Parse / ParseRawConfig ===

// Parse config
public func Parse(buf: Array<Byte>): (Option<Config>, Option<Exception>) {
    let (rawCfg, err) = UnmarshalRawConfig(buf)
    if (err.isSome()) {
        return (None, err)
    }
    return ParseRawConfig(rawCfg)
}

// parseRawConfigInternal 抛异常版本（供 ParseRawConfig 包装）。
func parseRawConfigInternal(rawCfg: RawConfig): Config {
    let config = Config()
    log.Infoln("Start initial configuration in progress") // Segment finished in xxm
    let startTime = DateTime.now()

    let general = parseGeneral(rawCfg)
    config.General = general

    // 上游 temporaryUpdateGeneral 的 geodata 面（config.go:637-642，go:linkname hack）：
    // 解析期 parseRules/parseRuleProviders 对 geodata 的加载/下载依赖这些值；
    // 缺了这段时 InitGeoIP 拿到空 url 直接失败（geo 缺失 + 无网络 = 订阅整体不可用）。
    // 解析结束回滚，正式生效仍由 executor.updateGeneral 负责。
    let oldGeodataMode = geodata.GeodataMode()
    let oldLoader = geodata.LoaderName()
    let oldMatcher = geodata.SiteMatcherName()
    let oldGeoIpUrl = geodata.GeoIpUrl()
    let oldGeoSiteUrl = geodata.GeoSiteUrl()
    let oldMmdbUrl = geodata.MmdbUrl()
    let oldAsnUrl = geodata.ASNUrl()
    geodata.SetGeodataMode(general.GeodataMode)
    geodata.SetLoader(general.GeodataLoader)
    geodata.SetSiteMatcher(general.GeositeMatcher)
    geodata.SetGeoIpUrl(general.GeoXUrl.GeoIp)
    geodata.SetGeoSiteUrl(general.GeoXUrl.GeoSite)
    geodata.SetMmdbUrl(general.GeoXUrl.Mmdb)
    geodata.SetASNUrl(general.GeoXUrl.ASN)
    try {
        config.Controller = parseController(rawCfg)
        config.Experimental = parseExperimental(rawCfg)
        config.IPTables = parseIPTables(rawCfg)
        config.NTP = parseNTP(rawCfg)
        config.Profile = parseProfile(rawCfg)
        config.TLS = parseTLS(rawCfg)

        let (proxies, providers) = parseProxies(rawCfg)
        config.Proxies = proxies
        config.Providers = providers

        config.Listeners = parseListeners(rawCfg)

        log.Infoln("Geodata Loader mode: ${geodata.LoaderName()}")
        log.Infoln("Geosite Matcher implementation: ${geodata.SiteMatcherName()}")
        config.RuleProviders = parseRuleProviders(rawCfg)

        config.SubRules = parseSubRules(rawCfg, proxies, config.RuleProviders)
        config.Rules = parseRules(rawCfg.Rule, proxies, config.RuleProviders, config.SubRules, "rules")

        config.Hosts = parseHosts(rawCfg)

        parseIPV6(rawCfg) // must before DNS and Tun

        let dnsCfg = parseDNS(rawCfg, config.RuleProviders)
        config.DNS = dnsCfg

        parseTun(rawCfg.Tun, dnsCfg, config.General)
        parseTuicServer(rawCfg.TuicServer, config.General)

        config.Users = parseAuthentication(rawCfg.Authentication)

        config.Tunnels = rawCfg.Tunnels.toArray()
        // verify tunnels
        for (t in config.Tunnels) {
            if (t.Proxy.size > 0) {
                if (!config.Proxies.contains(t.Proxy)) {
                    throw IllegalArgumentException("tunnel proxy ${t.Proxy} not found")
                }
            }
        }

        config.Sniffer = parseSniffer(rawCfg.Sniffer, config.RuleProviders)
    } finally {
        geodata.SetGeodataMode(oldGeodataMode)
        geodata.SetLoader(oldLoader)
        geodata.SetSiteMatcher(oldMatcher)
        geodata.SetGeoIpUrl(oldGeoIpUrl)
        geodata.SetGeoSiteUrl(oldGeoSiteUrl)
        geodata.SetMmdbUrl(oldMmdbUrl)
        geodata.SetASNUrl(oldAsnUrl)
    }

    let elapsedMs = (DateTime.now() - startTime).toMilliseconds()
    log.Infoln("Initial configuration complete, total time: ${elapsedMs}ms") // Segment finished in xxm

    return config
}

// ParseRawConfig 将 RawConfig 解析为 Config。
public func ParseRawConfig(rawCfg: RawConfig): (Option<Config>, Option<Exception>) {
    try {
        return (Some(parseRawConfigInternal(rawCfg)), None)
    } catch (e: Exception) {
        return (None, Some(e))
    }
}

// === 子解析器 ===

public func parseGeneral(cfg: RawConfig): General { // public：供 verify 向量测试
    if (cfg.GlobalClientFingerprint != "") {
        log.Errorln("The `global-client-fingerprint` configuration is removed, " +
            "please set `client-fingerprint` directly on the proxy instead")
    }
    let general = General()
    let inbound = general.Inbound
    inbound.Port = cfg.Port
    inbound.SocksPort = cfg.SocksPort
    inbound.RedirPort = cfg.RedirPort
    inbound.TProxyPort = cfg.TProxyPort
    inbound.MixedPort = cfg.MixedPort
    inbound.ShadowSocksConfig = cfg.ShadowSocksConfig
    inbound.VmessConfig = cfg.VmessConfig
    inbound.AllowLan = cfg.AllowLan
    inbound.SkipAuthPrefixes = cfg.SkipAuthPrefixes
    inbound.LanAllowedIPs = cfg.LanAllowedIPs
    inbound.LanDisAllowedIPs = cfg.LanDisAllowedIPs
    inbound.BindAddress = cfg.BindAddress
    inbound.InboundTfo = cfg.InboundTfo
    inbound.InboundMPTCP = cfg.InboundMPTCP
    general.UnifiedDelay = cfg.UnifiedDelay
    general.Mode = constant.ParseTunnelMode(cfg.Mode)
    general.LogLevel = log.ParseLogLevel(cfg.LogLevel)
    general.IPv6 = cfg.IPv6
    general.Interface = cfg.Interface
    general.RoutingMark = cfg.RoutingMark
    general.GeoXUrl.GeoIp = cfg.GeoXUrl.GeoIp
    general.GeoXUrl.Mmdb = cfg.GeoXUrl.Mmdb
    general.GeoXUrl.ASN = cfg.GeoXUrl.ASN
    general.GeoXUrl.GeoSite = cfg.GeoXUrl.GeoSite
    general.GeoAutoUpdate = cfg.GeoAutoUpdate
    general.GeoUpdateInterval = cfg.GeoUpdateInterval
    general.GeodataMode = cfg.GeodataMode
    general.GeodataLoader = cfg.GeodataLoader
    general.GeositeMatcher = cfg.GeositeMatcher
    general.TCPConcurrent = cfg.TCPConcurrent
    general.FindProcessMode = process.ParseFindProcessMode(cfg.FindProcessMode)
    general.GlobalUA = cfg.GlobalUA
    general.ETagSupport = cfg.ETagSupport
    general.KeepAliveIdle = cfg.KeepAliveIdle
    general.KeepAliveInterval = cfg.KeepAliveInterval
    general.DisableKeepAlive = cfg.DisableKeepAlive
    return general
}

// pathIsLocal 近似 Go filepath.IsLocal：非绝对路径且不含 ".." 元素。
func pathIsLocal(p: String): Bool {
    if (p == "" || p.startsWith("/")) {
        return false
    }
    for (seg in p.split("/")) {
        if (seg == "..") {
            return false
        }
    }
    return true
}

func parseController(cfg: RawConfig): Controller {
    let uiPath = cfg.ExternalUI
    if (uiPath != "" && !constant.Path.IsSafePath(uiPath)) {
        throw constant.Path.ErrNotSafePath(uiPath)
    }
    let uiName = cfg.ExternalUIName
    if (uiName != "" && !pathIsLocal(uiName)) {
        throw IllegalArgumentException("external UI name is not local: ${uiName}")
    }
    let c = Controller()
    c.ExternalController = cfg.ExternalController
    c.ExternalUI = cfg.ExternalUI
    c.ExternalUIURL = cfg.ExternalUIURL
    c.ExternalUIName = cfg.ExternalUIName
    c.Secret = cfg.Secret
    c.ExternalControllerRoutingMark = cfg.ExternalControllerRoutingMark
    c.ExternalControllerPipe = cfg.ExternalControllerPipe
    c.ExternalControllerUnix = cfg.ExternalControllerUnix
    c.ExternalControllerTLS = cfg.ExternalControllerTLS
    c.ExternalDohServer = cfg.ExternalDohServer
    c.Cors.AllowOrigins = cfg.ExternalControllerCors.AllowOrigins.toArray()
    c.Cors.AllowPrivateNetwork = cfg.ExternalControllerCors.AllowPrivateNetwork
    return c
}

func parseExperimental(cfg: RawConfig): Experimental {
    let e = Experimental()
    e.QUICGoDisableGSO = cfg.Experimental.QUICGoDisableGSO
    e.QUICGoDisableECN = cfg.Experimental.QUICGoDisableECN
    e.IP4PEnable = cfg.Experimental.IP4PEnable
    return e
}

func parseIPTables(cfg: RawConfig): IPTables {
    let i = IPTables()
    i.Enable = cfg.IPTables.Enable
    i.InboundInterface = cfg.IPTables.InboundInterface
    i.Bypass = cfg.IPTables.Bypass.toArray()
    i.DnsRedirect = cfg.IPTables.DnsRedirect
    return i
}

func parseNTP(cfg: RawConfig): NTP {
    let n = NTP()
    n.Enable = cfg.NTP.Enable
    n.Server = cfg.NTP.Server
    n.Port = cfg.NTP.Port
    n.Interval = cfg.NTP.Interval
    n.DialerProxy = cfg.NTP.DialerProxy
    n.WriteToSystem = cfg.NTP.WriteToSystem
    return n
}

func parseProfile(cfg: RawConfig): Profile {
    let p = Profile()
    p.StoreSelected = cfg.Profile.StoreSelected
    p.StoreFakeIP = cfg.Profile.StoreFakeIP
    return p
}

func parseTLS(cfg: RawConfig): TLS {
    let t = TLS()
    t.Certificate = cfg.TLS.Certificate
    t.PrivateKey = cfg.TLS.PrivateKey
    t.ClientAuthType = cfg.TLS.ClientAuthType
    t.ClientAuthCert = cfg.TLS.ClientAuthCert
    t.EchKey = cfg.TLS.EchKey
    t.CustomTrustCert = cfg.TLS.CustomTrustCert.toArray()
    return t
}

// parseProxies：解析代理/分组/provider（对照 Go parseProxies）。
// 差异：T.Tunnel 全局未注入（tunnel 执行器未移植 [-]）：
// ParseProxy 不带 WithTunnelForAPI、ParseProxyProvider 传 None；
// 其余流程（六内置代理、dagSort、provider 解析、分组解析、ReservedName
// compatible provider、GLOBAL selector、validateDialerProxies）逐行对齐。
func parseProxies(cfg: RawConfig): (HashMap<String, constant.Proxy>, HashMap<String, P.ProxyProvider>) {
    let proxies = HashMap<String, constant.Proxy>()
    let providersMap = HashMap<String, P.ProxyProvider>()
    let proxiesConfig = cfg.Proxy
    let groupsConfig = cfg.ProxyGroup
    let providersConfig = cfg.ProxyProvider

    let proxyList = ArrayList<String>()
    let allProxies = ArrayList<String>()
    var hasGlobal = false

    proxies.add("DIRECT", NewProxy(outbound.NewDirect()))
    proxies.add("REJECT", NewProxy(outbound.NewReject()))
    proxies.add("REJECT-DROP", NewProxy(outbound.NewRejectDrop()))
    proxies.add("COMPATIBLE", NewProxy(outbound.NewCompatible()))
    proxies.add("PASS", NewProxy(outbound.NewPass()))
    proxies.add("PASS-RULE", NewProxy(outbound.NewPassRule()))
    proxyList.add("DIRECT")
    proxyList.add("REJECT")

    // parse proxy
    var idx: Int64 = 0
    let noOpts = Array<ProxyOption>(0, repeat: ProxyOption())
    for (mapping in proxiesConfig) {
        let (proxyOpt, errOpt) = ParseProxy(mapping, noOpts)
        if (errOpt.isSome()) {
            throw IllegalArgumentException("proxy ${idx}: ${(errOpt.getOrThrow()).message}")
        }
        let proxy = proxyOpt.getOrThrow()

        if (proxies.contains(proxy.Name())) {
            throw IllegalArgumentException("proxy ${proxy.Name()} is the duplicate name")
        }
        proxies.add(proxy.Name(), proxy)
        proxyList.add(proxy.Name())
        allProxies.add(proxy.Name())
        idx += 1
    }

    // keep the original order of ProxyGroups in config file
    idx = 0
    for (mapping in groupsConfig) {
        let nameRaw = mapping.get("name")
        if (nameRaw.isNone() || !(nameRaw.getOrThrow() is String)) {
            throw IllegalArgumentException("proxy group ${idx}: missing name")
        }
        let groupName = (nameRaw.getOrThrow() as String).getOrThrow()
        if (groupName == "GLOBAL") {
            hasGlobal = true
        }
        proxyList.add(groupName)
        idx += 1
    }

    // check if any loop exists and sort the ProxyGroups
    if (let Some(e) <- proxyGroupsDagSort(groupsConfig)) {
        throw e
    }

    let allProviders = ArrayList<String>()
    // parse and initial providers
    for ((name, mapping) in providersConfig) {
        if (name == provider.ReservedName) {
            throw IllegalArgumentException("can not defined a provider called `${provider.ReservedName}`")
        }

        let pd = try {
            provider.ParseProxyProvider(name, mapping, None)
        } catch (e: Exception) {
            throw IllegalArgumentException("parse proxy provider ${name} error: ${e.message}")
        }

        providersMap.add(name, pd)
        allProviders.add(name)
    }

    let allProxiesArr = allProxies.toArray()
    let allProvidersArr = allProviders.toArray()
    sort(allProxiesArr)
    sort(allProvidersArr)

    // parse proxy group
    idx = 0
    for (mapping in groupsConfig) {
        let group = try {
            outboundgroup.ParseProxyGroup(mapping, proxies, providersMap, allProxiesArr, allProvidersArr)
        } catch (e: Exception) {
            throw IllegalArgumentException("proxy group[${idx}]: ${e.message}")
        }

        let groupName = group.Name()
        if (proxies.contains(groupName)) {
            throw IllegalArgumentException("proxy group ${groupName}: the duplicate name")
        }

        proxies.add(groupName, NewProxy(group))
        idx += 1
    }

    let ps = ArrayList<constant.Proxy>()
    for (v in proxyList) {
        let p = (proxies.get(v)).getOrThrow()
        if (p.Type() == constant.AdapterType.Pass || p.Type() == constant.AdapterType.PassRule) {
            continue
        }
        ps.add(p)
    }
    let hc = provider.NewHealthCheck(ps.toArray(), "", UInt64(5000), UInt64(0), true, utils.NewUInt16Ranges(""))
    let pd = provider.NewCompatibleProvider(provider.ReservedName, ps.toArray(), hc)
    providersMap.add(provider.ReservedName, pd)

    if (!hasGlobal) {
        let gco = outboundgroup.GroupCommonOption()
        gco.Name = "GLOBAL"
        let global = outboundgroup.NewSelector(gco, outboundgroup.SelectorOption(),
            (proxies.get("COMPATIBLE")).getOrThrow(), [pd])
        proxies.add("GLOBAL", NewProxy(global))
    }

    // validate dialer-proxy references
    if (let Some(e) <- validateDialerProxies(proxies)) {
        throw e
    }

    return (proxies, providersMap)
}

// parseListeners 解析 listeners 配置段。
func parseListeners(cfg: RawConfig): HashMap<String, constant.InboundListener> {
    let listeners = HashMap<String, constant.InboundListener>()
    var index: Int64 = 0
    for (mapping in cfg.Listeners) {
        let inboundListener = try {
            IN.ParseListener(mapping)
        } catch (e: Exception) {
            throw Exception("listener ${index}: ${e.message}")
        }

        let name = inboundListener.Name()
        if (listeners.contains(name)) {
            throw Exception("listener ${name} is the duplicate name")
        }

        listeners.add(name, inboundListener)
        index += 1
    }
    return listeners
}

// parseRuleProviders 解析 rule-providers。
// 差异：上游先 SetTunnel(T.Tunnel) 注入全局 Tunnel 再解析；MiaoMeng tunnel 包
// 未移植 [-]，跳过注入（provider 内 Tunnel 引用为 Option，缺失时按无 Tunnel 处理）。
func parseRuleProviders(cfg: RawConfig): HashMap<String, P.RuleProvider> {
    let ruleProviders = HashMap<String, P.RuleProvider>()
    // RP.SetTunnel(T.Tunnel)：跳过（tunnel 未移植）
    for ((name, mapping) in cfg.RuleProvider) {
        let rp = RP.ParseRuleProvider(name, mapping, R.ParseRule)
        ruleProviders.add(name, rp)
    }
    return ruleProviders
}

// public：供 verify 向量测试。
public func parseSubRules(cfg: RawConfig, proxies: HashMap<String, constant.Proxy>,
        ruleProviders: HashMap<String, P.RuleProvider>): HashMap<String, Array<constant.Rule>> {
    let subRules = HashMap<String, Array<constant.Rule>>()
    let keys = ArrayList<String>()
    for ((name0, _) in cfg.SubRules) {
        keys.add(name0)
    }
    for (name in keys) {
        subRules.add(name, emptyRules())
    }
    for ((name, rawRules) in cfg.SubRules) {
        if (name.size == 0) {
            throw IllegalArgumentException("sub-rule name is empty")
        }
        let rules = parseRules(rawRules, proxies, ruleProviders, subRules, "sub-rules[${name}]")
        subRules.add(name, rules)
    }
    verifySubRule(subRules)
    return subRules
}

func verifySubRule(subRules: HashMap<String, Array<constant.Rule>>): Unit {
    let keys = ArrayList<String>()
    for ((name0, _) in subRules) {
        keys.add(name0)
    }
    for (name in keys) {
        verifySubRuleCircularReferences(name, subRules, Array<String>(0, repeat: ""))
    }
}

func verifySubRuleCircularReferences(n: String, subRules: HashMap<String, Array<constant.Rule>>,
        arr0: Array<String>): Unit {
    var arr = ArrayList<String>()
    for (e in arr0) {
        arr.add(e)
    }
    arr.add(n)
    let rulesOpt = subRules.get(n)
    if (rulesOpt.isNone()) {
        return
    }
    let rules = rulesOpt.getOrThrow()
    var i: Int64 = 0
    for (rule in rules) {
        if (rule.RuleType() == constant.RuleType.SubRules) {
            if (!subRules.contains(rule.Adapter())) {
                throw IllegalArgumentException("sub-rule[${i}:${n}] error: [${rule.Adapter()}] not found")
            }
            if (containsStr(arr, rule.Adapter())) {
                arr.add(rule.Adapter())
                throw IllegalArgumentException("sub-rule error: circular references [${joinStr(arr, "->")}]")
            }
            verifySubRuleCircularReferences(rule.Adapter(), subRules, arr.toArray())
        }
        i += 1
    }
}

func containsStr(arr: ArrayList<String>, v: String): Bool {
    for (c in arr) {
        if (v == c) {
            return true
        }
    }
    return false
}

// public：供 verify 向量测试。
public func parseRules(rulesConfig: ArrayList<String>, proxies: HashMap<String, constant.Proxy>,
        ruleProviders: HashMap<String, P.RuleProvider>, subRules: HashMap<String, Array<constant.Rule>>,
        format: String): Array<constant.Rule> {
    let rules = ArrayList<constant.Rule>()

    // parse rules
    var idx: Int64 = 0
    for (line in rulesConfig) {
        let parsedPayload = RC.ParseRulePayload(line, true)
        let tp = parsedPayload.tp
        let payload = parsedPayload.payload
        let target = parsedPayload.target
        let params = parsedPayload.params
        if (target == "") {
            throw IllegalArgumentException("${format}[${idx}] [${line}] error: format invalid")
        }
        if (!proxies.contains(target)) {
            if (tp != "SUB-RULE") {
                throw IllegalArgumentException(
                    "${format}[${idx}] [${line}] error: proxy [${target}] not found")
            } else if (!subRules.contains(target)) {
                throw IllegalArgumentException(
                    "${format}[${idx}] [${line}] error: sub-rule [${target}] not found")
            }
        }
        // 上游 NewRule 失败同样走 rules[i] [line] error: 包装（oracle：
        // "rules[0] [GEOIP,CN,p1] error: can't download GeoIP.dat: ..."）
        var parsed: constant.Rule
        try {
            parsed = R.ParseRule(tp, payload, target, params, subRules)
        } catch (e: Exception) {
            throw IllegalArgumentException(
                "${format}[${idx}] [${line}] error: ${e.message}")
        }
        for (name in parsed.ProviderNames()) {
            if (!ruleProviders.contains(name)) {
                throw IllegalArgumentException(
                    "${format}[${idx}] [${line}] error: rule set [${name}] not found")
            }
        }
        if (format == "rules") { // only wrap top level rules
            parsed = RW.NewRuleWrapper(parsed)
        }
        rules.add(parsed)
        idx += 1
    }
    return rules.toArray()
}

// anyToDisplay 近似 Go fmt %v：Any 不实现 ToString，按常见 YAML 类型展开。
func anyToDisplay(v: Any): String {
    match (v) {
        case s: String =>
            s
        case i: Int64 =>
            "${i}"
        case b: Bool =>
            "${b}"
        case f: Float64 =>
            "${f}"
        case arr: ArrayList<Any> =>
            let parts = ArrayList<String>()
            for (e in arr) {
                parts.add(anyToDisplay(e))
            }
            "[" + joinAnyList(parts) + "]"
        case arr: Array<Any> =>
            let parts = ArrayList<String>()
            for (e in arr) {
                parts.add(anyToDisplay(e))
            }
            "[" + joinAnyList(parts) + "]"
        case _ =>
            "<value>"
    }
}

func joinAnyList(parts: ArrayList<String>): String {
    var s = ""
    var first = true
    for (p in parts) {
        if (!first) {
            s += " "
        }
        s += p
        first = false
    }
    return s
}

// public：供 verify 向量测试。
public func parseHosts(cfg: RawConfig): trie.DomainTrie<resolver.HostValue> {
    let tree = trie.DomainTrie<resolver.HostValue>()

    // add default hosts
    let loopbackBytes: Array<Byte> = [127, 0, 0, 1]
    let (hostValue, _) = resolver.NewHostValueByIPs(
        Array<netip.Addr>(1, { i => netip.AddrFrom4(loopbackBytes) }))
    match (tree.Insert("localhost", hostValue)) {
        case Some(e) =>
            log.Errorln("insert localhost to host error: ${e.message}")
        case None =>
            ()
    }

    if (cfg.Hosts.size != 0) {
        for ((domain, anyValue) in cfg.Hosts) {
            let (hosts0, err0) = utils.ToStringSlice(anyValue)
            if (err0.isSome()) {
                throw (err0.getOrThrow())
            }
            let hosts = hosts0
            if (hosts.size == 1 && hosts[0] == "lan") {
                // 差异：std 无接口枚举（InterfaceAddrs 不可用），无法展开本机地址，
                // 保持 ["lan"] 并记录错误（上游仅在 InterfaceAddrs 失败时走此路径）
                log.Errorln("insert lan to host error: InterfaceAddrs not supported")
            }
            let (value, errV) = resolver.NewHostValue(hosts)
            if (errV.isSome()) {
                throw IllegalArgumentException("${anyToDisplay(anyValue)} is not a valid value")
            }
            let hv = value
            if (hv.IsDomain) {
                var nodeOpt = tree.Search(hv.Domain)
                while (nodeOpt.isSome()) {
                    let node = nodeOpt.getOrThrow()
                    let data = node.Data()
                    if (!data.IsDomain) {
                        break
                    }
                    if (data.Domain == domain) {
                        throw IllegalArgumentException(
                            "${domain}, there is a cycle in domain name mapping")
                    }
                    nodeOpt = tree.Search(data.Domain)
                }
            }
            match (tree.Insert(domain, hv)) {
                case Some(e) =>
                    log.Warnln("skip invalid hosts entry: ${e.message}")
                case None =>
                    ()
            }
        }
    }
    tree.Optimize()
    return tree
}

func hostWithDefaultPort(host: String, defPort: String): (String, Option<Exception>) {
    var hostname = ""
    var port = ""
    try {
        let hp = net.SplitHostPort(host)
        hostname = hp.Host
        port = hp.Port
    } catch (e: Exception) {
        if (!e.message.contains("missing port")) {
            return ("", Some(e))
        }
        let host2 = host + ":" + defPort
        try {
            let hp = net.SplitHostPort(host2)
            hostname = hp.Host
            port = hp.Port
        } catch (e2: Exception) {
            return ("", Some(e2))
        }
    }
    return (net.JoinHostPort(hostname, port), None)
}

// nsSchemeResult 为 parseNameServer 各 scheme 分支的统一返回。
struct nsSchemeResult {
    let addr: String
    let dnsNetType: String
    let err: Option<Exception>

    init(addr: String, dnsNetType: String, err: Option<Exception>) {
        this.addr = addr
        this.dnsNetType = dnsNetType
        this.err = err
    }
}

// 各 scheme 分支（match 多语句臂需提取辅助函数）
func nsUDP(u: url.URL): nsSchemeResult {
    let (addr, err) = hostWithDefaultPort(u.host, "53")
    return nsSchemeResult(addr, "", err) // UDP
}

func nsTCP(u: url.URL): nsSchemeResult {
    let (addr, err) = hostWithDefaultPort(u.host, "53")
    return nsSchemeResult(addr, "tcp", err) // TCP
}

func nsTLS(u: url.URL): nsSchemeResult {
    let (addr, err) = hostWithDefaultPort(u.host, "853")
    return nsSchemeResult(addr, "tls", err) // DNS over TLS
}

func nsHTTP(u: url.URL): nsSchemeResult {
    let (addr443, err443) = hostWithDefaultPort(u.host, "443")
    var addr = addr443
    var err = err443
    if (u.scheme == "http") {
        let (addr80, err80) = hostWithDefaultPort(u.host, "80")
        addr = addr80
        err = err80
    }
    if (err.isNone()) {
        let clearURL = url.URL()
        clearURL.scheme = u.scheme
        clearURL.host = addr
        clearURL.path = u.path
        clearURL.user = u.user
        addr = clearURL.String()
    }
    return nsSchemeResult(addr, "https", err) // DNS over HTTPS
}

func nsQUIC(u: url.URL): nsSchemeResult {
    let (addr, err) = hostWithDefaultPort(u.host, "853")
    return nsSchemeResult(addr, "quic", err) // DNS over QUIC
}

func nsSystem(u: url.URL): nsSchemeResult {
    return nsSchemeResult("", "system", None) // System DNS
}

func nsTailscale(u: url.URL): nsSchemeResult {
    if (u.host == "") {
        return nsSchemeResult("", "tailscale", Some(Exception("missing Tailscale proxy name")))
    }
    return nsSchemeResult(u.host, "tailscale", None)
}

func nsEasyTier(u: url.URL): nsSchemeResult {
    if (u.host == "") {
        return nsSchemeResult("", "easytier", Some(Exception("missing EasyTier proxy name")))
    }
    return nsSchemeResult(u.host, "easytier", None)
}

func nsDHCP(u: url.URL, server: String): nsSchemeResult {
    var addr = server // dhcp://some special notation cannot be parsed by url
    if (server.startsWith("dhcp://")) {
        addr = server["dhcp://".size..server.size]
    }
    if (addr == "system") { // Compatible with old writing "dhcp://system"
        return nsSchemeResult("", "system", None)
    }
    return nsSchemeResult(addr, "dhcp", None) // UDP from DHCP
}

func nsRCode(u: url.URL): nsSchemeResult {
    let addr = u.host
    match (addr) {
        case "success" | "format_error" | "server_failure" | "name_error" | "not_implemented" |
            "refused" =>
            return nsSchemeResult(addr, "rcode", None)
        case _ =>
            return nsSchemeResult(addr, "rcode",
                Some(Exception("unsupported RCode type: ${addr}")))
    }
}

// parseNameServer 解析 DNS 服务器列表（失败抛异常）。
// 差异：上游 init() 将其挂到 dns.ParseNameServer 供 wireguard 使用，跳过（未移植）。
// public：供 verify 向量测试。
public func parseNameServer(servers: ArrayList<String>, respectRules: Bool,
        preferH3: Bool): Array<dns.NameServer> {
    let nameservers = ArrayList<dns.NameServer>()
    var idx: Int64 = 0
    for (server0 in servers) {
        let server = parsePureDNSServer(server0)
        var u: url.URL
        try {
            u = url.Parse(server)
        } catch (e: Exception) {
            throw IllegalArgumentException("DNS NameServer[${idx}] format error: ${e.message}")
        }

        var proxyName = ""
        let params = HashMap<String, String>()
        for (s in u.fragment.split("&")) {
            let eq = s.indexOf("=")
            if (eq.isNone()) {
                proxyName = s
            } else {
                let i = eq.getOrThrow()
                params.add(s[0..i], s[(i + 1)..s.size])
            }
        }

        var r: nsSchemeResult
        match (u.scheme) {
            case "udp" =>
                r = nsUDP(u)
            case "tcp" =>
                r = nsTCP(u)
            case "tls" =>
                r = nsTLS(u)
            case "http" | "https" =>
                r = nsHTTP(u)
            case "quic" =>
                r = nsQUIC(u)
            case "system" =>
                r = nsSystem(u)
            case "ts" | "tailscale" =>
                r = nsTailscale(u)
            case "et" | "easytier" =>
                r = nsEasyTier(u)
            case "dhcp" =>
                r = nsDHCP(u, server)
            case "rcode" =>
                r = nsRCode(u)
            case _ =>
                throw IllegalArgumentException("DNS NameServer[${idx}] unsupport scheme: ${u.scheme}")
        }

        if (r.err.isSome()) {
            throw IllegalArgumentException("DNS NameServer[${idx}] format error: ${(r.err.getOrThrow()).message}")
        }

        if (respectRules && proxyName.size == 0) {
            proxyName = dns.DnsRespectRules
        }

        let nameserver = dns.NameServer(
            net: r.dnsNetType,
            addr: r.addr,
            proxyName: proxyName,
            params: params,
            preferH3: preferH3,
        )
        var dup = false
        for (ns in nameservers) {
            if (ns.Equal(nameserver)) {
                dup = true
                break
            }
        }
        if (dup) {
            idx += 1
            continue // skip duplicates nameserver
        }
        nameservers.add(nameserver)
        idx += 1
    }
    return nameservers.toArray()
}

// parsePureDNSServer 补全 DNS 服务器串的 scheme 前缀。
// public：供 verify 向量测试。
public func parsePureDNSServer(server: String): String {
    if (server == "system") {
        return "system://"
    }
    let ipOpt = netip.ParseAddr(server)
    if (ipOpt.isNone()) {
        if (server.contains("://")) {
            return server
        }
        return "udp://" + server
    }
    if ((ipOpt.getOrThrow()).Is4()) {
        return "udp://" + server
    }
    return "udp://[" + server + "]"
}

// parseNameServerPolicy 解析 DNS 分流策略（保序，失败抛异常）。
// public：供 verify 向量测试。
public func parseNameServerPolicy(nsPolicy: OrderedMap<String, Any>, adapterName: String,
        ruleProviders: HashMap<String, P.RuleProvider>, respectRules: Bool,
        preferH3: Bool): Array<dns.Policy> {
    let policy = ArrayList<dns.Policy>()
    var pairOpt = nsPolicy.Oldest()
    while (pairOpt.isSome()) {
        let pair = pairOpt.getOrThrow()
        let k = pair.Key
        let v = pair.Value
        let (servers, err0) = utils.ToStringSlice(v)
        if (err0.isSome()) {
            throw (err0.getOrThrow())
        }
        let nameservers = parseNameServer(ArrayList<String>(servers), respectRules, preferH3)
        let kLower = utils.ToLower(k)
        if (kLower.contains(",")) {
            if (kLower.startsWith("geosite:")) {
                let subkeys = k.split(":")
                for (subkey in subkeys[1].split(",")) {
                    policy.add(dns.Policy(domain: "geosite:${subkey}", matcher: None,
                        nameServers: nameservers))
                }
            } else if (kLower.startsWith("rule-set:")) {
                let subkeys = k.split(":")
                for (subkey in subkeys[1].split(",")) {
                    policy.add(dns.Policy(domain: "rule-set:${subkey}", matcher: None,
                        nameServers: nameservers))
                }
            } else {
                for (subkey in k.split(",")) {
                    policy.add(dns.Policy(domain: subkey, matcher: None, nameServers: nameservers))
                }
            }
        } else {
            if (kLower.startsWith("geosite:")) {
                policy.add(dns.Policy(domain: "geosite:${k[8..k.size]}", matcher: None,
                    nameServers: nameservers))
            } else if (kLower.startsWith("rule-set:")) {
                policy.add(dns.Policy(domain: "rule-set:${k[9..k.size]}", matcher: None,
                    nameServers: nameservers))
            } else {
                policy.add(dns.Policy(domain: k, matcher: None, nameServers: nameservers))
            }
        }
        pairOpt = pair.Next()
    }

    var idx: Int64 = 0
    for (p in policy) {
        let domain = p.Domain
        let nameservers = p.NameServers
        if (domain.startsWith("rule-set:")) {
            let domainSetName = domain[9..domain.size]
            let matcher = parseDomainRuleSet(domainSetName, adapterName, ruleProviders)
            policy[idx] = dns.Policy(domain: domain, matcher: Some(matcher), nameServers: nameservers)
        } else if (domain.startsWith("geosite:")) {
            let country = domain[8..domain.size]
            let matcher = RC.NewGEOSITE(country, adapterName)
            policy[idx] = dns.Policy(domain: domain, matcher: Some(matcher), nameServers: nameservers)
        } else {
            let (_, err) = trie.ValidAndSplitDomain(domain)
            if (err.isSome()) {
                throw IllegalArgumentException(
                    "${adapterName}[${idx}]: ${(err.getOrThrow()).message}")
            }
        }
        idx += 1
    }
    return policy.toArray()
}

// parseDNS 解析 DNS 配置（失败抛异常）。
// public：供 verify 向量测试。
public func parseDNS(rawCfg: RawConfig, ruleProviders: HashMap<String, P.RuleProvider>): DNS {
    let cfg = rawCfg.DNS
    if (cfg.Enable && cfg.NameServer.size == 0) {
        throw IllegalArgumentException("if DNS configuration is turned on, NameServer cannot be empty")
    }
    if (cfg.RespectRules && cfg.ProxyServerNameserver.size == 0) {
        throw IllegalArgumentException(
            "if “respect-rules” is turned on, “proxy-server-nameserver” cannot be empty")
    }

    let dnsCfg = DNS()
    dnsCfg.Enable = cfg.Enable
    dnsCfg.Listen = cfg.Listen
    dnsCfg.ListenRoutingMark = cfg.ListenRoutingMark
    dnsCfg.PreferH3 = cfg.PreferH3
    dnsCfg.IPv6Timeout = cfg.IPv6Timeout
    dnsCfg.IPv6 = cfg.IPv6
    dnsCfg.UseHosts = cfg.UseHosts
    dnsCfg.UseSystemHosts = cfg.UseSystemHosts
    dnsCfg.EnhancedMode = constant.ParseDNSMode(cfg.EnhancedMode)
    dnsCfg.CacheAlgorithm = cfg.CacheAlgorithm
    dnsCfg.CacheMaxSize = cfg.CacheMaxSize

    dnsCfg.NameServer = parseNameServer(cfg.NameServer, cfg.RespectRules, cfg.PreferH3)
    dnsCfg.Fallback = parseNameServer(cfg.Fallback, cfg.RespectRules, cfg.PreferH3)
    dnsCfg.NameServerPolicy = parseNameServerPolicy(cfg.NameServerPolicy, "dns.nameserver-policy",
        ruleProviders, cfg.RespectRules, cfg.PreferH3)
    dnsCfg.ProxyServerNameserver = parseNameServer(cfg.ProxyServerNameserver, false, cfg.PreferH3)
    dnsCfg.ProxyServerPolicy = parseNameServerPolicy(cfg.ProxyServerNameserverPolicy,
        "dns.proxy-server-nameserver-policy", ruleProviders, false, cfg.PreferH3)
    if (dnsCfg.ProxyServerPolicy.size != 0 && dnsCfg.ProxyServerNameserver.size == 0) {
        throw IllegalArgumentException(
            "disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set")
    }
    dnsCfg.DirectNameServer = parseNameServer(cfg.DirectNameServer, false, cfg.PreferH3)
    dnsCfg.DirectFollowPolicy = cfg.DirectNameServerFollowPolicy

    if (cfg.DefaultNameserver.size == 0) {
        throw IllegalArgumentException("default nameserver should have at least one nameserver")
    }
    dnsCfg.DefaultNameserver = parseNameServer(cfg.DefaultNameserver, false, cfg.PreferH3)
    // check default nameserver is pure ip addr
    for (ns in dnsCfg.DefaultNameserver) {
        if (ns.Net == "system") {
            continue
        }
        var isPureIP = false
        try {
            let hp = net.SplitHostPort(ns.Addr)
            if (netip.ParseAddr(hp.Host).isSome()) {
                isPureIP = true
            }
        } catch (e: Exception) {
            isPureIP = false
        }
        if (!isPureIP) {
            // host, _, err := net.SplitHostPort(ns.Addr); err != nil || ParseIP(host) == nil
            // → url.Parse(ns.Addr)；Parse 失败视为通过（对齐上游 err 检查短路）
            var urlParsed = false
            var uHost = ""
            try {
                let u = url.Parse(ns.Addr)
                uHost = u.host
                urlParsed = true
            } catch (e: Exception) {
                urlParsed = false
            }
            if (urlParsed && netip.ParseAddr(uHost).isNone()) {
                var ok2 = false
                try {
                    let hp2 = net.SplitHostPort(uHost)
                    if (netip.ParseAddr(hp2.Host).isSome()) {
                        ok2 = true
                    }
                } catch (e2: Exception) {
                    ok2 = false
                }
                if (!ok2) {
                    throw IllegalArgumentException("default nameserver should be pure IP")
                }
            }
        }
    }

    if (cfg.FakeIPRange != "") {
        let prefixOpt = netip.ParsePrefix(cfg.FakeIPRange)
        if (prefixOpt.isNone()) {
            throw IllegalArgumentException("netip.ParsePrefix(${cfg.FakeIPRange})")
        }
        dnsCfg.FakeIPRange = prefixOpt.getOrThrow()
        if (!dnsCfg.FakeIPRange.addr.Is4()) {
            throw IllegalArgumentException("dns.fake-ip-range must be a IPv4 prefix")
        }
    }

    if (cfg.FakeIPRange6 != "") {
        let prefixOpt = netip.ParsePrefix(cfg.FakeIPRange6)
        if (prefixOpt.isNone()) {
            throw IllegalArgumentException("netip.ParsePrefix(${cfg.FakeIPRange6})")
        }
        dnsCfg.FakeIPRange6 = prefixOpt.getOrThrow()
        if (!dnsCfg.FakeIPRange6.addr.Is6()) {
            throw IllegalArgumentException("dns.fake-ip-range6 must be a IPv6 prefix")
        }
    }

    if (dnsCfg.EnhancedMode == constant.DNSMode.DNSFakeIP) {
        var fakeIPDomainSetBuilder: Option<trie.DomainSetBuilder> = None
        if (cfg.FakeIPFilterMode != "rule" && dnsCfg.Fallback.size != 0) {
            let builder = trie.DomainSetBuilder()
            for (fb in dnsCfg.Fallback) {
                if (netip.ParseAddr(fb.Addr).isSome()) {
                    continue
                }
                match (builder.Insert(fb.Addr)) {
                    case Some(e) =>
                        log.Warnln("skip fallback nameserver in fake-ip filter: ${e.message}")
                    case None =>
                        ()
                }
            }
            fakeIPDomainSetBuilder = Some(builder)
        }

        var skipRules = emptyRules()
        var skipHost = emptyDomainMatchers()
        if (cfg.FakeIPFilterMode == "rule") {
            skipRules = parseFakeIPRules(cfg.FakeIPFilter, ruleProviders)
        } else {
            skipHost = parseDomain(cfg.FakeIPFilter, fakeIPDomainSetBuilder, "dns.fake-ip-filter",
                ruleProviders)
        }
        dnsCfg.FakeIPSkipper = Some(fakeip.Skipper(skipRules, skipHost,
            constant.ParseFilterMode(cfg.FakeIPFilterMode)))
        dnsCfg.FakeIPTTL = cfg.FakeIPTTL
        dnsCfg.FakeIPDisableMapping = cfg.FakeIPDisableMapping

        if (dnsCfg.FakeIPRange.IsValid()) {
            let (pool, errP) = fakeip.NewPool(fakeip.Options(
                dnsCfg.FakeIPRange, 1000, rawCfg.Profile.StoreFakeIP))
            if (errP.isSome()) {
                throw (errP.getOrThrow())
            }
            dnsCfg.FakeIPPool = pool
        }
        if (dnsCfg.FakeIPRange6.IsValid()) {
            let (pool6, errP6) = fakeip.NewPool(fakeip.Options(
                dnsCfg.FakeIPRange6, 1000, rawCfg.Profile.StoreFakeIP))
            if (errP6.isSome()) {
                throw (errP6.getOrThrow())
            }
            dnsCfg.FakeIPPool6 = pool6
        }
        if (dnsCfg.FakeIPPool.isNone() && dnsCfg.FakeIPPool6.isNone()) {
            throw IllegalArgumentException(
                "disallow `fake-ip-range` and `fake-ip-range6` both empty with fake-ip mode")
        }
    }

    if (cfg.Fallback.size != 0) {
        if (cfg.FallbackFilter.GeoIP) {
            let matcher = try {
                RC.NewGEOIP(cfg.FallbackFilter.GeoIPCode, "dns.fallback-filter.geoip", false, true)
            } catch (e: Exception) {
                throw IllegalArgumentException("load GeoIP dns fallback filter error, ${e.message}")
            }
            let ipFilter = ArrayList<constant.IpMatcher>(dnsCfg.FallbackIPFilter)
            ipFilter.add(matcher.DnsFallbackFilter())
            dnsCfg.FallbackIPFilter = ipFilter.toArray()
        }
        if (cfg.FallbackFilter.IPCIDR.size > 0) {
            let cidrSet = cidr.IpCidrSet()
            var idx: Int64 = 0
            for (ipcidrStr in cfg.FallbackFilter.IPCIDR) {
                match (cidrSet.AddIpCidrForString(ipcidrStr)) {
                    case Some(e) =>
                        throw IllegalArgumentException("DNS FallbackIP[${idx}] format error: ${e.message}")
                    case None =>
                        ()
                }
                idx += 1
            }
            match (cidrSet.Merge()) {
                case Some(e) =>
                    throw e
                case None =>
                    ()
            }
            let ipFilter = ArrayList<constant.IpMatcher>(dnsCfg.FallbackIPFilter)
            ipFilter.add(cidrSet) // dns.fallback-filter.ipcidr
            dnsCfg.FallbackIPFilter = ipFilter.toArray()
        }
        if (cfg.FallbackFilter.Domain.size > 0) {
            let domainSetBuilder = trie.DomainSetBuilder()
            var idx: Int64 = 0
            for (domain in cfg.FallbackFilter.Domain) {
                match (domainSetBuilder.Insert(domain)) {
                    case Some(e) =>
                        throw IllegalArgumentException(
                            "DNS FallbackDomain[${idx}] format error: ${e.message}")
                    case None =>
                        ()
                }
                idx += 1
            }
            let matcher = DomainSetMatcher(domainSetBuilder.Build()) // dns.fallback-filter.domain
            let domainFilter = ArrayList<constant.DomainMatcher>(dnsCfg.FallbackDomainFilter)
            domainFilter.add(matcher)
            dnsCfg.FallbackDomainFilter = domainFilter.toArray()
        }
        if (cfg.FallbackFilter.GeoSite.size > 0) {
            log.Warnln("replace fallback-filter.geosite with nameserver-policy, " +
                "it will be removed in the future")
            var idx: Int64 = 0
            for (geoSiteStr in cfg.FallbackFilter.GeoSite) {
                let matcher = RC.NewGEOSITE(geoSiteStr, "dns.fallback-filter.geosite")
                let domainFilter = ArrayList<constant.DomainMatcher>(dnsCfg.FallbackDomainFilter)
                domainFilter.add(matcher)
                dnsCfg.FallbackDomainFilter = domainFilter.toArray()
                idx += 1
            }
        }
        dnsCfg.FallbackLazyQuery = cfg.FallbackLazyQuery
    }
    return dnsCfg
}

func parseFakeIPRules(rawRules: ArrayList<String>,
        ruleProviders: HashMap<String, P.RuleProvider>): Array<constant.Rule> {
    let rules = ArrayList<constant.Rule>()
    var idx: Int64 = 0
    for (line in rawRules) {
        let parsedPayload = RC.ParseRulePayload(line, true)
        let tp = parsedPayload.tp
        let payload = parsedPayload.payload
        var action = parsedPayload.target
        let params = parsedPayload.params

        action = utils.ToLower(action)
        if (action != fakeip.UseFakeIP && action != fakeip.UseRealIP) {
            throw IllegalArgumentException(
                "dns.fake-ip-filter[${idx}] [${line}] error: invalid action '${action}', " +
                "must be 'fake-ip' or 'real-ip'")
        }

        if (tp == "RULE-SET") {
            let rpOpt = ruleProviders.get(payload)
            if (rpOpt.isNone()) {
                throw IllegalArgumentException(
                    "dns.fake-ip-filter[${idx}] [${line}] error: rule-set '${payload}' not found")
            }
            let rp = rpOpt.getOrThrow()
            if (rp.Behavior() == P.RuleBehavior.IPCIDR) {
                throw IllegalArgumentException(
                    "dns.fake-ip-filter[${idx}] [${line}] error: rule-set behavior is " +
                    "${(rp.Behavior()).toString()}, must be domain or classical")
            }
            if (rp.Behavior() == P.RuleBehavior.Classical) {
                log.Warnln("${rp.Name()} provider is ${(rp.Behavior()).toString()}, " +
                    "only matching domain rules in fake-ip-filter")
            }
        }

        let parsed = R.ParseRule(tp, payload, action, params, HashMap<String, Array<constant.Rule>>())
        if (parsed.RuleType() != constant.RuleType.MATCH && !isDomainRule(parsed.RuleType())) {
            throw IllegalArgumentException(
                "dns.fake-ip-filter[${idx}] [${line}] error: rule type '${tp}' not supported, " +
                "only domain-based rules allowed")
        }
        rules.add(parsed)
        idx += 1
    }
    return rules.toArray()
}

func isDomainRule(rt: constant.RuleType): Bool {
    if (rt == constant.RuleType.Domain || rt == constant.RuleType.DomainSuffix ||
        rt == constant.RuleType.DomainKeyword || rt == constant.RuleType.DomainRegex ||
        rt == constant.RuleType.DomainWildcard || rt == constant.RuleType.GEOSITE ||
        rt == constant.RuleType.RuleSet) {
        return true
    }
    return false
}

// public：供 verify 向量测试。
public func parseAuthentication(rawRecords: ArrayList<String>): Array<AuthUser> {
    let users = ArrayList<AuthUser>()
    for (line in rawRecords) {
        let colon = line.indexOf(":")
        if (colon.isSome()) {
            let i = colon.getOrThrow()
            users.add(AuthUser(user: line[0..i], pass: line[(i + 1)..line.size]))
        }
    }
    return users.toArray()
}

func parseIPV6(rawCfg: RawConfig): Unit {
    if (!rawCfg.IPv6 || !verifyIP6()) {
        rawCfg.DNS.FakeIPRange6 = ""
        rawCfg.Tun.Inet6Address.clear()
    }
}

// public：供 verify 向量测试。
public func parseTun(rawTun: RawTun, dnsCfg: DNS, general: General): Unit {
    var tunAddressPrefix = dnsCfg.FakeIPRange
    if (!tunAddressPrefix.IsValid()) {
        tunAddressPrefix = netip.MustParsePrefix("198.18.0.1/16")
    }
    tunAddressPrefix = netip.PrefixFrom(tunAddressPrefix.addr, 30)

    let t = LC.Tun()
    t.Enable = rawTun.Enable
    t.Device = rawTun.Device
    t.Stack = constant.ParseTUNStack(rawTun.Stack)
    t.DNSMode = rawTun.DNSMode
    t.DNSHijack = rawTun.DNSHijack
    t.AutoRoute = rawTun.AutoRoute
    t.AutoDetectInterface = rawTun.AutoDetectInterface
    t.MTU = rawTun.MTU
    t.GSO = rawTun.GSO
    t.GSOMaxSize = rawTun.GSOMaxSize
    t.Inet4Address = ArrayList<netip.Prefix>([tunAddressPrefix])
    t.Inet6Address = rawTun.Inet6Address
    t.IPRoute2TableIndex = rawTun.IPRoute2TableIndex
    t.IPRoute2RuleIndex = rawTun.IPRoute2RuleIndex
    t.AutoRedirect = rawTun.AutoRedirect
    t.AutoRedirectInputMark = rawTun.AutoRedirectInputMark
    t.AutoRedirectOutputMark = rawTun.AutoRedirectOutputMark
    t.AutoRedirectIPRoute2FallbackRuleIndex = rawTun.AutoRedirectIPRoute2FallbackRuleIndex
    t.LoopbackAddress = rawTun.LoopbackAddress
    t.StrictRoute = rawTun.StrictRoute
    t.RouteAddress = rawTun.RouteAddress
    t.RouteAddressSet = rawTun.RouteAddressSet
    t.RouteExcludeAddress = rawTun.RouteExcludeAddress
    t.RouteExcludeAddressSet = rawTun.RouteExcludeAddressSet
    t.IncludeInterface = rawTun.IncludeInterface
    t.ExcludeInterface = rawTun.ExcludeInterface
    t.IncludeUID = rawTun.IncludeUID
    t.IncludeUIDRange = rawTun.IncludeUIDRange
    t.ExcludeUID = rawTun.ExcludeUID
    t.ExcludeUIDRange = rawTun.ExcludeUIDRange
    t.ExcludeSrcPort = rawTun.ExcludeSrcPort
    t.ExcludeSrcPortRange = rawTun.ExcludeSrcPortRange
    t.ExcludeDstPort = rawTun.ExcludeDstPort
    t.ExcludeDstPortRange = rawTun.ExcludeDstPortRange
    t.IncludeAndroidUser = rawTun.IncludeAndroidUser
    t.IncludePackage = rawTun.IncludePackage
    t.ExcludePackage = rawTun.ExcludePackage
    t.IncludeMACAddress = rawTun.IncludeMACAddress
    t.ExcludeMACAddress = rawTun.ExcludeMACAddress
    t.EndpointIndependentNat = rawTun.EndpointIndependentNat
    t.UDPTimeout = rawTun.UDPTimeout
    t.ICMPTimeout = rawTun.ICMPTimeout
    t.DisableICMPForwarding = rawTun.DisableICMPForwarding
    t.CongestionController = rawTun.CongestionController
    t.FileDescriptor = rawTun.FileDescriptor
    t.Inet4RouteAddress = rawTun.Inet4RouteAddress
    t.Inet6RouteAddress = rawTun.Inet6RouteAddress
    t.Inet4RouteExcludeAddress = rawTun.Inet4RouteExcludeAddress
    t.Inet6RouteExcludeAddress = rawTun.Inet6RouteExcludeAddress
    t.RecvMsgX = rawTun.RecvMsgX
    t.SendMsgX = rawTun.SendMsgX
    t.ProcessorsPerChannel = rawTun.ProcessorsPerChannel
    general.Inbound.Tun = t
}

// public：供 verify 向量测试。
public func parseTuicServer(rawTuic: RawTuicServer, general: General): Unit {
    let t = LC.TuicServer()
    t.Enable = rawTuic.Enable
    t.Listen = rawTuic.Listen
    t.Token = rawTuic.Token
    t.Users = rawTuic.Users
    t.Certificate = rawTuic.Certificate
    t.PrivateKey = rawTuic.PrivateKey
    t.CongestionController = rawTuic.CongestionController
    t.MaxIdleTime = rawTuic.MaxIdleTime
    t.AuthenticationTimeout = rawTuic.AuthenticationTimeout
    t.ALPN = rawTuic.ALPN
    t.MaxUdpRelayPacketSize = rawTuic.MaxUdpRelayPacketSize
    t.CWND = rawTuic.CWND
    general.Inbound.TuicServer = t
}

// public：供 verify 向量测试。
public func parseSniffer(snifferRaw: RawSniffer,
        ruleProviders: HashMap<String, P.RuleProvider>): sniffer.Config {
    let snifferConfig = sniffer.Config()
    snifferConfig.Enable = snifferRaw.Enable
    snifferConfig.ForceDnsMapping = snifferRaw.ForceDnsMapping
    snifferConfig.ParsePureIp = snifferRaw.ParsePureIp
    let loadSniffer = HashMap<snifferTypes.Type, sniffer.SnifferConfig>()

    if (snifferRaw.Sniff.size != 0) {
        for ((sniffType, sniffConfigRaw) in snifferRaw.Sniff) {
            var find = false
            let ports = utils.NewUInt16RangesFromList(sniffConfigRaw.Ports.toArray())
            var overrideDest = snifferRaw.OverrideDest
            if (sniffConfigRaw.OverrideDest.isSet()) {
                overrideDest = sniffConfigRaw.OverrideDest.get()
            }
            for (snifferType in snifferTypes.List) {
                if (snifferType.toString() == utils.ToUpper(sniffType)) {
                    find = true
                    let sc = sniffer.SnifferConfig()
                    sc.Ports = ports
                    sc.OverrideDest = overrideDest
                    loadSniffer.add(snifferType, sc)
                }
            }
            if (!find) {
                throw IllegalArgumentException("not find the sniffer[${sniffType}]")
            }
        }
    } else {
        if (snifferConfig.Enable && snifferRaw.Sniffing.size != 0) {
            // Deprecated: Use Sniff instead
            log.Warnln("Deprecated: Use Sniff instead")
        }
        let globalPorts = utils.NewUInt16RangesFromList(snifferRaw.Ports.toArray())
        for (snifferName in snifferRaw.Sniffing) {
            var find = false
            for (snifferType in snifferTypes.List) {
                if (snifferType.toString() == utils.ToUpper(snifferName)) {
                    find = true
                    let sc = sniffer.SnifferConfig()
                    sc.Ports = globalPorts
                    sc.OverrideDest = snifferRaw.OverrideDest
                    loadSniffer.add(snifferType, sc)
                }
            }
            if (!find) {
                throw IllegalArgumentException("not find the sniffer[${snifferName}]")
            }
        }
    }
    snifferConfig.Sniffers = loadSniffer

    snifferConfig.ForceDomain = parseDomain(snifferRaw.ForceDomain, None, "sniffer.force-domain",
        ruleProviders)
    snifferConfig.SkipSrcAddress = parseIPCIDR(snifferRaw.SkipSrcAddress, None,
        "sniffer.skip-src-address", ruleProviders)
    snifferConfig.SkipDstAddress = parseIPCIDR(snifferRaw.SkipDstAddress, None,
        "sniffer.skip-dst-address", ruleProviders)
    snifferConfig.SkipDomain = parseDomain(snifferRaw.SkipDomain, None, "sniffer.skip-domain",
        ruleProviders)
    return snifferConfig
}

func parseIPCIDR(addresses: ArrayList<String>, cidrSet0: Option<cidr.IpCidrSet>,
        adapterName: String, ruleProviders: HashMap<String, P.RuleProvider>): Array<constant.IpMatcher> {
    let matchers = ArrayList<constant.IpMatcher>()
    var cidrSet = cidrSet0
    for (ipcidr in addresses) {
        let ipcidrLower = utils.ToLower(ipcidr)
        if (ipcidrLower.startsWith("geoip:")) {
            let subkeys = ipcidr.split(":")
            for (country in subkeys[1].split(",")) {
                matchers.add(RC.NewGEOIP(country, adapterName, false, false))
            }
        } else if (ipcidrLower.startsWith("rule-set:")) {
            let subkeys = ipcidr.split(":")
            for (domainSetName in subkeys[1].split(",")) {
                matchers.add(parseIPRuleSet(domainSetName, adapterName, ruleProviders))
            }
        } else {
            if (cidrSet.isNone()) {
                cidrSet = Some(cidr.IpCidrSet())
            }
            match ((cidrSet.getOrThrow()).AddIpCidrForString(ipcidr)) {
                case Some(e) =>
                    throw e
                case None =>
                    ()
            }
        }
    }
    match (cidrSet) {
        case Some(s) =>
            if (!s.IsEmpty()) {
                match (s.Merge()) {
                    case Some(e) =>
                        throw e
                    case None =>
                        ()
                }
                matchers.add(s)
            }
        case None =>
            ()
    }
    return matchers.toArray()
}

func parseDomain(domains: ArrayList<String>, domainSetBuilder0: Option<trie.DomainSetBuilder>,
        adapterName: String, ruleProviders: HashMap<String, P.RuleProvider>): Array<constant.DomainMatcher> {
    let matchers = ArrayList<constant.DomainMatcher>()
    var domainSetBuilder = domainSetBuilder0
    var idx: Int64 = 0
    for (domain in domains) {
        let domainLower = utils.ToLower(domain)
        if (domainLower.startsWith("geosite:")) {
            let subkeys = domain.split(":")
            for (country in subkeys[1].split(",")) {
                matchers.add(RC.NewGEOSITE(country, adapterName))
            }
        } else if (domainLower.startsWith("rule-set:")) {
            let subkeys = domain.split(":")
            for (domainSetName in subkeys[1].split(",")) {
                matchers.add(parseDomainRuleSet(domainSetName, adapterName, ruleProviders))
            }
        } else {
            if (domainSetBuilder.isNone()) {
                domainSetBuilder = Some(trie.DomainSetBuilder())
            }
            match ((domainSetBuilder.getOrThrow()).Insert(domain)) {
                case Some(e) =>
                    throw IllegalArgumentException("${adapterName}[${idx}]: ${e.message}")
                case None =>
                    ()
            }
        }
        idx += 1
    }
    match (domainSetBuilder) {
        case Some(b) =>
            if (!b.IsEmpty()) {
                matchers.add(DomainSetMatcher(b.Build()))
            }
        case None =>
            ()
    }
    return matchers.toArray()
}

// DomainSetMatcher 将 trie.DomainSet 适配为 constant.DomainMatcher。
// 原因：trie 包不能 import constant（会与 constant→dialer→resolver→trie 成环），
// 跨包 extend 实现接口也被编译器禁止（"imported type cannot extend imported interface"）。
class DomainSetMatcher <: constant.DomainMatcher {
    private let ds: trie.DomainSet

    public init(ds: trie.DomainSet) {
        this.ds = ds
    }

    public func MatchDomain(domain: String): Bool {
        return ds.MatchDomain(domain)
    }
}

func parseIPRuleSet(domainSetName: String, adapterName: String,
        ruleProviders: HashMap<String, P.RuleProvider>): constant.IpMatcher {
    let rpOpt = ruleProviders.get(domainSetName)
    if (rpOpt.isNone()) {
        throw IllegalArgumentException("not found rule-set: ${domainSetName}")
    }
    let rp = rpOpt.getOrThrow()
    if (rp.Behavior() == P.RuleBehavior.Domain) {
        throw IllegalArgumentException("rule provider type error, expect ipcidr,actual " +
            "${(rp.Behavior()).toString()}")
    }
    if (rp.Behavior() == P.RuleBehavior.Classical) {
        log.Warnln("${rp.Name()} provider is ${(rp.Behavior()).toString()}, " +
            "only matching it contain ip rule")
    }
    return RP.RuleSet(domainSetName, adapterName, false, true)
}

func parseDomainRuleSet(domainSetName: String, adapterName: String,
        ruleProviders: HashMap<String, P.RuleProvider>): constant.DomainMatcher {
    let rpOpt = ruleProviders.get(domainSetName)
    if (rpOpt.isNone()) {
        throw IllegalArgumentException("not found rule-set: ${domainSetName}")
    }
    let rp = rpOpt.getOrThrow()
    if (rp.Behavior() == P.RuleBehavior.IPCIDR) {
        throw IllegalArgumentException("rule provider type error, expect domain,actual " +
            "${(rp.Behavior()).toString()}")
    }
    if (rp.Behavior() == P.RuleBehavior.Classical) {
        log.Warnln("${rp.Name()} provider is ${(rp.Behavior()).toString()}, " +
            "only matching it contain domain rule")
    }
    return RP.RuleSet(domainSetName, adapterName, false, true)
}

package mortis_ctl.hub.executor

// 对齐 mihomo hub/executor/executor.go（538 行）：装配主线。
// 覆盖：Parse 族（readConfig/Parse/ParseWithPath/ParseWithBytes）、
// ApplyConfig 22 步调度、update* 族、GetGeneral、loadProvider、
// patchSelectGroup、temporaryUpdateGeneral、Shutdown、joinHostPort。
// 差异（[-] 桩/缺口）：
//   1. QUIC_GO_DISABLE_GSO/ECN 环境变量：std.env 无写入口，跳过
//      （QUIC Go 运行时专属，MiaoMeng 无 QUIC 拨号路径）。
//   2. runtime.GC：Cangjie 无手动 GC 入口，跳过。
//   3. loadProvider：MiaoMeng Provider.Initial 无错误返回而是 throw，故由本函数
//      catch 后按 Proxy/Rule 记 Errorln（与上游 err switch 等价，见函数内注释）；
//      并发经 utils.WaitGroup（上游 WaitGroup + 缓冲 chan，unlimit 构建并发无上限）。
//   4. temporaryUpdateGeneral：上游 go:linkname hack 指向 config 包私有函数，
//      MiaoMeng 由 executor 直接实现（GetGeneral 快照 + 回滚闭包）。
//   5. GetGeneral 的 ShadowSocksConfig/VmessConfig：上游读自 ports 结构，
//      MiaoMeng Ports 未承载，改由 listener 桩区 lastSsConfig/lastVmessConfig
//      回读（GetSsConfig/GetVmessConfig）。

import std.collection.{ArrayList, HashMap}
import std.env
import std.fs
import std.sync.Mutex

import mutsumi_outbound.adapter
import mutsumi_inbound.adapter.inbound
import mutsumi_outbound.adapter.outboundgroup
import mutsumi_base.common.mmap.MRuleRegistry
import mutsumi_base.common.netip
import mutsumi_base.common.utils
import mutsumi_core.component.auth
import mutsumi_core.component.ca
import mutsumi_core.component.dialer
import mutsumi_core.component.geodata
import mutsumi_core.component.http
import mutsumi_core.component.iface
import mutsumi_core.component.keepalive
import mutsumi_core.component.profile
import mutsumi_core.component.profile.cachefile
import mutsumi_core.component.resolver
import mutsumi_core.component.resource
import mutsumi_core.component.sniffer
import mutsumi_core.component.trie
import mutsumi_core.component.updater
import mortis_ctl.config
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_core.dns
import mutsumi_inbound.listener
import mutsumi_inbound.listener.auth as authStore
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.inner
import mutsumi_log.log
import mutsumi_core.ntp.ntp
import mutsumi_core.rules.provider as RP
import mutsumi_core.tunnel

let applyMux = Mutex()

// readConfig 读取配置文件（缺失/空文件报错；上游 os.Stat + os.ReadFile）。
func readConfig(path: String): (Array<Byte>, Option<Exception>) {
    // fs.exists 空路径抛异常（geodata/init.cj 实证），先行判空
    if (path == "" || !fs.exists(path)) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("configuration file ${path} is not exist")))
    }
    let data: Array<Byte>
    try {
        data = fs.File.readFrom(path)
    } catch (e: Exception) {
        return (Array<Byte>(0, repeat: 0), Some(e))
    }
    if (data.size == 0) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("configuration file ${path} is empty")))
    }
    return (data, None)
}

// Parse 以默认配置路径解析（上游 Parse）。
public func Parse(): (Option<config.Config>, Option<Exception>) {
    return ParseWithPath(constant.Path.Config())
}

// ParseWithPath 以指定路径解析（上游 ParseWithPath）。
public func ParseWithPath(path: String): (Option<config.Config>, Option<Exception>) {
    let (buf, err) = readConfig(path)
    if (err.isSome()) {
        return (None, err)
    }
    return ParseWithBytes(buf)
}

// ParseWithBytes 从字节缓冲解析（上游 ParseWithBytes）。
public func ParseWithBytes(buf: Array<Byte>): (Option<config.Config>, Option<Exception>) {
    return config.Parse(buf)
}

// ApplyConfig 将配置分发到各子系统（不含 ExternalController；上游 mux 串行化）。
public func ApplyConfig(cfg: config.Config, force: Bool): Unit {
    applyMux.lock()
    try {
        log.SetLevel(cfg.General.LogLevel)

        // 旧 provider 快照：必须在 updateProxies/updateRules 覆盖 state 之前取
        // （任务 #109/#114，关动作挪到函数末尾）。
        let staleProviders = tunnel.Providers()
        let staleRuleProviders = tunnel.RuleProviders()

        tunnel.OnSuspend()

        ca.ResetCertificate()
        for (c in cfg.TLS.CustomTrustCert) {
            if (let Some(err) <- ca.AddCertificate(c)) {
                log.Warnln("${c}\nadd error: ${err.message}")
            }
        }

        updateExperimental(cfg.Experimental)
        updateUsers(cfg.Users)
        updateProxies(cfg.Proxies, cfg.Providers)
        updateRules(cfg.Rules, cfg.SubRules, cfg.RuleProviders)
        updateSniffer(cfg.Sniffer)
        updateHosts(cfg.Hosts)
        updateGeneral(cfg.General, true)
        updateDNS(cfg.DNS, cfg.General.IPv6)
        updateNTP(cfg.NTP) // NTP 在 DNS 之后初始化：NTP 服务器可能是域名
        updateListeners(cfg.General, cfg.Listeners, force)
        updateTun(cfg.General) // tun 不受 force 影响
        updateIPTables(cfg)
        updateTunnels(cfg.Tunnels)

        tunnel.OnInnerLoading()

        initInnerTcp()
        loadProvider(cfg.Providers)
        updateProfile(cfg)
        loadProvider(cfg.RuleProviders)
        // runtime.GC [-]：Cangjie 无手动 GC 入口
        tunnel.OnRunning()
        updateUpdater(cfg)

        resolver.ResetConnection()

        // 关掉被本次 reload 替换掉的 provider：机制（ctx 取消）早就齐了，缺的是接口声明与调用点。
        // 位置要求：① 在新对象发布并且 OnRunning 之后，别夹在中间，否则短暂出现"新旧都停"的空窗；
        // ② 绝不移进任何持 configMux 的函数里——fetcher/healthcheck 的收尾路径可能回头要这把锁。
        closeStale(staleProviders, cfg.Providers)
        closeStale(staleRuleProviders, cfg.RuleProviders)
    } finally {
        applyMux.unlock()
    }
}

// closeStale 关闭本次 reload 后被替换/删除的 provider 的后台纤程（healthcheck 轮询循环、
// fetcher 拉取循环）。判定用 Serial 而非名字：同名换了新对象 ⇒ 关旧的；同一个对象又被原样
// 应用一遍 ⇒ 一个都不关（本 SDK 没有引用恒等比较，故用身份戳，见 Provider.Serial 注释）。
func closeStale<T>(stale: HashMap<String, T>, current: HashMap<String, T>): Unit where T <: P.Provider {
    var closed = 0
    for ((name, oldPv) in stale) {
        match (current.get(name)) {
            case Some(newPv) =>
                if (oldPv.Serial() != newPv.Serial()) {
                    oldPv.Close()
                    closed += 1
                }
            case None =>
                oldPv.Close()
                closed += 1
        }
    }
    if (closed > 0) {
        log.Debugln("closed ${closed} stale provider(s) after reload")
    }
}

// initInnerTcp 注入 tunnel 到 inner 入站（上游 initInnerTcp）。
func initInnerTcp(): Unit {
    inner.New(tunnel.Tunnel)
}

// GetGeneral 汇总各子系统运行态为 General 配置（上游 GetGeneral）。
public func GetGeneral(): config.General {
    let ports = listener.GetPorts()
    let authenticator = ArrayList<String>()
    match (authStore.Default.Authenticator()) {
        case Some(a) =>
            for (u in a.Users()) {
                authenticator.add(u)
            }
        case None => ()
    }

    let general = config.General()
    let inboundCfg = config.Inbound()
    inboundCfg.Port = ports.Port
    inboundCfg.SocksPort = ports.SocksPort
    inboundCfg.RedirPort = ports.RedirPort
    inboundCfg.TProxyPort = ports.TProxyPort
    inboundCfg.MixedPort = ports.MixedPort
    inboundCfg.Tun = listener.GetTunConf()
    inboundCfg.TuicServer = listener.GetTuicConf()
    inboundCfg.ShadowSocksConfig = listener.GetSsConfig()
    inboundCfg.VmessConfig = listener.GetVmessConfig()
    inboundCfg.Authentication = authenticator
    let skipAuthPrefixes = ArrayList<netip.Prefix>()
    for (p in inbound.SkipAuthPrefixes()) {
        skipAuthPrefixes.add(p)
    }
    inboundCfg.SkipAuthPrefixes = skipAuthPrefixes
    let lanAllowed = ArrayList<netip.Prefix>()
    for (p in inbound.AllowedIPs()) {
        lanAllowed.add(p)
    }
    inboundCfg.LanAllowedIPs = lanAllowed
    let lanDisAllowed = ArrayList<netip.Prefix>()
    for (p in inbound.DisAllowedIPs()) {
        lanDisAllowed.add(p)
    }
    inboundCfg.LanDisAllowedIPs = lanDisAllowed
    inboundCfg.AllowLan = listener.AllowLan()
    inboundCfg.BindAddress = listener.BindAddress()
    inboundCfg.InboundTfo = inbound.Tfo()
    inboundCfg.InboundMPTCP = inbound.MPTCP()
    general.Inbound = inboundCfg

    general.Mode = tunnel.Mode()
    general.UnifiedDelay = adapter.UnifiedDelay.load()
    general.LogLevel = log.Level()
    general.IPv6 = !resolver.DisableIPv6
    general.Interface = dialer.DefaultInterface.Load()
    general.RoutingMark = Int64(dialer.DefaultRoutingMark.load())

    let geoXUrl = config.GeoXUrl()
    geoXUrl.GeoIp = geodata.GeoIpUrl()
    geoXUrl.Mmdb = geodata.MmdbUrl()
    geoXUrl.ASN = geodata.ASNUrl()
    geoXUrl.GeoSite = geodata.GeoSiteUrl()
    general.GeoXUrl = geoXUrl

    general.GeoAutoUpdate = updater.GeoAutoUpdate()
    general.GeoUpdateInterval = updater.GeoUpdateInterval()
    general.GeodataMode = geodata.GeodataMode()
    general.GeodataLoader = geodata.LoaderName()
    general.GeositeMatcher = geodata.SiteMatcherName()
    general.TCPConcurrent = dialer.GetTcpConcurrent()
    general.FindProcessMode = tunnel.FindProcessMode()
    general.Sniffing = tunnel.IsSniffing()
    general.GlobalUA = http.UA()
    general.ETagSupport = resource.ETag()
    general.KeepAliveInterval = keepalive.KeepAliveInterval() / 1000000000 // ns → s
    general.KeepAliveIdle = keepalive.KeepAliveIdle() / 1000000000
    general.DisableKeepAlive = keepalive.DisableKeepAlive()

    return general
}

// updateListeners 更新入站监听器（上游 updateListeners；force=false 仅补丁自定义监听器）。
func updateListeners(general: config.General, listeners: HashMap<String, constant.InboundListener>, force: Bool): Unit {
    listener.PatchInboundListeners(listeners, tunnel.Tunnel, true)
    if (!force) {
        return
    }

    listener.SetAllowLan(general.Inbound.AllowLan)
    inbound.SetSkipAuthPrefixes(general.Inbound.SkipAuthPrefixes.toArray())
    inbound.SetAllowedIPs(general.Inbound.LanAllowedIPs.toArray())
    inbound.SetDisAllowedIPs(general.Inbound.LanDisAllowedIPs.toArray())

    listener.SetBindAddress(general.Inbound.BindAddress)
    listener.ReCreateHTTP(general.Inbound.Port, tunnel.Tunnel)
    listener.ReCreateSocks(general.Inbound.SocksPort, tunnel.Tunnel)
    listener.ReCreateRedir(general.Inbound.RedirPort, tunnel.Tunnel)
    listener.ReCreateTProxy(general.Inbound.TProxyPort, tunnel.Tunnel)
    listener.ReCreateMixed(general.Inbound.MixedPort, tunnel.Tunnel)
    listener.ReCreateShadowSocks(general.Inbound.ShadowSocksConfig, tunnel.Tunnel)
    listener.ReCreateVmess(general.Inbound.VmessConfig, tunnel.Tunnel)
    listener.ReCreateTuic(general.Inbound.TuicServer, tunnel.Tunnel)
}

// updateTun 重建 Tun 监听器（上游 updateTun；[-] 桩）。
func updateTun(general: config.General): Unit {
    listener.ReCreateTun(general.Inbound.Tun, tunnel.Tunnel)
}

// updateExperimental 写入实验开关（上游 updateExperimental）。
// [-] QUIC_GO_DISABLE_GSO/ECN：std.env 无环境变量写入口，跳过。
func updateExperimental(c: config.Experimental): Unit {
    resolver.SetIP4PEnable(c.IP4PEnable)
}

// updateNTP 重建 NTP 服务（上游 updateNTP；Interval 单位为分钟）。
func updateNTP(c: config.NTP): Unit {
    if (c.Enable) {
        ntp.ReCreateNTPService(joinHostPort(c.Server, c.Port), c.Interval, c.DialerProxy, tunnel.Tunnel,
            c.WriteToSystem)
    } else {
        ntp.ReCreateNTPService("", 0, "", tunnel.Tunnel, false)
    }
}

// joinHostPort 拼接 host:port（IPv6 字面量加方括号；对照 net.JoinHostPort）。
func joinHostPort(host: String, port: Int64): String {
    if (host.contains(":") && !host.startsWith("[")) {
        return "[${host}]:${port}"
    }
    return "${host}:${port}"
}

// updateDNS 重建 DNS 解析器/增强器/服务（上游 updateDNS）。
func updateDNS(c: config.DNS, generalIPv6: Bool): Unit {
    if (!c.Enable) {
        resolver.DefaultResolver = None
        resolver.DefaultHostMapper = None
        resolver.DefaultService = None
        resolver.ProxyServerHostResolver = None
        resolver.DirectHostResolver = None
        dns.ReCreateServer("", None, None)
        return
    }

    let ipv6 = c.IPv6 && generalIPv6
    var dc = dns.Config()
    dc.Main = c.NameServer
    dc.Fallback = c.Fallback
    dc.IPv6 = ipv6
    dc.IPv6Timeout = Int64(c.IPv6Timeout)
    dc.FallbackIPFilter = c.FallbackIPFilter
    dc.FallbackDomainFilter = c.FallbackDomainFilter
    dc.FallbackLazyQuery = c.FallbackLazyQuery
    dc.Default = c.DefaultNameserver
    dc.Policies = c.NameServerPolicy
    dc.ProxyServer = c.ProxyServerNameserver
    dc.ProxyServerPolicies = c.ProxyServerPolicy
    dc.DirectServer = c.DirectNameServer
    dc.DirectFollowPolicy = c.DirectFollowPolicy
    dc.CacheAlgorithm = c.CacheAlgorithm
    dc.CacheMaxSize = c.CacheMaxSize
    let r = dns.NewResolver(dc)
    let m = dns.NewEnhancer(dns.EnhancerConfig(ipv6: ipv6, enhancedMode: c.EnhancedMode, fakeIPPool: c.FakeIPPool,
        fakeIPPool6: c.FakeIPPool6, fakeIPSkipper: c.FakeIPSkipper, fakeIPTTL: c.FakeIPTTL,
        fakeIPDisableMapping: c.FakeIPDisableMapping, useHosts: c.UseHosts))

    // 复用旧 host mapper 的缓存（上游 PatchFrom）
    match (resolver.DefaultHostMapper) {
        case Some(old) =>
            if (let Some(o) <- (old as dns.ResolverEnhancer)) {
                m.PatchFrom(o)
            }
        case None => ()
    }

    let s = dns.NewService(r.MainResolver, m)

    resolver.DefaultResolver = Some(r.MainResolver)
    resolver.DefaultHostMapper = Some(m)
    resolver.DefaultService = Some(s)
    resolver.UseSystemHosts = c.UseSystemHosts

    // 上游 ProxyResolver.Invalid()：Some 即独立配置了服务器（Invalid 语义反转）
    if (let Some(pr) <- r.ProxyResolver) {
        resolver.ProxyServerHostResolver = Some(pr)
    } else {
        resolver.ProxyServerHostResolver = Some(r.MainResolver)
    }
    if (let Some(dr) <- r.DirectResolver) {
        resolver.DirectHostResolver = Some(dr)
        resolver.DirectHostResolverSameAsDefault = false
    } else {
        resolver.DirectHostResolver = Some(r.MainResolver)
        // Go 以指针比较 DirectHostResolver == DefaultResolver 判同一，
        // 此处由赋值方置标志（resolver.cj DirectHostResolverSameAsDefault 注释）
        resolver.DirectHostResolverSameAsDefault = true
    }

    let lc = inbound.NewListenConfig()
    lc.SetRouteMark(Int32(c.ListenRoutingMark))
    dns.ReCreateServer(c.Listen, Some(lc), Some(s))
}

// updateHosts 更新全局 hosts（上游 updateHosts）。
func updateHosts(tree: trie.DomainTrie<resolver.HostValue>): Unit {
    resolver.DefaultHosts = resolver.NewHosts(tree)
}

// updateProxies 注入代理与 provider 到 tunnel（上游 updateProxies）。
func updateProxies(proxies: HashMap<String, constant.Proxy>, providers: HashMap<String, P.ProxyProvider>): Unit {
    tunnel.UpdateProxies(proxies, providers)
}

// updateRules 注入规则与规则 provider 到 tunnel（上游 updateRules）。
// RP.SetRuleProviders：RuleSet 的取表口。上游经 Tunnel 拿，本仓不能照抄——matchRules 的扫描段持
// configMux，而 tunnel.RuleProviders() 也要这把锁。std.sync.Mutex 同线程可重入（探针 tools/refactor-gate/stage/mux180.cj，
// #107 定案）⇒ 不会自死锁，但每条 RULE-SET 连接都在这把热路径锁上多递归一层，跨线程的其它连接
// 全排在它后面。故在**同一个发布点**把 providers 交给 rules/provider 的无锁快照槽。
func updateRules(rules: Array<constant.Rule>, subRules: HashMap<String, Array<constant.Rule>>,
    ruleProviders: HashMap<String, P.RuleProvider>): Unit {
    RP.SetRuleProviders(ruleProviders)
    tunnel.UpdateRules(rules, subRules, ruleProviders)
}

// loadProvider 并发初始化全部 provider（上游 loadProvider 泛型）。
// 并发无上限（上游 unlimit 构建限定 concurrentCount=math.MaxInt）。
func loadProvider<T>(providers: HashMap<String, T>): Unit where T <: P.Provider {
    let wg = utils.WaitGroup()
    for ((_, pv0) in providers) {
        let pv = pv0
        let name = pv.Name()
        let isCompatible = pv.VehicleType() == P.VehicleType.Compatible
        wg.Add(1)
        spawn {
            if (isCompatible) {
                log.Infoln("Start initial compatible provider ${name}")
            } else {
                log.Infoln("Start initial provider ${name}")
            }
            // 上游 Initial 返回 err 且只记日志不改控制流：Cangjie 侧是 throw，
            // 若让它逃出 spawn，本 fiber 在 wg.Done() 之前终止，wg.Wait() 永久挂住
            // （实测：provider URL 握手挂死 → PUT /configs 卡满 30s 不返回）。
            try {
                pv.Initial()
            } catch (e: Exception) {
                if (pv.Type() == P.ProviderType.Proxy) {
                    log.Errorln("initial proxy provider ${name} error: ${e.message}")
                } else if (pv.Type() == P.ProviderType.Rule) {
                    log.Errorln("initial rule provider ${name} error: ${e.message}")
                }
            }
            wg.Done()
        }
    }
    wg.Wait()
}

// updateSniffer 构造嗅探分发器并注入 tunnel（上游 updateSniffer；
// NewDispatcher 出错返回禁用态 Dispatcher，直接注入）。
func updateSniffer(snifferConfig: sniffer.Config): Unit {
    let (dispatcher, err) = sniffer.NewDispatcher(snifferConfig)
    if (let Some(e) <- err) {
        log.Warnln("initial sniffer failed, err: ${e.message}")
    }
    tunnel.UpdateSniffer(dispatcher)
    if (snifferConfig.Enable) {
        log.Infoln("Sniffer is loaded and working")
    } else {
        log.Infoln("Sniffer is closed")
    }
}

// updateTunnels 更新隧道监听（上游 updateTunnels）。
func updateTunnels(tunnels: Array<LC.Tunnel>): Unit {
    listener.PatchTunnel(tunnels, tunnel.Tunnel)
}

// updateUpdater 写入 geo 自动更新参数与 UI 更新器（上游 updateUpdater）。
func updateUpdater(cfg: config.Config): Unit {
    let general = cfg.General
    updater.SetGeoAutoUpdate(general.GeoAutoUpdate)
    updater.SetGeoUpdateInterval(general.GeoUpdateInterval)

    let controller = cfg.Controller
    updater.DefaultUiUpdater = updater.NewUiUpdater(controller.ExternalUI, controller.ExternalUIURL,
        controller.ExternalUIName)
    updater.DefaultUiUpdater.AutoDownloadUI()
}

// temporaryUpdateGeneral 临时生效 General 并返回回滚闭包（上游 go:linkname
// hack，由 config 解析期 geodata 预热调用；MiaoMeng 由 executor 直接实现）。
public func temporaryUpdateGeneral(general: config.General): () -> Unit {
    let oldGeneral = GetGeneral()
    updateGeneral(general, false)
    return { =>
        updateGeneral(oldGeneral, false)
    }
}

// updateGeneral 写入全局通用参数（上游 updateGeneral）。
func updateGeneral(general: config.General, logging: Bool): Unit {
    tunnel.SetMode(general.Mode)
    tunnel.SetFindProcessMode(general.FindProcessMode)
    resolver.DisableIPv6 = !general.IPv6

    dialer.SetTcpConcurrent(general.TCPConcurrent)
    if (logging && general.TCPConcurrent) {
        log.Infoln("Use tcp concurrent")
    }

    inbound.SetTfo(general.Inbound.InboundTfo)
    inbound.SetMPTCP(general.Inbound.InboundMPTCP)

    keepalive.SetKeepAliveIdle(general.KeepAliveIdle * 1000000000) // s → ns
    keepalive.SetKeepAliveInterval(general.KeepAliveInterval * 1000000000)
    keepalive.SetDisableKeepAlive(general.DisableKeepAlive)

    adapter.UnifiedDelay.store(general.UnifiedDelay)

    dialer.DefaultInterface.Store(general.Interface)
    dialer.DefaultRoutingMark.store(Int32(general.RoutingMark))
    if (logging && general.RoutingMark > 0) {
        log.Infoln("Use routing mark: ${general.RoutingMark}") // 上游 %#x 十六进制
    }

    iface.FlushCache()

    geodata.SetGeodataMode(general.GeodataMode)
    geodata.SetLoader(general.GeodataLoader)
    geodata.SetSiteMatcher(general.GeositeMatcher)
    geodata.SetGeoIpUrl(general.GeoXUrl.GeoIp)
    geodata.SetGeoSiteUrl(general.GeoXUrl.GeoSite)
    geodata.SetMmdbUrl(general.GeoXUrl.Mmdb)
    geodata.SetASNUrl(general.GeoXUrl.ASN)
    http.SetUA(general.GlobalUA)
    resource.SetETag(general.ETagSupport)
}

// updateUsers 更新本地入站认证（上游 updateUsers；config.AuthUser → auth.AuthUser）。
func updateUsers(users: Array<config.AuthUser>): Unit {
    let authUsers = ArrayList<auth.AuthUser>()
    for (u in users) {
        authUsers.add(auth.AuthUser(user: u.User, pass: u.Pass))
    }
    let authenticator = auth.NewAuthenticator(authUsers.toArray())
    authStore.Default.SetAuthenticator(authenticator)
    if (authenticator.isSome()) {
        log.Infoln("Authentication of local server updated")
    }
}

// updateProfile 写入 profile 开关并按 cachefile 恢复选择（上游 updateProfile）。
func updateProfile(cfg: config.Config): Unit {
    let profileCfg = cfg.Profile
    profile.StoreSelected.store(profileCfg.StoreSelected)
    if (profileCfg.StoreSelected) {
        patchSelectGroup(cfg.Proxies)
    }
}

// patchSelectGroup 将 cachefile 记录的选择写回可选分组（上游 patchSelectGroup）。
func patchSelectGroup(proxies: HashMap<String, constant.Proxy>): Unit {
    let (mapping, mErr) = cachefile.Cache().SelectedMap()
    if (mErr.isSome()) {
        return
    }
    if (let Some(m) <- mapping) {
        for ((name, outbound) in proxies) {
            if (let Some(selector) <- (outbound.Adapter() as outboundgroup.SelectAble)) {
                if (let Some(selected) <- m.get(name)) {
                    selector.ForceSet(selected)
                }
            }
        }
    }
}

// iptablesFatal：独立 CLI（mortis_ctl.hub.entry.Main）保持上游 os.Exit(2) 语义
// （gaps B-5 的对偶：退出码只由顶层决定）；嵌入宿主必须经 SetIptablesFatal(false)
// 关掉致命退出，iptables/tproxy 配置错误退化为"记错误 + 跳过装规则"。
var iptablesFatal = true
var lastIptablesFailure: Option<String> = None

// SetIptablesFatal 设置 iptables 失败时是否以退出码 2 终止进程（默认 true，
// 与上游 os.Exit(2) 逐行为兼容；嵌入式宿主应在装配前置 false）。
public func SetIptablesFatal(fatal: Bool): Unit {
    iptablesFatal = fatal
}

// LastIptablesFailure 返回最近一次 iptables 失败原因（None = 未发生过）。
// 仅在非致命模式下有观测意义：exit 路径没有返回可言。
public func LastIptablesFailure(): Option<String> {
    lastIptablesFailure
}

// iptablesFailed 上游是 log.Errorf + os.Exit(2)；致命模式下此处同形。
// 非致命模式（嵌入）只记错误并返回，由 updateIPTables 的调用点安全降级。
func iptablesFailed(msg: String): Unit {
    log.Errorln("[IPTABLES] setting iptables failed: ${msg}")
    lastIptablesFailure = Some(msg)
    if (iptablesFatal) {
        env.exit(2)
    }
}

// updateIPTables 装 tproxy 的 netfilter 面（上游 CleanupTProxyIPTables + SetTProxyIPTables）。
func updateIPTables(cfg: config.Config): Unit {
    cleanupTProxyIPTables()

    let iptables = cfg.IPTables
    if (!iptables.Enable) {
        return
    }

    if (cfg.General.Inbound.Tun.Enable) {
        iptablesFailed("when tun is enabled, iptables cannot be set automatically")
        return
    }

    var inboundInterface = "lo"
    let tProxyPort = cfg.General.Inbound.TProxyPort
    let dnsRedirect = iptables.DnsRedirect
    let bypass = iptables.Bypass
    var dnsPort: Int64 = 0

    if (tProxyPort <= 0) {
        iptablesFailed("tproxy-port must be greater than zero")
        return
    }

    if (dnsRedirect) {
        if (!cfg.DNS.Enable) {
            iptablesFailed("DNS server must be enable")
            return
        }
        match (netip.ParseAddrPort(cfg.DNS.Listen)) {
            case Some(ap) => dnsPort = Int64(ap.Port())
            case None =>
                iptablesFailed("DNS server must be correct")
                return
        }
    }

    if (iptables.InboundInterface != "") {
        inboundInterface = iptables.InboundInterface
    }

    if (dialer.DefaultRoutingMark.load() == 0) {
        dialer.DefaultRoutingMark.store(ROUTING_MARK)
    }

    match (setTProxyIPTables(inboundInterface, bypass, tProxyPort, dnsRedirect, dnsPort)) {
        case Some(e) => iptablesFailed(e.message)
        case None => ()
    }
}

// Shutdown 收尾：清理监听器、摘掉 tproxy 规则、持久化 fakeip 状态（上游 Shutdown）。
public func Shutdown(): Unit {
    listener.Cleanup()
    cleanupTProxyIPTables()
    resolver.StoreFakePoolState()
    log.Warnln("Mihomo shutting down")
}

// ShutdownRules 释放全部规则 provider 与 .mrule mmap 映射，返回超时后仍存活的映射数。
public func ShutdownRules(): Int64 {
    applyMux.lock()
    try {
        let old = tunnel.RuleProviders()
        RP.SetRuleProviders(HashMap<String, P.RuleProvider>())
        tunnel.ClearRuleProviders()
        for ((name, pv) in old) {
            try {
                pv.Close()
            } catch (e: Exception) {
                log.Errorln("close rule provider ${name} failed: ${e.message}")
            }
        }
        return MRuleRegistry.DrainAll(2000)
    } finally {
        applyMux.unlock()
    }
}

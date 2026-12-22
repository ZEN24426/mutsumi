package mortis_ctl.hub.route

// 对齐 mihomo hub/route/configs.go（466 行）。
// 覆盖：GET /configs（手工构建 General JSON——enum 无法反射序列化，批 17 陷阱）、
// PATCH /configs（动态树解析 configSchema）、PUT /configs（path/payload + force）、
// POST /configs/geo。
// 差异（[-]）：
//   1. POST /geo [-]：updater.UpdateGeoDatabases 未移植（无 HTTP 下载客户端），
//      返回 500 解释性错误；
//   2. GET /configs 的 tun/tuic-server 手工构建（LC.Tun.Stack 为 enum）；
//   3. PATCH 端口默认值取 GetPorts()（移植版 Ports 无 ss/vmess 字段，
//      ss-config/vmess-config 默认值取 GetGeneral().Inbound）。

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_inbound.adapter.inbound
import mutsumi_schema.common.json
import mutsumi_base.common.netip
import mutsumi_core.component.dialer
import mutsumi_core.component.process
import mutsumi_core.component.resolver
import mortis_ctl.config
import mutsumi_contract.constant
import mortis_ctl.hub.executor
import mutsumi_inbound.listener
import mutsumi_inbound.listener.config as LC
import mutsumi_log.log
import mutsumi_core.tunnel

func configRouter(): Router {
    let r = Router()
    r.Get("/", getConfigs)
    if (!embedMode) { // disallow update/patch configs in embed mode
        r.Put("/", updateConfigs)
        r.Post("/geo", updateGeoDatabases)
        r.Patch("/", patchConfigs)
    }
    return r
}

// ===== 动态树取值辅助（JSON 数值：整数 Int64/浮点 Float64）=====

// treeGet：取键值（缺失或 null 返回 None——对齐 Go 指针语义：null → nil 指针）。
func treeGet(m: HashMap<String, Any>, key: String): Option<Any> {
    let v = m.get(key)
    if (v.isNone()) {
        return None
    }
    let val = v.getOrThrow()
    if (val is json.JsonNull) {
        return None
    }
    return Some(val)
}

func treeBool(v: Any): Bool {
    return (v as Bool).getOrThrow()
}

func treeInt64(v: Any): Int64 {
    let n = v as Int64
    if (n.isSome()) {
        return n.getOrThrow()
    }
    let f = v as Float64
    if (f.isSome()) {
        return Int64(f.getOrThrow())
    }
    throw IllegalArgumentException("expect bool/number")
}

func treeUInt32(v: Any): UInt32 {
    return UInt32(treeInt64(v))
}

func treeString(v: Any): String {
    return (v as String).getOrThrow()
}

// treeStrList：字符串数组。
func treeStrList(v: Any): ArrayList<String> {
    let arr = (v as ArrayList<Any>).getOrThrow()
    let out = ArrayList<String>()
    for (e in arr) {
        out.add(treeString(e))
    }
    return out
}

// treePrefixList：netip.Prefix 数组（字符串解析，非法抛异常 → 400）。
func treePrefixList(v: Any): ArrayList<netip.Prefix> {
    let arr = (v as ArrayList<Any>).getOrThrow()
    let out = ArrayList<netip.Prefix>()
    for (e in arr) {
        let p = netip.ParsePrefix(treeString(e))
        if (p.isNone()) {
            throw IllegalArgumentException("invalid prefix")
        }
        out.add(p.getOrThrow())
    }
    return out
}

// treeAddrList：netip.Addr 数组。
func treeAddrList(v: Any): ArrayList<netip.Addr> {
    let arr = (v as ArrayList<Any>).getOrThrow()
    let out = ArrayList<netip.Addr>()
    for (e in arr) {
        let a = netip.ParseAddr(treeString(e))
        if (a.isNone()) {
            throw IllegalArgumentException("invalid address")
        }
        out.add(a.getOrThrow())
    }
    return out
}

// ===== GET /configs =====

// getConfigs：手工构建 General JSON（enum 字段转字符串；对齐上游内嵌 Inbound 展平）。
func getConfigs(w: ResponseWriter, r: Request): Unit {
    let general = executor.GetGeneral()
    let m = HashMap<String, Any>()
    // Inbound（上游内嵌展平）
    m.add("port", general.Inbound.Port)
    m.add("socks-port", general.Inbound.SocksPort)
    m.add("redir-port", general.Inbound.RedirPort)
    m.add("tproxy-port", general.Inbound.TProxyPort)
    m.add("mixed-port", general.Inbound.MixedPort)
    m.add("tun", tunToMap(general.Inbound.Tun))
    m.add("tuic-server", tuicServerToMap(general.Inbound.TuicServer))
    m.add("ss-config", general.Inbound.ShadowSocksConfig)
    m.add("vmess-config", general.Inbound.VmessConfig)
    m.add("authentication", general.Inbound.Authentication)
    m.add("skip-auth-prefixes", prefixListToMap(general.Inbound.SkipAuthPrefixes))
    m.add("lan-allowed-ips", prefixListToMap(general.Inbound.LanAllowedIPs))
    m.add("lan-disallowed-ips", prefixListToMap(general.Inbound.LanDisAllowedIPs))
    m.add("allow-lan", general.Inbound.AllowLan)
    m.add("bind-address", general.Inbound.BindAddress)
    m.add("inbound-tfo", general.Inbound.InboundTfo)
    m.add("inbound-mptcp", general.Inbound.InboundMPTCP)
    // General
    m.add("mode", general.Mode.toString())
    m.add("unified-delay", general.UnifiedDelay)
    m.add("log-level", general.LogLevel.toString())
    m.add("ipv6", general.IPv6)
    m.add("interface-name", general.Interface)
    m.add("routing-mark", general.RoutingMark)
    let geo = HashMap<String, Any>()
    geo.add("geo-ip", general.GeoXUrl.GeoIp)
    geo.add("mmdb", general.GeoXUrl.Mmdb)
    geo.add("asn", general.GeoXUrl.ASN)
    geo.add("geo-site", general.GeoXUrl.GeoSite)
    m.add("geox-url", geo)
    m.add("geo-auto-update", general.GeoAutoUpdate)
    m.add("geo-update-interval", general.GeoUpdateInterval)
    m.add("geodata-mode", general.GeodataMode)
    m.add("geodata-loader", general.GeodataLoader)
    m.add("geosite-matcher", general.GeositeMatcher)
    m.add("tcp-concurrent", general.TCPConcurrent)
    m.add("find-process-mode", general.FindProcessMode.toString())
    m.add("sniffing", general.Sniffing)
    m.add("global-ua", general.GlobalUA)
    m.add("etag-support", general.ETagSupport)
    m.add("keep-alive-idle", general.KeepAliveIdle)
    m.add("keep-alive-interval", general.KeepAliveInterval)
    m.add("disable-keep-alive", general.DisableKeepAlive)
    renderJSON(w, r, m)
}

// prefixListToMap：Prefix 列表 → 字符串数组。
func prefixListToMap(list: ArrayList<netip.Prefix>): ArrayList<String> {
    let out = ArrayList<String>()
    for (p in list) {
        out.add(p.toString())
    }
    return out
}

func addrListToMap(list: ArrayList<netip.Addr>): ArrayList<String> {
    let out = ArrayList<String>()
    for (a in list) {
        out.add(a.toString())
    }
    return out
}

// tunToMap：LC.Tun → JSON map（Stack enum 转字符串）。
func tunToMap(t: LC.Tun): HashMap<String, Any> {
    let m = HashMap<String, Any>()
    m.add("enable", t.Enable)
    m.add("device", t.Device)
    m.add("stack", t.Stack.toString())
    m.add("dns-mode", t.DNSMode)
    m.add("dns-hijack", t.DNSHijack)
    m.add("auto-route", t.AutoRoute)
    m.add("auto-detect-interface", t.AutoDetectInterface)
    m.add("mtu", t.MTU)
    m.add("gso", t.GSO)
    m.add("gso-max-size", t.GSOMaxSize)
    m.add("inet4-address", prefixListToMap(t.Inet4Address))
    m.add("inet6-address", prefixListToMap(t.Inet6Address))
    m.add("iproute2-table-index", t.IPRoute2TableIndex)
    m.add("iproute2-rule-index", t.IPRoute2RuleIndex)
    m.add("auto-redirect", t.AutoRedirect)
    m.add("auto-redirect-input-mark", t.AutoRedirectInputMark)
    m.add("auto-redirect-output-mark", t.AutoRedirectOutputMark)
    m.add("auto-redirect-iproute2-fallback-rule-index", t.AutoRedirectIPRoute2FallbackRuleIndex)
    m.add("loopback-address", addrListToMap(t.LoopbackAddress))
    m.add("strict-route", t.StrictRoute)
    m.add("route-address", prefixListToMap(t.RouteAddress))
    m.add("route-address-set", t.RouteAddressSet)
    m.add("route-exclude-address", prefixListToMap(t.RouteExcludeAddress))
    m.add("route-exclude-address-set", t.RouteExcludeAddressSet)
    m.add("include-interface", t.IncludeInterface)
    m.add("exclude-interface", t.ExcludeInterface)
    m.add("include-uid", t.IncludeUID)
    m.add("include-uid-range", t.IncludeUIDRange)
    m.add("exclude-uid", t.ExcludeUID)
    m.add("exclude-uid-range", t.ExcludeUIDRange)
    m.add("include-android-user", t.IncludeAndroidUser)
    m.add("include-package", t.IncludePackage)
    m.add("exclude-package", t.ExcludePackage)
    m.add("include-mac-address", t.IncludeMACAddress)
    m.add("exclude-mac-address", t.ExcludeMACAddress)
    m.add("endpoint-independent-nat", t.EndpointIndependentNat)
    m.add("udp-timeout", t.UDPTimeout)
    m.add("icmp-timeout", t.ICMPTimeout)
    m.add("congestion-controller", t.CongestionController)
    m.add("file-descriptor", t.FileDescriptor)
    m.add("inet4-route-address", prefixListToMap(t.Inet4RouteAddress))
    m.add("inet6-route-address", prefixListToMap(t.Inet6RouteAddress))
    m.add("inet4-route-exclude-address", prefixListToMap(t.Inet4RouteExcludeAddress))
    m.add("inet6-route-exclude-address", prefixListToMap(t.Inet6RouteExcludeAddress))
    m.add("recvmsgx", t.RecvMsgX)
    m.add("sendmsgx", t.SendMsgX)
    m.add("processors-per-channel", t.ProcessorsPerChannel)
    return m
}

// tuicServerToMap：LC.TuicServer → JSON map。
func tuicServerToMap(t: LC.TuicServer): HashMap<String, Any> {
    let m = HashMap<String, Any>()
    m.add("enable", t.Enable)
    m.add("listen", t.Listen)
    m.add("token", t.Token)
    m.add("users", t.Users)
    m.add("certificate", t.Certificate)
    m.add("private-key", t.PrivateKey)
    m.add("client-auth-type", t.ClientAuthType)
    m.add("client-auth-cert", t.ClientAuthCert)
    m.add("ech-key", t.EchKey)
    m.add("congestion-controller", t.CongestionController)
    m.add("max-idle-time", t.MaxIdleTime)
    m.add("authentication-timeout", t.AuthenticationTimeout)
    m.add("alpn", t.ALPN)
    m.add("max-udp-relay-packet-size", t.MaxUdpRelayPacketSize)
    m.add("cwnd", t.CWND)
    m.add("bbr-profile", t.BBRProfile)
    return m
}

// ===== PATCH /configs =====

// patchConfigs：动态树解析 configSchema（对齐上游 patchConfigs 全字段）。
func patchConfigs(w: ResponseWriter, r: Request): Unit {
    let bodyOpt = decodeJSONBody(r)
    let tree: HashMap<String, Any> = match (bodyOpt) {
        case Some(v) =>
            let mv = v as HashMap<String, Any>
            if (mv.isSome()) {
                mv.getOrThrow()
            } else {
                w.WriteHeader(400)
                renderJSON(w, r, ErrBadRequest)
                return
            }
        case None =>
            // 空 body / 非法 JSON：对齐上游 DecodeJSON 失败语义（400）
            w.WriteHeader(400)
            renderJSON(w, r, ErrBadRequest)
            return
    }

    try {
        let allowLanOpt = treeGet(tree, "allow-lan")
        if (allowLanOpt.isSome()) {
            listener.SetAllowLan(treeBool(allowLanOpt.getOrThrow()))
        }

        let skipAuthOpt = treeGet(tree, "skip-auth-prefixes")
        if (skipAuthOpt.isSome()) {
            let list = treePrefixList(skipAuthOpt.getOrThrow())
            inbound.SetSkipAuthPrefixes(list.toArray())
        }

        let lanAllowedOpt = treeGet(tree, "lan-allowed-ips")
        if (lanAllowedOpt.isSome()) {
            let list = treePrefixList(lanAllowedOpt.getOrThrow())
            inbound.SetAllowedIPs(list.toArray())
        }

        let lanDisAllowedOpt = treeGet(tree, "lan-disallowed-ips")
        if (lanDisAllowedOpt.isSome()) {
            let list = treePrefixList(lanDisAllowedOpt.getOrThrow())
            inbound.SetDisAllowedIPs(list.toArray())
        }

        let bindAddressOpt = treeGet(tree, "bind-address")
        if (bindAddressOpt.isSome()) {
            listener.SetBindAddress(treeString(bindAddressOpt.getOrThrow()))
        }

        let sniffingOpt = treeGet(tree, "sniffing")
        if (sniffingOpt.isSome()) {
            tunnel.SetSniffing(treeBool(sniffingOpt.getOrThrow()))
        }

        let tcpConcurrentOpt = treeGet(tree, "tcp-concurrent")
        if (tcpConcurrentOpt.isSome()) {
            dialer.SetTcpConcurrent(treeBool(tcpConcurrentOpt.getOrThrow()))
        }

        let interfaceNameOpt = treeGet(tree, "interface-name")
        if (interfaceNameOpt.isSome()) {
            dialer.DefaultInterface.Store(treeString(interfaceNameOpt.getOrThrow()))
        }

        let ports = listener.GetPorts()

        let portOpt = treeGet(tree, "port")
        listener.ReCreateHTTP(pointerOrDefaultInt(portOpt, ports.Port), tunnel.Tunnel)
        let socksPortOpt = treeGet(tree, "socks-port")
        listener.ReCreateSocks(pointerOrDefaultInt(socksPortOpt, ports.SocksPort), tunnel.Tunnel)
        let redirPortOpt = treeGet(tree, "redir-port")
        listener.ReCreateRedir(pointerOrDefaultInt(redirPortOpt, ports.RedirPort), tunnel.Tunnel)
        let tproxyPortOpt = treeGet(tree, "tproxy-port")
        listener.ReCreateTProxy(pointerOrDefaultInt(tproxyPortOpt, ports.TProxyPort), tunnel.Tunnel)
        let mixedPortOpt = treeGet(tree, "mixed-port")
        listener.ReCreateMixed(pointerOrDefaultInt(mixedPortOpt, ports.MixedPort), tunnel.Tunnel)
        let tunOpt = treeGet(tree, "tun")
        listener.ReCreateTun(pointerOrDefaultTun(tunOpt, listener.GetTunConf()), tunnel.Tunnel)
        let general = executor.GetGeneral()
        let ssOpt = treeGet(tree, "ss-config")
        listener.ReCreateShadowSocks(
            pointerOrDefaultString(ssOpt, general.Inbound.ShadowSocksConfig), tunnel.Tunnel)
        let vmessOpt = treeGet(tree, "vmess-config")
        listener.ReCreateVmess(pointerOrDefaultString(vmessOpt, general.Inbound.VmessConfig), tunnel.Tunnel)
        let tuicOpt = treeGet(tree, "tuic-server")
        listener.ReCreateTuic(pointerOrDefaultTuicServer(tuicOpt, listener.GetTuicConf()), tunnel.Tunnel)

        let modeOpt = treeGet(tree, "mode")
        if (modeOpt.isSome()) {
            tunnel.SetMode(constant.ParseTunnelMode(treeString(modeOpt.getOrThrow())))
        }

        let findProcessModeOpt = treeGet(tree, "find-process-mode")
        if (findProcessModeOpt.isSome()) {
            tunnel.SetFindProcessMode(process.ParseFindProcessMode(treeString(findProcessModeOpt.getOrThrow())))
        }

        let logLevelOpt = treeGet(tree, "log-level")
        if (logLevelOpt.isSome()) {
            log.SetLevel(log.ParseLogLevel(treeString(logLevelOpt.getOrThrow())))
        }

        let ipv6Opt = treeGet(tree, "ipv6")
        if (ipv6Opt.isSome()) {
            resolver.DisableIPv6 = !treeBool(ipv6Opt.getOrThrow())
        }

        renderNoContent(w, r)
    } catch (e: Exception) {
        w.WriteHeader(400)
        renderJSON(w, r, newError(e.message))
    }
}

// pointerOrDefault 系列：对齐上游 pointerOrDefault（nil 指针取默认值）。
func pointerOrDefaultInt(p: Option<Any>, def: Int64): Int64 {
    if (p.isSome()) {
        return treeInt64(p.getOrThrow())
    }
    return def
}

func pointerOrDefaultString(p: Option<Any>, def: String): String {
    if (p.isSome()) {
        return treeString(p.getOrThrow())
    }
    return def
}

// pointerOrDefaultTun：对齐上游 pointerOrDefaultTun 全字段。
func pointerOrDefaultTun(p: Option<Any>, def: LC.Tun): LC.Tun {
    if (p.isNone()) {
        return def
    }
    let src = (p.getOrThrow() as HashMap<String, Any>).getOrThrow()
    let dst = LC.Tun()
    // 以 def 为底，逐字段覆盖（上游语义：指针存在则覆盖）
    copyTun(def, dst)
    let enableOpt = treeGet(src, "enable")
    if (enableOpt.isSome()) {
        dst.Enable = treeBool(enableOpt.getOrThrow())
    }
    let deviceOpt = treeGet(src, "device")
    if (deviceOpt.isSome()) {
        dst.Device = treeString(deviceOpt.getOrThrow())
    }
    let stackOpt = treeGet(src, "stack")
    if (stackOpt.isSome()) {
        dst.Stack = constant.ParseTUNStack(treeString(stackOpt.getOrThrow()))
    }
    let dnsModeOpt = treeGet(src, "dns-mode")
    if (dnsModeOpt.isSome()) {
        dst.DNSMode = treeString(dnsModeOpt.getOrThrow())
    }
    let dnsHijackOpt = treeGet(src, "dns-hijack")
    if (dnsHijackOpt.isSome()) {
        dst.DNSHijack = treeStrList(dnsHijackOpt.getOrThrow())
    }
    let autoRouteOpt = treeGet(src, "auto-route")
    if (autoRouteOpt.isSome()) {
        dst.AutoRoute = treeBool(autoRouteOpt.getOrThrow())
    }
    let autoDetectInterfaceOpt = treeGet(src, "auto-detect-interface")
    if (autoDetectInterfaceOpt.isSome()) {
        dst.AutoDetectInterface = treeBool(autoDetectInterfaceOpt.getOrThrow())
    }
    let mtuOpt = treeGet(src, "mtu")
    if (mtuOpt.isSome()) {
        dst.MTU = treeUInt32(mtuOpt.getOrThrow())
    }
    let gsoOpt = treeGet(src, "gso")
    if (gsoOpt.isSome()) {
        dst.GSO = treeBool(gsoOpt.getOrThrow())
    }
    let gsoMaxSizeOpt = treeGet(src, "gso-max-size")
    if (gsoMaxSizeOpt.isSome()) {
        dst.GSOMaxSize = treeUInt32(gsoMaxSizeOpt.getOrThrow())
    }
    let inet6AddressOpt = treeGet(src, "inet6-address")
    if (inet6AddressOpt.isSome()) {
        dst.Inet6Address = treePrefixList(inet6AddressOpt.getOrThrow())
    }
    let ipRoute2TableIndexOpt = treeGet(src, "iproute2-table-index")
    if (ipRoute2TableIndexOpt.isSome()) {
        dst.IPRoute2TableIndex = treeInt64(ipRoute2TableIndexOpt.getOrThrow())
    }
    let ipRoute2RuleIndexOpt = treeGet(src, "iproute2-rule-index")
    if (ipRoute2RuleIndexOpt.isSome()) {
        dst.IPRoute2RuleIndex = treeInt64(ipRoute2RuleIndexOpt.getOrThrow())
    }
    let autoRedirectOpt = treeGet(src, "auto-redirect")
    if (autoRedirectOpt.isSome()) {
        dst.AutoRedirect = treeBool(autoRedirectOpt.getOrThrow())
    }
    let autoRedirectInputMarkOpt = treeGet(src, "auto-redirect-input-mark")
    if (autoRedirectInputMarkOpt.isSome()) {
        dst.AutoRedirectInputMark = treeUInt32(autoRedirectInputMarkOpt.getOrThrow())
    }
    let autoRedirectOutputMarkOpt = treeGet(src, "auto-redirect-output-mark")
    if (autoRedirectOutputMarkOpt.isSome()) {
        dst.AutoRedirectOutputMark = treeUInt32(autoRedirectOutputMarkOpt.getOrThrow())
    }
    let fallbackRuleIndexOpt = treeGet(src, "auto-redirect-iproute2-fallback-rule-index")
    if (fallbackRuleIndexOpt.isSome()) {
        dst.AutoRedirectIPRoute2FallbackRuleIndex = treeInt64(fallbackRuleIndexOpt.getOrThrow())
    }
    let loopbackAddressOpt = treeGet(src, "loopback-address")
    if (loopbackAddressOpt.isSome()) {
        dst.LoopbackAddress = treeAddrList(loopbackAddressOpt.getOrThrow())
    }
    let strictRouteOpt = treeGet(src, "strict-route")
    if (strictRouteOpt.isSome()) {
        dst.StrictRoute = treeBool(strictRouteOpt.getOrThrow())
    }
    let routeAddressOpt = treeGet(src, "route-address")
    if (routeAddressOpt.isSome()) {
        dst.RouteAddress = treePrefixList(routeAddressOpt.getOrThrow())
    }
    let routeAddressSetOpt = treeGet(src, "route-address-set")
    if (routeAddressSetOpt.isSome()) {
        dst.RouteAddressSet = treeStrList(routeAddressSetOpt.getOrThrow())
    }
    let routeExcludeAddressOpt = treeGet(src, "route-exclude-address")
    if (routeExcludeAddressOpt.isSome()) {
        dst.RouteExcludeAddress = treePrefixList(routeExcludeAddressOpt.getOrThrow())
    }
    let routeExcludeAddressSetOpt = treeGet(src, "route-exclude-address-set")
    if (routeExcludeAddressSetOpt.isSome()) {
        dst.RouteExcludeAddressSet = treeStrList(routeExcludeAddressSetOpt.getOrThrow())
    }
    let inet4RouteAddressOpt = treeGet(src, "inet4-route-address")
    if (inet4RouteAddressOpt.isSome()) {
        dst.Inet4RouteAddress = treePrefixList(inet4RouteAddressOpt.getOrThrow())
    }
    let inet6RouteAddressOpt = treeGet(src, "inet6-route-address")
    if (inet6RouteAddressOpt.isSome()) {
        dst.Inet6RouteAddress = treePrefixList(inet6RouteAddressOpt.getOrThrow())
    }
    let inet4RouteExcludeAddressOpt = treeGet(src, "inet4-route-exclude-address")
    if (inet4RouteExcludeAddressOpt.isSome()) {
        dst.Inet4RouteExcludeAddress = treePrefixList(inet4RouteExcludeAddressOpt.getOrThrow())
    }
    let inet6RouteExcludeAddressOpt = treeGet(src, "inet6-route-exclude-address")
    if (inet6RouteExcludeAddressOpt.isSome()) {
        dst.Inet6RouteExcludeAddress = treePrefixList(inet6RouteExcludeAddressOpt.getOrThrow())
    }
    let includeInterfaceOpt = treeGet(src, "include-interface")
    if (includeInterfaceOpt.isSome()) {
        dst.IncludeInterface = treeStrList(includeInterfaceOpt.getOrThrow())
    }
    let excludeInterfaceOpt = treeGet(src, "exclude-interface")
    if (excludeInterfaceOpt.isSome()) {
        dst.ExcludeInterface = treeStrList(excludeInterfaceOpt.getOrThrow())
    }
    let includeUIDOpt = treeGet(src, "include-uid")
    if (includeUIDOpt.isSome()) {
        let list = treeStrListRaw(includeUIDOpt.getOrThrow())
        let uids = ArrayList<UInt32>()
        for (e in list) {
            uids.add(treeUInt32(e))
        }
        dst.IncludeUID = uids
    }
    let includeUIDRangeOpt = treeGet(src, "include-uid-range")
    if (includeUIDRangeOpt.isSome()) {
        dst.IncludeUIDRange = treeStrList(includeUIDRangeOpt.getOrThrow())
    }
    let excludeUIDOpt = treeGet(src, "exclude-uid")
    if (excludeUIDOpt.isSome()) {
        let list = treeStrListRaw(excludeUIDOpt.getOrThrow())
        let uids = ArrayList<UInt32>()
        for (e in list) {
            uids.add(treeUInt32(e))
        }
        dst.ExcludeUID = uids
    }
    let excludeUIDRangeOpt = treeGet(src, "exclude-uid-range")
    if (excludeUIDRangeOpt.isSome()) {
        dst.ExcludeUIDRange = treeStrList(excludeUIDRangeOpt.getOrThrow())
    }
    let includeAndroidUserOpt = treeGet(src, "include-android-user")
    if (includeAndroidUserOpt.isSome()) {
        let list = treeStrListRaw(includeAndroidUserOpt.getOrThrow())
        let users = ArrayList<Int64>()
        for (e in list) {
            users.add(treeInt64(e))
        }
        dst.IncludeAndroidUser = users
    }
    let includePackageOpt = treeGet(src, "include-package")
    if (includePackageOpt.isSome()) {
        dst.IncludePackage = treeStrList(includePackageOpt.getOrThrow())
    }
    let excludePackageOpt = treeGet(src, "exclude-package")
    if (excludePackageOpt.isSome()) {
        dst.ExcludePackage = treeStrList(excludePackageOpt.getOrThrow())
    }
    let includeMACAddressOpt = treeGet(src, "include-mac-address")
    if (includeMACAddressOpt.isSome()) {
        dst.IncludeMACAddress = treeStrList(includeMACAddressOpt.getOrThrow())
    }
    let excludeMACAddressOpt = treeGet(src, "exclude-mac-address")
    if (excludeMACAddressOpt.isSome()) {
        dst.ExcludeMACAddress = treeStrList(excludeMACAddressOpt.getOrThrow())
    }
    let endpointIndependentNatOpt = treeGet(src, "endpoint-independent-nat")
    if (endpointIndependentNatOpt.isSome()) {
        dst.EndpointIndependentNat = treeBool(endpointIndependentNatOpt.getOrThrow())
    }
    let udpTimeoutOpt = treeGet(src, "udp-timeout")
    if (udpTimeoutOpt.isSome()) {
        dst.UDPTimeout = treeInt64(udpTimeoutOpt.getOrThrow())
    }
    let icmpTimeoutOpt = treeGet(src, "icmp-timeout")
    if (icmpTimeoutOpt.isSome()) {
        dst.ICMPTimeout = treeInt64(icmpTimeoutOpt.getOrThrow())
    }
    let congestionControllerOpt = treeGet(src, "congestion-controller")
    if (congestionControllerOpt.isSome()) {
        dst.CongestionController = treeString(congestionControllerOpt.getOrThrow())
    }
    let fileDescriptorOpt = treeGet(src, "file-descriptor")
    if (fileDescriptorOpt.isSome()) {
        dst.FileDescriptor = treeInt64(fileDescriptorOpt.getOrThrow())
    }
    let recvMsgXOpt = treeGet(src, "recvmsgx")
    if (recvMsgXOpt.isSome()) {
        dst.RecvMsgX = treeBool(recvMsgXOpt.getOrThrow())
    }
    let sendMsgXOpt = treeGet(src, "sendmsgx")
    if (sendMsgXOpt.isSome()) {
        dst.SendMsgX = treeBool(sendMsgXOpt.getOrThrow())
    }
    let processorsPerChannelOpt = treeGet(src, "processors-per-channel")
    if (processorsPerChannelOpt.isSome()) {
        dst.ProcessorsPerChannel = treeInt64(processorsPerChannelOpt.getOrThrow())
    }
    return dst
}

// copyTun：逐字段复制 Tun（Cangjie 无结构体整体拷贝赋值）。
func copyTun(src: LC.Tun, dst: LC.Tun): Unit {
    dst.Enable = src.Enable
    dst.Device = src.Device
    dst.Stack = src.Stack
    dst.DNSMode = src.DNSMode
    dst.DNSHijack = src.DNSHijack
    dst.AutoRoute = src.AutoRoute
    dst.AutoDetectInterface = src.AutoDetectInterface
    dst.MTU = src.MTU
    dst.GSO = src.GSO
    dst.GSOMaxSize = src.GSOMaxSize
    dst.Inet4Address = src.Inet4Address
    dst.Inet6Address = src.Inet6Address
    dst.IPRoute2TableIndex = src.IPRoute2TableIndex
    dst.IPRoute2RuleIndex = src.IPRoute2RuleIndex
    dst.AutoRedirect = src.AutoRedirect
    dst.AutoRedirectInputMark = src.AutoRedirectInputMark
    dst.AutoRedirectOutputMark = src.AutoRedirectOutputMark
    dst.AutoRedirectIPRoute2FallbackRuleIndex = src.AutoRedirectIPRoute2FallbackRuleIndex
    dst.LoopbackAddress = src.LoopbackAddress
    dst.StrictRoute = src.StrictRoute
    dst.RouteAddress = src.RouteAddress
    dst.RouteAddressSet = src.RouteAddressSet
    dst.RouteExcludeAddress = src.RouteExcludeAddress
    dst.RouteExcludeAddressSet = src.RouteExcludeAddressSet
    dst.IncludeInterface = src.IncludeInterface
    dst.ExcludeInterface = src.ExcludeInterface
    dst.IncludeUID = src.IncludeUID
    dst.IncludeUIDRange = src.IncludeUIDRange
    dst.ExcludeUID = src.ExcludeUID
    dst.ExcludeUIDRange = src.ExcludeUIDRange
    dst.IncludeAndroidUser = src.IncludeAndroidUser
    dst.IncludePackage = src.IncludePackage
    dst.ExcludePackage = src.ExcludePackage
    dst.IncludeMACAddress = src.IncludeMACAddress
    dst.ExcludeMACAddress = src.ExcludeMACAddress
    dst.EndpointIndependentNat = src.EndpointIndependentNat
    dst.UDPTimeout = src.UDPTimeout
    dst.ICMPTimeout = src.ICMPTimeout
    dst.CongestionController = src.CongestionController
    dst.FileDescriptor = src.FileDescriptor
    dst.Inet4RouteAddress = src.Inet4RouteAddress
    dst.Inet6RouteAddress = src.Inet6RouteAddress
    dst.Inet4RouteExcludeAddress = src.Inet4RouteExcludeAddress
    dst.Inet6RouteExcludeAddress = src.Inet6RouteExcludeAddress
    dst.RecvMsgX = src.RecvMsgX
    dst.SendMsgX = src.SendMsgX
    dst.ProcessorsPerChannel = src.ProcessorsPerChannel
}

// treeStrListRaw：不做元素类型断言的数组透传（include-uid 等 JSON 数字数组）。
func treeStrListRaw(v: Any): ArrayList<Any> {
    return (v as ArrayList<Any>).getOrThrow()
}

// pointerOrDefaultTuicServer：对齐上游 pointerOrDefaultTuicServer。
func pointerOrDefaultTuicServer(p: Option<Any>, def: LC.TuicServer): LC.TuicServer {
    if (p.isNone()) {
        return def
    }
    let src = (p.getOrThrow() as HashMap<String, Any>).getOrThrow()
    let dst = LC.TuicServer()
    dst.Enable = def.Enable
    dst.Listen = def.Listen
    dst.Token = def.Token
    dst.Users = def.Users
    dst.Certificate = def.Certificate
    dst.PrivateKey = def.PrivateKey
    dst.CongestionController = def.CongestionController
    dst.MaxIdleTime = def.MaxIdleTime
    dst.AuthenticationTimeout = def.AuthenticationTimeout
    dst.ALPN = def.ALPN
    dst.MaxUdpRelayPacketSize = def.MaxUdpRelayPacketSize
    dst.CWND = def.CWND
    dst.BBRProfile = def.BBRProfile
    let enableOpt = treeGet(src, "enable")
    if (enableOpt.isSome()) {
        dst.Enable = treeBool(enableOpt.getOrThrow())
    }
    let listenOpt = treeGet(src, "listen")
    if (listenOpt.isSome()) {
        dst.Listen = treeString(listenOpt.getOrThrow())
    }
    let tokenOpt = treeGet(src, "token")
    if (tokenOpt.isSome()) {
        dst.Token = treeStrList(tokenOpt.getOrThrow())
    }
    let usersOpt = treeGet(src, "users")
    if (usersOpt.isSome()) {
        let srcUsers = (usersOpt.getOrThrow() as HashMap<String, Any>).getOrThrow()
        let users = HashMap<String, String>()
        for (k in srcUsers.keys()) {
            users.add(k, treeString(srcUsers.get(k).getOrThrow()))
        }
        dst.Users = users
    }
    let certificateOpt = treeGet(src, "certificate")
    if (certificateOpt.isSome()) {
        dst.Certificate = treeString(certificateOpt.getOrThrow())
    }
    let privateKeyOpt = treeGet(src, "private-key")
    if (privateKeyOpt.isSome()) {
        dst.PrivateKey = treeString(privateKeyOpt.getOrThrow())
    }
    let congestionControllerOpt = treeGet(src, "congestion-controller")
    if (congestionControllerOpt.isSome()) {
        dst.CongestionController = treeString(congestionControllerOpt.getOrThrow())
    }
    let maxIdleTimeOpt = treeGet(src, "max-idle-time")
    if (maxIdleTimeOpt.isSome()) {
        dst.MaxIdleTime = treeInt64(maxIdleTimeOpt.getOrThrow())
    }
    let authenticationTimeoutOpt = treeGet(src, "authentication-timeout")
    if (authenticationTimeoutOpt.isSome()) {
        dst.AuthenticationTimeout = treeInt64(authenticationTimeoutOpt.getOrThrow())
    }
    let alpnOpt = treeGet(src, "alpn")
    if (alpnOpt.isSome()) {
        dst.ALPN = treeStrList(alpnOpt.getOrThrow())
    }
    let maxUdpRelayPacketSizeOpt = treeGet(src, "max-udp-relay-packet-size")
    if (maxUdpRelayPacketSizeOpt.isSome()) {
        dst.MaxUdpRelayPacketSize = treeInt64(maxUdpRelayPacketSizeOpt.getOrThrow())
    }
    let cwndOpt = treeGet(src, "cwnd")
    if (cwndOpt.isSome()) {
        dst.CWND = treeInt64(cwndOpt.getOrThrow())
    }
    let bbrProfileOpt = treeGet(src, "bbr-profile")
    if (bbrProfileOpt.isSome()) {
        dst.BBRProfile = treeString(bbrProfileOpt.getOrThrow())
    }
    return dst
}

// ===== PUT /configs =====

func updateConfigs(w: ResponseWriter, r: Request): Unit {
    let bodyOpt = decodeJSONBody(r)
    let tree: HashMap<String, Any> = match (bodyOpt) {
        case Some(v) =>
            let mv = v as HashMap<String, Any>
            if (mv.isSome()) {
                mv.getOrThrow()
            } else {
                w.WriteHeader(400)
                renderJSON(w, r, ErrBadRequest)
                return
            }
        case None =>
            // 空 body / 非法 JSON：对齐上游 DecodeJSON 失败语义（400）
            w.WriteHeader(400)
            renderJSON(w, r, ErrBadRequest)
            return
    }
    let path = if (treeGet(tree, "path").isSome()) {
        treeString(treeGet(tree, "path").getOrThrow())
    } else {
        ""
    }
    let payload = if (treeGet(tree, "payload").isSome()) {
        treeString(treeGet(tree, "payload").getOrThrow())
    } else {
        ""
    }

    let force = r.Query().Get("force") == "true"
    var cfgOpt: Option<config.Config> = None
    var cfgErr: Option<String> = None

    if (payload != "") {
        let (c, e) = executor.ParseWithBytes(payload.toArray())
        if (e.isSome()) {
            cfgErr = Some(e.getOrThrow().message)
        } else {
            cfgOpt = c
        }
    } else {
        var p = path
        if (p == "") { // default path unneeded any safe check
            p = constant.Path.Config()
        } else {
            if (!p.startsWith("/")) {
                w.WriteHeader(400)
                renderJSON(w, r, newError("path is not a absolute path"))
                return
            }
            if (!constant.Path.IsSafePath(p)) {
                w.WriteHeader(400)
                renderJSON(w, r, newError(constant.Path.ErrNotSafePath(p).toString()))
                return
            }
        }
        let (c, e) = executor.ParseWithPath(p)
        if (e.isSome()) {
            cfgErr = Some(e.getOrThrow().message)
        } else {
            cfgOpt = c
        }
    }

    if (cfgErr.isSome()) {
        w.WriteHeader(400)
        renderJSON(w, r, newError(cfgErr.getOrThrow()))
        return
    }
    executor.ApplyConfig(cfgOpt.getOrThrow(), force)
    renderNoContent(w, r)
}

// ===== POST /configs/geo =====

// updateGeoDatabases [-]：updater.UpdateGeoDatabases 未移植（无 HTTP 下载客户端）。
func updateGeoDatabases(w: ResponseWriter, r: Request): Unit {
    log.Errorln("[GEO] update GEO databases is not supported in this port [-]")
    w.WriteHeader(500)
    renderJSON(w, r, newError("update GEO databases is not supported in this port"))
}

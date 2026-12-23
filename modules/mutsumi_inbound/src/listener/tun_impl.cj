package mutsumi_inbound.listener

// TUN listener 集成（M2e）：FdTun + TcpRouteProxy/UdpRouteProxy →
// tunnel.HandleTCPConn / HandleUDPPacket，按 MiaoMeng 规则与代理路由。
// Linux 打开 /dev/net/tun；鸿蒙通过 StartTunWithFd(fd) 复用 VPN 扩展 fd。

import std.collection.ArrayList
import std.fs
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.dialer
import mutsumi_core.component.resolver
import mutsumi_core.component.tun
import mutsumi_contract.constant
import mutsumi_core.dns
import mutsumi_inbound.listener.config as LC
import mutsumi_log.log

// libc system()：auto-route 需要 iproute2（Cangjie 无 netlink 绑定）。
@C
foreign func system(cmd: CString): Int32

@C
foreign func free(p: CString): Unit

@C
foreign func getpid(): Int32

let autoRouteTableDefault: Int64 = 2022
let autoRoutePrefDefault: Int64 = 9000
let autoRouteMarkDefault: Int64 = 0x2024

var tunRouteApplied: Bool = false
var tunRouteTable: Int64 = 0
var tunRoutePref: Int64 = 0
var tunRouteDev: String = ""
var tunRouteMarkSet: Bool = false
var tunTeardownCmds: ArrayList<String> = ArrayList<String>()
var tunDnsBlacklist: Array<String> = []
var tunPolicy: Option<tun.TunPolicy> = None

// tunInjectedFd：StartTunWithFd 运行期注入的外部 fd（0 = 无）。
// G-2：注入值优先于配置里的 tun.file-descriptor，reload 不会把 VPN 扩展
// 重连锁定的 fd 覆盖掉；stopTunLocked 统一清零。
var tunInjectedFd: Int32 = 0

// ===== 平台隔离点（P1，gaps §3.1：沙箱内 shell 语义/iproute2 不可用）=====

// tunCmdRunner：auto-route/teardown/看门狗所用 shell 命令的执行缝。默认走
// libc system()（独立 Linux 行为不变）；宿主可注入"记录/拒绝"实现，注入后
// 本文件不再产生任何真实 shell 执行。
var tunCmdRunner: (String) -> Int32 = defaultTunCmdRunner

func defaultTunCmdRunner(cmd: String): Int32 {
    let c = unsafe { LibC.mallocCString(cmd) }
    let rc = unsafe { system(c) }
    unsafe { free(c) }
    return rc
}

// SetTunCmdRunner 注入 shell 命令执行实现（P1 平台隔离点）。
public func SetTunCmdRunner(runner: (String) -> Int32): Unit {
    tunCmdRunner = runner
}

// ResetTunCmdRunner 恢复默认 libc system() 执行。
public func ResetTunCmdRunner(): Unit {
    tunCmdRunner = defaultTunCmdRunner
}

// tunAutoSetupAllowed：auto-route（iprule/iproute 改动 + kill -0 看门狗）总闸。
// 默认 true 保持现行为；OHOS 由 VpnExtension 装路由 ⇒ 宿主装配前置 false，
// applyAutoRoute 直接跳过并说明原因，不再产生任何外部命令。
var tunAutoSetupAllowed = true

// SetTunAutoSetup 开/关 auto-route 外部改动面（false=安全降级，不崩不卡）。
public func SetTunAutoSetup(allowed: Bool): Unit {
    tunAutoSetupAllowed = allowed
}

// IsTunAutoSetupAllowed 当前 auto-route 总闸状态。
public func IsTunAutoSetupAllowed(): Bool {
    return tunAutoSetupAllowed
}

func runCmd(cmd: String): Int32 {
    return tunCmdRunner(cmd)
}

func safeToken(s: String, allowSlash: Bool): Bool {
    if (s.size == 0) { return false }
    for (b in s.toArray()) {
        let ok = (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) ||
            b == 95 || b == 45 || b == 46 || (allowSlash && b == 47)
        if (!ok) { return false }
    }
    return true
}

// listInterfaceNames：/sys/class/net 枚举（用于 device 自动算名）。
func listInterfaceNames(): ArrayList<String> {
    let out = ArrayList<String>()
    try {
        for (fi in fs.Directory.readFrom("/sys/class/net")) {
            out.add(fi.name)
        }
    } catch (e: Exception) {
        ()
    }
    return out
}

// resolveTunDevice：对照 sing_tun.New —— file-descriptor 优先；否则校验 device 名，
// 非法/为空时按上游 CalculateInterfaceName("Meta") 取最小未占用序号。
func resolveTunDevice(tunConf: LC.Tun): String {
    if (tunConf.FileDescriptor > 0) {
        let named = tunConf.Device
        return if (named.size > 0 && safeToken(named, false)) { named } else { "tun0" }
    }
    if (tunConf.Device.size > 0 && tun.CheckTunName(tunConf.Device, "linux")) {
        return tunConf.Device
    }
    return tun.CalculateInterfaceName(listInterfaceNames(), tun.DefaultInterfacePrefix)
}

func tunMtuOf(tunConf: LC.Tun): Int64 {
    return if (tunConf.MTU > 0) { Int64(tunConf.MTU) } else { tun.DefaultTunMTU }
}

// buildTunPolicy：LC.Tun → 纯策略（含 dns-mode 校验 7907040f、dns-hijack、端口/UID 过滤、
// auto-route 范围）。错误对照上游构造失败。
func buildTunPolicy(tunConf: LC.Tun): (Option<tun.TunPolicy>, Option<String>) {
    let o = tun.TunPolicyOptions()
    o.DNSMode = tunConf.DNSMode
    for (d in tunConf.DNSHijack) {
        o.DNSHijack.add(d)
    }
    for (a in tunConf.Inet4Address) {
        o.Inet4Address.add(a)
    }
    for (a in tunConf.Inet6Address) {
        o.Inet6Address.add(a)
    }
    for (v in tunConf.ExcludeUID) {
        o.ExcludeUID.add(Int64(v))
    }
    for (v in tunConf.ExcludeUIDRange) {
        o.ExcludeUIDRange.add(v)
    }
    for (v in tunConf.IncludeUID) {
        o.IncludeUID.add(Int64(v))
    }
    for (v in tunConf.IncludeUIDRange) {
        o.IncludeUIDRange.add(v)
    }
    for (v in tunConf.ExcludeSrcPort) {
        o.ExcludeSrcPort.add(Int64(v))
    }
    for (v in tunConf.ExcludeSrcPortRange) {
        o.ExcludeSrcPortRange.add(v)
    }
    for (v in tunConf.ExcludeDstPort) {
        o.ExcludeDstPort.add(Int64(v))
    }
    for (v in tunConf.ExcludeDstPortRange) {
        o.ExcludeDstPortRange.add(v)
    }
    for (v in tunConf.IncludeInterface) {
        o.IncludeInterface.add(v)
    }
    for (v in tunConf.ExcludeInterface) {
        o.ExcludeInterface.add(v)
    }
    o.DisableICMPForwarding = tunConf.DisableICMPForwarding
    o.UDPTimeout = tunConf.UDPTimeout
    o.ICMPTimeout = tunConf.ICMPTimeout
    o.AutoRoute = tunConf.AutoRoute
    o.StrictRoute = tunConf.StrictRoute
    for (v in tunConf.RouteAddress) {
        o.RouteAddress.add(v)
    }
    for (v in tunConf.RouteExcludeAddress) {
        o.RouteExcludeAddress.add(v)
    }
    for (v in tunConf.Inet4RouteAddress) {
        o.Inet4RouteAddress.add(v)
    }
    for (v in tunConf.Inet6RouteAddress) {
        o.Inet6RouteAddress.add(v)
    }
    for (v in tunConf.Inet4RouteExcludeAddress) {
        o.Inet4RouteExcludeAddress.add(v)
    }
    for (v in tunConf.Inet6RouteExcludeAddress) {
        o.Inet6RouteExcludeAddress.add(v)
    }
    let (p, err) = tun.BuildTunPolicy(o)
    if (let Some(e) <- err) {
        return (None, Some(e))
    }
    if (let Some(pp) <- p) {
        if (pp.DnsModeIgnored) {
            log.Warnln("[TUN] ignored invalid dns-mode: ${tunConf.DNSMode}")
        }
        if (tunConf.DNSMode == tun.DnsModeNative) {
            log.Warnln("[TUN] dns-mode=native: system DNS is left untouched; " +
                "in-tunnel dns-hijack still applies")
        }
        if (!pp.DisableIcmpForwarding) {
            log.Warnln("[TUN] ICMP forwarding is answered locally by the Cangjie stack " +
                "(equivalent to disable-icmp-forwarding: true)")
        }
        if (tunConf.EndpointIndependentNat) {
            log.Warnln("[TUN] endpoint-independent-nat is not implemented (no user-space NAT)")
        }
        if (tunConf.Stack != constant.TUNStack.TunGvisor) {
            log.Warnln("[TUN] stack=${tunConf.Stack.toString()} is not implemented; the system TUN " +
                "path is used")
        }
        if (tunConf.GSO || tunConf.GSOMaxSize > 0) {
            log.Warnln("[TUN] gso/gso-max-size are not implemented")
        }
        if (tunConf.CongestionController.size > 0) {
            log.Warnln("[TUN] congestion-controller is not implemented")
        }
        if (tunConf.LoopbackAddress.size > 0) {
            log.Warnln("[TUN] loopback-address requires the gvisor stack / auto-redirect and is ignored")
        }
        if (tunConf.RouteAddressSet.size > 0 || tunConf.RouteExcludeAddressSet.size > 0) {
            log.Warnln("[TUN] route-address-set/route-exclude-address-set require auto-redirect " +
                "(nftables) and are ignored")
        }
        if (tunConf.IncludePackage.size > 0 || tunConf.ExcludePackage.size > 0 ||
            tunConf.IncludeAndroidUser.size > 0) {
            log.Warnln("[TUN] package/android-user filters require the Android package manager " +
                "and are ignored")
        }
        if (tunConf.IncludeMACAddress.size > 0 || tunConf.ExcludeMACAddress.size > 0) {
            log.Warnln("[TUN] mac-address filters are not implemented")
        }
    }
    return (p, None)
}

func applyAutoRoute(tunConf: LC.Tun, dev: String, policy: Option<tun.TunPolicy>): Unit {
    // P1 总闸：受限宿主（OHOS/无 CAP_NET_ADMIN）直接跳过，路由由 VpnExtension 装。
    if (!tunAutoSetupAllowed) {
        log.Warnln("[TUN] auto-route skipped: iproute2 mutations are disabled by the host (P1 platform isolation)")
        return
    }
    var tableIdx = tunConf.IPRoute2TableIndex
    if (tableIdx <= 0) { tableIdx = autoRouteTableDefault }
    var pref = tunConf.IPRoute2RuleIndex
    if (pref <= 0) { pref = autoRoutePrefDefault }
    var mark = Int64(tunConf.AutoRedirectOutputMark)
    if (mark <= 0) { mark = autoRouteMarkDefault }
    if (!safeToken(dev, false)) {
        log.Errorln("[TUN] auto-route: invalid device name ${dev}")
        return
    }
    let o = tun.RouteCmdOptions()
    o.Table = tableIdx
    o.BasePref = pref
    o.Mark = mark
    o.Device = dev
    o.Mtu = tunMtuOf(tunConf)
    for (a in tunConf.Inet4Address) {
        o.Addr4.add(a)
    }
    for (a in tunConf.Inet6Address) {
        o.Addr6.add(a)
    }
    o.HasV4 = tunConf.Inet4Address.size > 0
    o.HasV6 = tunConf.Inet6Address.size > 0
    o.Policy = policy
    let plan = tun.PlanAutoRoute(o)
    if (let Some(e) <- plan.Err) {
        log.Errorln("[TUN] auto-route plan failed: ${e}")
        return
    }
    var failed: Option<String> = None
    for (cmd in plan.Setup) {
        let rc = runCmd(cmd)
        // 预清理命令允许失败（2>/dev/null 已抑制输出）。
        if (rc != 0 && !cmd.contains(" rule del ") && !cmd.contains(" route del ")) {
            failed = Some("${cmd} -> ${rc}")
            break
        }
    }
    if (let Some(f) <- failed) {
        log.Errorln("[TUN] auto-route setup failed at: ${f}")
        for (cmd in plan.Teardown) {
            let _ = runCmd(cmd)
        }
        return
    }
    if (dialer.DefaultRoutingMark.load() == 0) {
        dialer.DefaultRoutingMark.store(Int32(mark))
        tunRouteMarkSet = true
    }
    // 看门狗：即使进程被 kill -9，也在进程退出后清理策略路由，避免断网。
    let pid = Int64(unsafe { getpid() })
    let cleanup = joinCmds(plan.Teardown)
    let _ = runCmd("( while kill -0 ${pid} 2>/dev/null; do sleep 2; done; ${cleanup} ) " +
        ">/dev/null 2>&1 &")
    tunRouteApplied = true
    tunRouteTable = tableIdx
    tunRoutePref = pref
    tunRouteDev = dev
    tunTeardownCmds = plan.Teardown
    log.Infoln("[TUN] auto-route: ${dev}, table ${tableIdx}, mark ${mark}, " +
        "${plan.RuleCmds.size} rules, ${plan.RouteCmds.size} routes")
}

func joinCmds(cmds: ArrayList<String>): String {
    var s = ""
    for (c in cmds) {
        if (s.size > 0) {
            s = s + "; "
        }
        s = s + c
    }
    return s
}

func cleanupAutoRoute(): Unit {
    if (!tunRouteApplied) {
        return
    }
    if (tunTeardownCmds.size > 0) {
        for (cmd in tunTeardownCmds) {
            let _ = runCmd(cmd)
        }
        tunTeardownCmds = ArrayList<String>()
    } else {
        // 无 plan 时的兜底：同一 pref 可能有多条规则，循环抽干后再删表内路由。
        let _ = runCmd("while ip rule del pref ${tunRoutePref} 2>/dev/null; do :; done")
        let _ = runCmd("while ip -6 rule del pref ${tunRoutePref} 2>/dev/null; do :; done")
        let _ = runCmd("ip route del default dev ${tunRouteDev} table ${tunRouteTable} 2>/dev/null")
    }
    if (tunRouteMarkSet) {
        dialer.DefaultRoutingMark.store(0)
        tunRouteMarkSet = false
    }
    tunRouteApplied = false
    tunRouteDev = ""
    log.Infoln("[TUN] auto-route cleaned")
}

func logAutoRedirectUnsupported(tunConf: LC.Tun): Unit {
    if (tunConf.AutoRedirect) {
        log.Warnln("[TUN] auto-redirect (nftables/tproxy) is not implemented; " +
            "only auto-route is applied")
    }
}

var tunMux = Mutex()
var tunEngine: Option<tun.TunEngine> = None
var tunTcp: Option<tun.TcpRouteProxy> = None
var tunUdp: Option<tun.UdpRouteProxy> = None
var tunIo: Option<tun.TunIO> = None

func nowMsL(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

class TunUdpPacket <: constant.UDPPacket {
    private let payload: Array<Byte>
    private let send: (Array<Byte>) -> Unit

    init(payload: Array<Byte>, send: (Array<Byte>) -> Unit) {
        this.payload = payload
        this.send = send
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    public func Drop(): Unit {
    }

    public func LocalAddr(): net.Addr {
        return net.NewCustomAddr("tun", "tun", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("0.0.0.0:0")))
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        let _ = addr
        this.send(b)
        return (b.size, None)
    }
}

func tcpMetadata(srcIP: Array<Byte>, srcPort: Int64, dstIP: Array<Byte>, dstPort: Int64): constant.Metadata {
    let md = constant.Metadata()
    md.NetWork = constant.NetWork.TCP
    md.Type = constant.Type.TUN
    if (let Some(a) <- netip.AddrFromSlice(srcIP)) {
        md.SrcIP = a
        md.InIP = a
    }
    if (let Some(a) <- netip.AddrFromSlice(dstIP)) {
        md.DstIP = a
    }
    md.SrcPort = UInt16(srcPort)
    md.DstPort = UInt16(dstPort)
    md.InName = "TUN"
    return md
}

func udpMetadata(srcIP: Array<Byte>, srcPort: Int64, dstIP: Array<Byte>, dstPort: Int64): constant.Metadata {
    let md = tcpMetadata(srcIP, srcPort, dstIP, dstPort)
    md.NetWork = constant.NetWork.UDP
    return md
}

func serveTunDnsTcp(conn: net.Conn): Unit {
    try {
        while (true) {
            let lb = Array<Byte>(2, repeat: 0)
            let (_, le) = io.ReadFull(conn, lb, 0, 2)
            if (le.isSome()) { return }
            let n = (Int64(lb[0]) << 8) | Int64(lb[1])
            if (n <= 0 || n > 65535) { return }
            let body = Array<Byte>(n, repeat: 0)
            let (_, be) = io.ReadFull(conn, body, 0, n)
            if (be.isSome()) { return }
            match (dns.ServeTunDNS(body)) {
                case Some(resp) =>
                    let out = Array<Byte>(resp.size + 2, repeat: 0)
                    out[0] = UInt8((resp.size >> 8) & 0xff)
                    out[1] = UInt8(resp.size & 0xff)
                    for (i in 0..resp.size) { out[2 + i] = resp[i] }
                    let (_, we) = conn.Write(out, 0, out.size)
                    if (we.isSome()) { return }
                case None =>
                    return
            }
        }
    } finally {
        conn.Close()
    }
}

func isTunDnsAddr(dip: Array<Byte>): Bool {
    if (dip.size != 4) { return false }
    // OHOS VPN 扩展固定 DNS 172.19.0.2；同时兼容 Linux tun 默认 198.18.0.1/30。
    if (dip[0] == 172 && dip[1] == 19 && dip[2] == 0 && (dip[3] == 1 || dip[3] == 2)) {
        return true
    }
    if (dip[0] == 198 && dip[1] == 18 && dip[2] == 0 && (dip[3] == 1 || dip[3] == 2)) {
        return true
    }
    return false
}

// MatchTunDns：策略里的 dns-hijack 命中即劫持；legacyDns 额外兜底隧道自身 DNS 地址
// （鸿蒙 VPN 扩展固定 172.19.0.2、Linux 默认 198.18.0.1/30），仅在没有策略或
// 外部 fd 路径上使用，避免配置 dns-hijack 被清空时设备侧彻底无应答。
public func MatchTunDns(policy: Option<tun.TunPolicy>, legacyDns: Bool, dip: Array<Byte>,
    dp: Int64): Bool {
    if (let Some(p) <- policy) {
        if (p.MatchDnsBytes(dip, dp)) {
            return true
        }
    }
    return legacyDns && dp == 53 && isTunDnsAddr(dip)
}

func startEngine(io: tun.TunIO, tunnel: constant.Tunnel, policy: Option<tun.TunPolicy>,
    legacyDns: Bool): Option<Exception> {
    let writer: tun.TunPacketWriter = { pkt: Array<Byte> =>
        let _ = io.Write(pkt, 0, pkt.size)
    }
    let tcpHandler: tun.TunTcpRouteHandler = { conn: net.Conn, sip: Array<Byte>, sp: Int64,
        dip: Array<Byte>, dp: Int64 =>
        if (let Some(p) <- policy) {
            if (p.IsPortExcluded(sp, dp)) {
                conn.Close()
                return
            }
        }
        if (MatchTunDns(policy, legacyDns, dip, dp)) {
            serveTunDnsTcp(conn)
            return
        }
        let md = tcpMetadata(sip, sp, dip, dp)
        tunnel.HandleTCPConn(conn, md)
    }
    let udpHandler: tun.TunUdpRouteHandler = { payload: Array<Byte>, sip: Array<Byte>, sp: Int64,
        dip: Array<Byte>, dp: Int64, send: (Array<Byte>) -> Unit =>
        if (let Some(p) <- policy) {
            if (p.IsPortExcluded(sp, dp)) {
                return
            }
        }
        if (MatchTunDns(policy, legacyDns, dip, dp)) {
            match (dns.ServeTunDNS(payload)) {
                case Some(resp) => send(resp)
                case None => ()
            }
            return
        }
        let pkt = TunUdpPacket(payload, send)
        let md = udpMetadata(sip, sp, dip, dp)
        tunnel.HandleUDPPacket(pkt, md)
    }
    let tcpP = tun.TcpRouteProxy(tcpHandler, writer)
    let udpTimeout = if (let Some(p) <- policy) { p.UdpTimeoutMs } else { tun.DefaultUdpTimeoutSec * 1000 }
    let udpP = tun.UdpRouteProxy(udpHandler, writer)
    let eng = tun.TunEngine(io, { u: tun.UdpDatagram =>
        let _ = u
        None
    }, tcpRoute: Some(tcpP), udpRoute: Some(udpP))
    eng.Start()
    tunMux.lock()
    tunEngine = Some(eng)
    tunTcp = Some(tcpP)
    tunUdp = Some(udpP)
    tunIo = Some(io)
    tunPolicy = policy
    tunMux.unlock()
    return None
}

// StartTunWithFd：复用外部 TUN fd（鸿蒙 VPN 扩展 / 外部测试）。
// 批 149：fd 路径同样吃配置里的 tun 语义（dns-hijack、端口/UID 过滤、udp-timeout），
// 并保留 legacy DNS 兜底，避免设备侧因配置缺项而无应答。
// G-2：注入后记入 tunInjectedFd，后续 reload（ReCreateTun）以注入值优先。
public func StartTunWithFd(fd: Int32, tunnel: constant.Tunnel): Option<Exception> {
    stopTunLocked()
    let (policy, perr) = buildTunPolicy(GetTunConf())
    if (let Some(e) <- perr) {
        log.Warnln("[TUN] fd path: invalid tun option: ${e} (legacy DNS fallback only)")
    }
    let io = tun.FdTun(fd, owns: false)
    let err = startEngine(io, tunnel, policy, true)
    if (err.isSome()) {
        io.Close()
        return err
    }
    tunInjectedFd = fd
    if (let Some(p) <- policy) {
        let conf = GetTunConf()
        log.Infoln("[TUN] " + tun.TunAddrStr("fd${fd}", p.Inet4, p.Inet6, tunMtuOf(conf),
            p.AutoRoute, conf.AutoRedirect, conf.Stack.toString(), conf.DNSMode))
    }
    log.Infoln("[TUN] listener started on fd ${fd}")
    return None
}

// recreateTunImpl：ReCreateTun 实现（Linux /dev/net/tun）。
// G-2：两条 fd 路径统一在此裁决——运行期注入的 fd（StartTunWithFd）优先于
// 配置里的 tun.file-descriptor，reload 不再悄悄覆盖 VPN 扩展正在用的 fd。
func recreateTunImpl(tunConf: LC.Tun, tunnel: constant.Tunnel): Unit {
    let injected = tunInjectedFd
    stopTun()
    if (!tunConf.Enable) {
        return
    }
    let (policy, perr) = buildTunPolicy(tunConf)
    if (let Some(e) <- perr) {
        log.Errorln("[TUN] invalid option: ${e}")
        return
    }
    var device = tunConf.Device
    let fdPath = if (injected > 0) { injected } else { Int32(tunConf.FileDescriptor) }
    if (injected > 0 && tunConf.FileDescriptor > 0 && injected != Int32(tunConf.FileDescriptor)) {
        log.Warnln("[TUN] tun.file-descriptor=${tunConf.FileDescriptor} ignored: " +
            "runtime-injected fd ${injected} takes precedence (G-2)")
    }
    if (fdPath > 0) {
        // 外部已建立的 TUN（上游 getTunnelName 语义由调用方给名）。
        if (device.size == 0) {
            device = "fd${fdPath}"
        }
        let ioFd = tun.FdTun(fdPath, owns: false)
        let ferr = startEngine(ioFd, tunnel, policy, policy.isNone())
        if (ferr.isSome()) {
            log.Errorln("[TUN] start by fd ${fdPath} failed: ${ferr.getOrThrow().message}")
            ioFd.Close()
            return
        }
        if (injected > 0) {
            // stopTun 已清零注入记账；本轮回建仍用同一注入 fd，恢复记录。
            tunInjectedFd = injected
        }
        if (let Some(pp) <- policy) {
            log.Infoln("[TUN] ${tun.TunAddrStr("${device}(fd=${fdPath})", pp.Inet4, pp.Inet6, tunMtuOf(tunConf), tunConf.AutoRoute, tunConf.AutoRedirect, tunConf.Stack.toString(), tunConf.DNSMode)}")
        }
        log.Infoln("[TUN] listener started on fd ${fdPath}")
        return
    }
    device = resolveTunDevice(tunConf)
    let io = try {
        tun.FdTun(deviceName: device)
    } catch (e: Exception) {
        log.Errorln("[TUN] open ${device} failed: ${e.message}")
        return
    }
    let err = startEngine(io, tunnel, policy, policy.isNone())
    if (err.isSome()) {
        log.Errorln("[TUN] start failed: ${err.getOrThrow().message}")
        io.Close()
        return
    }
    if (tunConf.AutoRoute) {
        applyAutoRoute(tunConf, device, policy)
        logAutoRedirectUnsupported(tunConf)
    }
    if (let Some(p) <- policy) {
        let ips = tun.DnsServerIps(p.Inet4, p.Inet6).toArray()
        if (ips.size > 0) {
            resolver.AddSystemDnsBlacklist(ips)
            tunDnsBlacklist = ips
        }
        log.Infoln("[TUN] ${tun.TunAddrStr(device, p.Inet4, p.Inet6, tunMtuOf(tunConf), tunConf.AutoRoute, tunConf.AutoRedirect, tunConf.Stack.toString(), tunConf.DNSMode)}")
    }
    log.Infoln("[TUN] listener started at ${device}")
}

func stopTunLocked(): Unit {
    cleanupAutoRoute()
    if (tunDnsBlacklist.size > 0) {
        resolver.RemoveSystemDnsBlacklist(tunDnsBlacklist)
        tunDnsBlacklist = []
    }
    tunInjectedFd = 0
    tunMux.lock()
    let eng = tunEngine
    let tcpP = tunTcp
    let udpP = tunUdp
    let io = tunIo
    tunEngine = None
    tunTcp = None
    tunUdp = None
    tunIo = None
    tunPolicy = None
    tunMux.unlock()
    if (let Some(e) <- eng) {
        e.Stop()
    }
    if (let Some(p) <- tcpP) {
        p.Close()
    }
    if (let Some(p) <- udpP) {
        p.Close()
    }
    if (let Some(x) <- io) {
        x.Close()
    }
}

func stopTun(): Unit {
    stopTunLocked()
}

// StopTun：StartTunWithFd 的配对停止（gaps G-1）。停引擎、清注入记账，
// 不动路由/DNS 之外的监听器（区别于 cleanupTunImpl 经由 listener.Cleanup 的路径）；
// 外部 fd 本身绝不关闭（owns=false + FdTun 唤醒管道，见 component/tun/io.cj）。
public func StopTun(): Unit {
    stopTunLocked()
}

// StopTunAndWait：停止并**证明**读纤程已退出（TunEngine.Exited），返回是否在
// 超时内干净退出。adapter 的 stop() 据此可摘掉 Unverified 标签；返回 false 时
// 外部 fd 依然未被触碰，宿主可自行决定是否继续等待。
public func StopTunAndWait(timeoutMs: Int64): Bool {
    tunMux.lock()
    let eng = tunEngine
    tunMux.unlock()
    StopTun()
    if (let Some(e) <- eng) {
        var waited: Int64 = 0
        while (waited < timeoutMs) {
            if (e.Exited()) {
                return true
            }
            sleep(Duration.millisecond * 5)
            waited = waited + 5
        }
        return e.Exited()
    }
    return true
}

// TunActive：当前是否有 TUN 引擎在跑（宿主生命周期收敛检查用）。
public func TunActive(): Bool {
    tunMux.lock()
    let a = tunEngine.isSome()
    tunMux.unlock()
    return a
}

// InjectedTunFd：当前运行期注入的外部 fd（0 = 无）。宿主核对换代是否生效。
public func InjectedTunFd(): Int32 {
    return tunInjectedFd
}

func cleanupTunImpl(): Unit {
    stopTun()
}
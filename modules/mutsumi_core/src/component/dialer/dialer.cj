package mutsumi_core.component.dialer

// 对照 mihomo component/dialer/dialer.go（+ bind_linux.go/control.go/mark_linux.go/
// reuse.go/tfo.go 的平台相关语义在 dialTCP/dialUDP/ListenPacket/Listen 内实现）。
//
// 与 Go 版差异（std.net 能力边界，netprobe 实测 2026-12-01）：
//   - TFO：std.net connect 无 early data，opt.tfo 保留但 no-op。
//   - MPTCP：Linux 需 IPPROTO_MPTCP(262) 创建 socket，std.net 无 protocol
//     参数注入点 → MultipathTCPAvailable=false 恒短路降级（批 42 破案：
//     setsockopt(TCP_MULTIPATH_TCP) 不存在于 Linux，29 实为 TCP_REPAIR_WINDOW）。
//   - UDP 接口绑定：std.net UdpSocket 无 bindToDevice（仅 TCP 有），
//     dialUDP 记 Warnln 后继续（可用性优先）。
//   - fallbackBind：依赖 iface 包（未移植），暂不支持。
//   - DefaultSocketHook（CMFA 专用）暂不移植；ICMPControl 依赖 syscall.RawConn 暂不移植。
//   - connect 无法被 ctx 中途取消（std.net connect 阻塞至超时/完成），仅支持
//     「拨号前 ctx 已取消/超时 → 立即失败」与「ctx deadline → connect timeout」。
//   - SO_MARK 经 setSocketOptionIntNative(SOL_SOCKET=1, SO_MARK=36) 设置，需 CAP_NET_ADMIN。

import std.collection.ArrayList
import std.convert.*
import std.net.{TcpSocket, TcpServerSocket, UdpSocket, IPSocketAddress, IPAddress, SocketKeepAliveConfig}
import std.sync.{AtomicBool, MultiConditionMonitor, ConditionID}
import std.time.DateTime
import mutsumi_base.common.context.{Context, CanceledError}
import mutsumi_base.common.net.{Conn, PacketConn, Listener, UDPAddr, SplitHostPort, JoinHostPort, SysTCPConn, SysUDPConn, SysPacketConn, SysListener}
import mutsumi_base.common.netip
import mutsumi_core.component.resolver
import mutsumi_core.component.mptcp
import mutsumi_log.log.{Warnln}

// DefaultTCPTimeout / DefaultUDPTimeout 的定义已归位 mutsumi_contract.constant（#123 接缝边 4）：
// 原先 constant/adapters.cj 反向 import 本包只为取这两个值，是模块图里唯一一处契约→数据面。

let DualStackFallbackTimeoutMs: Int64 = 300

let SOL_SOCKET: Int32 = 1
let SO_MARK: Int32 = 36

let tcpConcurrent: AtomicBool = AtomicBool(false)

public func SetTcpConcurrent(concurrent: Bool): Unit {
    tcpConcurrent.store(concurrent)
}

public func GetTcpConcurrent(): Bool {
    return tcpConcurrent.load()
}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// ---------------------------------------------------------------------------
// 地址解析
// ---------------------------------------------------------------------------

func parsePort(port: String): Option<UInt16> {
    match (Int64.tryParse(port)) {
        case Some(p) =>
            if (p >= 0 && p <= 65535) {
                return Some(UInt16(p))
            }
            return None
        case None =>
            return None
    }
}

// parseAddr：地址 → (IP 列表, 端口)。对照 Go dialer.parseAddr
func parseAddr(ctx: Context, network: String, address: String, preferResolver: Option<resolver.Resolver>): (Array<netip.Addr>, String, Option<Exception>) {
    var host = ""
    var portStr = ""
    try {
        let hp = SplitHostPort(address)
        host = hp.Host
        portStr = hp.Port
    } catch (e: Exception) {
        return (Array<netip.Addr>(), "", Some(e))
    }

    var pr = preferResolver
    if (pr.isNone()) {
        pr = resolver.ProxyServerHostResolver
    }

    var ips: Array<netip.Addr> = Array<netip.Addr>()
    var err: Option<Exception> = None
    if (network == "tcp4" || network == "udp4") {
        (ips, err) = resolver.LookupIPv4WithResolver(ctx, host, pr)
    } else if (network == "tcp6" || network == "udp6") {
        (ips, err) = resolver.LookupIPv6WithResolver(ctx, host, pr)
    } else {
        (ips, err) = resolver.LookupIPWithResolver(ctx, host, pr)
    }
    if (err.isSome()) {
        return (Array<netip.Addr>(), "-1", Some(Exception("dns resolve failed: ${err.getOrThrow().message}")))
    }
    // 4in6 统一 Unmap（对照 Go `if ip.Is4In6() { ips[i] = ip.Unmap() }`）
    for (i in 0..ips.size) {
        if (ips[i].Is4In6()) {
            ips[i] = ips[i].Unmap()
        }
    }
    return (ips, portStr, None)
}

func listenAddressIsLoopback(address: String): Bool {
    var host = address
    try {
        let hp = SplitHostPort(address)
        host = hp.Host
    } catch (e: Exception) {
        host = address
    }
    match (netip.ParseAddr(host)) {
        case Some(ip) =>
            return ip.Unmap().IsLoopback()
        case None =>
            return false
    }
}

// ---------------------------------------------------------------------------
// 单目的地拨号（对照 Go dialer.dialContext + dialer.go 平台 bind/mark）
// ---------------------------------------------------------------------------

// ctx deadline → connect 超时
func connectTimeoutFromCtx(ctx: Context): Option<Duration> {
    match (ctx.Deadline()) {
        case Some(d) =>
            let remain = d.toMilliseconds() - nowMs()
            if (remain <= 0) {
                return Some(Duration.millisecond)
            }
            return Some(Duration.millisecond * remain)
        case None =>
            return None
    }
}

// 接口名解析：显式选项 > DefaultInterface > DefaultInterfaceFinder
func resolveInterfaceName(explicit: String, destination: netip.Addr): String {
    var name = explicit
    if (name == "") {
        name = DefaultInterface.Load()
    }
    if (name == "") {
        match (DefaultInterfaceFinder.Load()) {
            case Some(f) =>
                name = f.FindInterfaceName(destination)
            case None =>
                ()
        }
    }
    return name
}

func dialTCP(ctx: Context, network: String, destination: netip.Addr, port: String, opt: DialerOption): (Option<Conn>, Option<Exception>) {
    let portV = match (parsePort(port)) {
        case Some(p) =>
            p
        case None =>
            return (None, Some(Exception("dial tcp: invalid port ${port}")))
    }
    let remote = IPSocketAddress(IPAddress.parse(destination.toString()), portV)
    let sock = TcpSocket(remote) // 惰性：connect 前可设 bindToDevice/sockopt
    // TCP keepalive（对照 Go net.Dialer 默认 keepalive / mihomo keepalive.SetNetDialer）
    sock.keepAlive = SocketKeepAliveConfig(idle: Duration.second * 15, interval: Duration.second * 15, count: 9)
    // MPTCP（对照 mptcp.SetNetDialer(dialer, opt.mpTcp)）：Linux 需
    // IPPROTO_MPTCP(262) 创建 socket，std.net 无 protocol 参数 →
    // MultipathTCPAvailable=false 恒短路降级普通 TCP（批 42 破案，详见
    // component/mptcp 头注释）
    if (opt.mpTcp && mptcp.MultipathTCPAvailable) {
        // 占位：未来 FFI socket(2) IPPROTO_MPTCP 路径在此接入
        ()
    }
    // 接口绑定（bind_linux.go bindControl：非全局单播地址跳过）
    let ifaceName = resolveInterfaceName(opt.interfaceName, destination)
    if (ifaceName != "" && destination.Unmap().IsGlobalUnicast()) {
        sock.bindToDevice = ifaceName
    }
    // mark（mark_linux.go bindMarkToControl：非全局单播地址跳过；需 CAP_NET_ADMIN）
    var mark = opt.routingMark
    if (mark == 0) {
        mark = DefaultRoutingMark.load()
    }
    if (mark != 0 && destination.Unmap().IsGlobalUnicast()) {
        try {
            sock.setSocketOptionIntNative(SOL_SOCKET, SO_MARK, IntNative(mark))
        } catch (e: Exception) {
            sock.close()
            return (None, Some(e))
        }
    }
    // connect：ctx deadline → connect timeout
    let timeout = connectTimeoutFromCtx(ctx)
    try {
        match (timeout) {
            case Some(t) =>
                sock.connect(timeout: Some(t))
            case None =>
                sock.connect()
        }
    } catch (e: Exception) {
        sock.close()
        return (None, Some(e))
    }
    return (Some(SysTCPConn(sock)), None)
}

func dialUDP(ctx: Context, network: String, destination: netip.Addr, port: String, opt: DialerOption): (Option<Conn>, Option<Exception>) {
    let portV = match (parsePort(port)) {
        case Some(p) =>
            p
        case None =>
            return (None, Some(Exception("dial udp: invalid port ${port}")))
    }
    let remote = IPSocketAddress(IPAddress.parse(destination.toString()), portV)
    // 接口绑定：UdpSocket 无 bindToDevice（netprobe 实测仅 TCP 有）→
    // fallbackBind（bind.go fallbackBindIfaceToDialer）绑定接口 IP
    let ifaceName = resolveInterfaceName(opt.interfaceName, destination)
    var localIP = IPAddress.parse(if (destination.Is4()) { "0.0.0.0" } else { "::" })
    if (ifaceName != "") {
        let (prefixOpt, berr) = LookupLocalPrefixFromIfaceName(ifaceName, network, destination)
        if (berr.isSome()) {
            return (None, Some(Exception("dial udp: bind interface ${ifaceName}: ${berr.getOrThrow().message}")))
        }
        localIP = IPAddress.parse(prefixOpt.getOrThrow().addr.Unmap().toString())
    }
    let sock = UdpSocket(bindAt: IPSocketAddress(localIP, UInt16(0)))
    // mark（需 CAP_NET_ADMIN）
    var mark = opt.routingMark
    if (mark == 0) {
        mark = DefaultRoutingMark.load()
    }
    if (mark != 0) {
        try {
            sock.setSocketOptionIntNative(SOL_SOCKET, SO_MARK, IntNative(mark))
        } catch (e: Exception) {
            sock.close()
            return (None, Some(e))
        }
    }
    try {
        sock.bind()
        sock.connect(remote)
    } catch (e: Exception) {
        sock.close()
        return (None, Some(e))
    }
    return (Some(SysUDPConn(sock)), None)
}

// dialContext：单目的地拨号入口（对照 Go dialer.dialContext）
func dialContext(ctx: Context, network: String, destination: netip.Addr, port: String, opt: DialerOption): (Option<Conn>, Option<Exception>) {
    // ctx 已取消/超时 → 立即失败（对照 Go net.Dialer 的 upfront 检查）
    if (ctx.Done()) {
        return (None, ctx.Err() ?? CanceledError)
    }
    var dest = destination
    var p = port
    (dest, p) = resolver.LookupIP4P(dest, p)
    // 自定义 NetDialer 直通（对照 Go default 分支）
    match (opt.netDialer) {
        case Some(nd) =>
            return nd.DialContext(ctx, network, JoinHostPort(dest.toString(), p))
        case None =>
            ()
    }
    if (network.contains("tcp")) {
        return dialTCP(ctx, network, dest, p, opt)
    }
    return dialUDP(ctx, network, dest, p, opt)
}

// ---------------------------------------------------------------------------
// 多地址拨号策略（serial / parallel / dualStack）
// ---------------------------------------------------------------------------

func joinErrors(errs: ArrayList<Exception>): Exception {
    if (errs.size == 0) {
        return Exception("dial failed")
    }
    var sb = StringBuilder()
    var first = true
    for (e in errs) {
        if (!first) {
            sb.append("\n")
        }
        sb.append(e.message)
        first = false
    }
    return Exception(sb.toString())
}

// 并发拨号状态（spawn 闭包不能捕获 var，用类实例字段做跨线程容器）
class ParallelDialState {
    let mon: MultiConditionMonitor = MultiConditionMonitor()
    let cid: ConditionID
    let results: ArrayList<(Option<Conn>, Option<Exception>)> = ArrayList<(Option<Conn>, Option<Exception>)>()
    var returned: Bool = false
    var pending: Int64 = 0

    init() {
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }
}

// parallelDialContext：全部 IP 并发拨号，取首个成功（对照 Go parallelDialContext）
func parallelDialContext(ctx: Context, network: String, ips: Array<netip.Addr>, port: String, opt: DialerOption): (Option<Conn>, Option<Exception>) {
    if (ips.size == 0) {
        return (None, Some(ErrorNoIpAddress))
    }
    if (ips.size == 1) {
        return dialContext(ctx, network, ips[0], port, opt)
    }
    let st = ParallelDialState()
    st.pending = Int64(ips.size)
    for (ip in ips) {
        let target = ip
        spawn {
            let (conn, err) = dialContext(ctx, network, target, port, opt)
            st.mon.lock()
            if (st.returned) {
                st.mon.unlock()
                // 迟到成功自关（对照 Go returned channel 关闭分支）
                match (conn) {
                    case Some(c) =>
                        c.Close()
                    case None =>
                        ()
                }
            } else {
                st.results.add((conn, err))
                st.pending -= 1
                st.mon.notifyAll(st.cid)
                st.mon.unlock()
            }
        }
    }
    st.mon.lock()
    while (true) {
        // 扫描成功结果
        var i = 0
        while (i < st.results.size) {
            let (conn, err) = st.results[i]
            if (err.isNone()) {
                st.returned = true
                st.mon.unlock()
                return (conn, None)
            }
            i += 1
        }
        if (st.pending == 0) {
            st.mon.unlock()
            let errs = ArrayList<Exception>()
            for ((_, err) in st.results) {
                errs.add(err.getOrThrow())
            }
            return (None, Some(joinErrors(errs)))
        }
        st.mon.wait(st.cid)
    }
    return (None, None) // unreachable
}

// serialDialContext：逐 IP 串行拨号（对照 Go serialDialContext）
func serialDialContext(ctx: Context, network: String, ips: Array<netip.Addr>, port: String, opt: DialerOption): (Option<Conn>, Option<Exception>) {
    if (ips.size == 0) {
        return (None, Some(ErrorNoIpAddress))
    }
    let errs = ArrayList<Exception>()
    for (ip in ips) {
        let (conn, err) = dialContext(ctx, network, ip, port, opt)
        if (err.isNone()) {
            return (conn, None)
        }
        errs.add(err.getOrThrow())
    }
    return (None, Some(joinErrors(errs)))
}

// dualStack 状态
class DualStackState {
    let mon: MultiConditionMonitor = MultiConditionMonitor()
    let cid: ConditionID
    var finished: Int64 = 0
    var total: Int64 = 0
    var returned: Bool = false
    var primaryConn: Option<Conn> = None // 主栈成功，待返回
    var fallbackConn: Option<Conn> = None // 备栈成功
    let primaryErrs: ArrayList<Exception> = ArrayList<Exception>()
    let fallbackErrs: ArrayList<Exception> = ArrayList<Exception>()

    init() {
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }
}

// dualStackDialContext：v4/v6 双栈竞速，300ms 后允许备栈结果（对照 Go dualStackDialContext）
func dualStackDialContext(ctx: Context, dialFn: DialFunc, network: String, ips: Array<netip.Addr>, port: String, opt: DialerOption): (Option<Conn>, Option<Exception>) {
    // v4/v6 分组（对照 resolver.SortationAddr）
    let (ipv4s, ipv6s) = resolver.SortationAddr(ips)
    if (ipv4s.size == 0 && ipv6s.size == 0) {
        return (None, Some(ErrorNoIpAddress))
    }
    if (ipv4s.size == 0) {
        return dialFn(ctx, network, ipv6s, port, opt)
    }
    if (ipv6s.size == 0) {
        return dialFn(ctx, network, ipv4s, port, opt)
    }

    let st = DualStackState()
    st.total = 2
    let deadlinePort = port

    let racer = { ipsX: Array<netip.Addr>, isPrimary: Bool =>
        spawn {
            let (conn, err) = dialFn(ctx, network, ipsX, deadlinePort, opt)
            st.mon.lock()
            if (st.returned) {
                st.mon.unlock()
                match (conn) {
                    case Some(c) =>
                        c.Close()
                    case None =>
                        ()
                }
            } else {
                st.finished += 1
                if (err.isNone()) {
                    if (isPrimary) {
                        st.primaryConn = conn
                    } else {
                        st.fallbackConn = conn
                    }
                } else {
                    if (isPrimary) {
                        st.primaryErrs.add(Exception("connect failed: ${err.getOrThrow().message}"))
                    } else {
                        st.fallbackErrs.add(Exception("connect failed: ${err.getOrThrow().message}"))
                    }
                }
                st.mon.notifyAll(st.cid)
                st.mon.unlock()
            }
        }
    }

    racer(ipv4s, opt.prefer != 6)
    racer(ipv6s, opt.prefer != 4)

    var nextTickerMs = nowMs() + DualStackFallbackTimeoutMs
    st.mon.lock()
    while (true) {
        // 主栈成功：关备栈、返回主栈
        if (st.primaryConn.isSome()) {
            st.returned = true
            let pc = st.primaryConn
            let fc = st.fallbackConn
            st.mon.unlock()
            match (fc) {
                case Some(c) =>
                    spawn {
                        c.Close() // 新线程关闭，避免阻塞（对照 Go go func）
                    }
                case None =>
                    ()
            }
            return (pc, None)
        }
        // 全部结束：有备栈用备栈，否则聚合错误
        if (st.finished == st.total) {
            if (st.fallbackConn.isSome()) {
                st.returned = true
                let fc = st.fallbackConn
                st.mon.unlock()
                return (fc, None)
            }
            let errs = ArrayList<Exception>()
            for (e in st.primaryErrs) {
                errs.add(e)
            }
            for (e in st.fallbackErrs) {
                errs.add(e)
            }
            st.mon.unlock()
            return (None, Some(joinErrors(errs)))
        }
        // fallback ticker：到期且有备栈成功则返回备栈
        let now = nowMs()
        if (now >= nextTickerMs) {
            if (st.fallbackConn.isSome()) {
                st.returned = true
                let fc = st.fallbackConn
                st.mon.unlock()
                return (fc, None)
            }
            nextTickerMs = now + DualStackFallbackTimeoutMs
        }
        var waitMs = nextTickerMs - now
        if (waitMs < 1) {
            waitMs = 1
        }
        st.mon.wait(st.cid, timeout: Duration.millisecond * waitMs)
    }
    return (None, None) // unreachable
}

// 拨号策略函数类型（对照 Go dialFunc）
public type DialFunc = (Context, String, Array<netip.Addr>, String, DialerOption) -> (Option<Conn>, Option<Exception>)

// ---------------------------------------------------------------------------
// 公开入口
// ---------------------------------------------------------------------------

// DialContext：按 network 拨号（对照 Go dialer.DialContext）。
// network 支持 tcp/tcp4/tcp6/udp/udp4/udp6。
public func DialContext(ctx: Context, network: String, address: String, options: Array<DialOption>): (Option<Conn>, Option<Exception>) {
    let opt = applyOptions(options)

    var net = network
    if (opt.network == 4 || opt.network == 6) {
        if (net.contains("tcp")) {
            net = "tcp"
        } else {
            net = "udp"
        }
        net = "${net}${opt.network}"
    }

    let (ips, port, perr) = parseAddr(ctx, net, address, opt.resolver)
    if (perr.isSome()) {
        return (None, perr)
    }

    let concurrent = GetTcpConcurrent()
    if (net == "tcp4" || net == "tcp6" || net == "udp4" || net == "udp6") {
        if (concurrent) {
            return parallelDialContext(ctx, net, ips, port, opt)
        }
        return serialDialContext(ctx, net, ips, port, opt)
    }
    if (net == "tcp" || net == "udp") {
        if (concurrent) {
            if (opt.prefer != 4 && opt.prefer != 6) {
                return parallelDialContext(ctx, net, ips, port, opt)
            }
            return dualStackDialContext(ctx, parallelDialContext, net, ips, port, opt)
        }
        return dualStackDialContext(ctx, serialDialContext, net, ips, port, opt)
    }
    return (None, Some(ErrorInvalidedNetworkStack))
}

// 监听地址解析：host 可为空（按网络族选通配）、IP 字面量或主机名（走系统解析）
func resolveListenHost(host: String, network: String): (Option<IPAddress>, Option<Exception>) {
    var h = host
    if (h == "") {
        if (network.endsWith("6")) {
            h = "::"
        } else {
            h = "0.0.0.0"
        }
    }
    match (IPAddress.tryParse(h)) {
        case Some(ip) =>
            return (Some(ip), None)
        case None =>
            ()
    }
    // 主机名：系统解析
    try {
        let addrs = IPAddress.resolve(h)
        for (a in addrs) {
            if (network.endsWith("6") && a.isIPv6()) {
                return (Some(a), None)
            }
            if (!network.endsWith("6") && a.isIPv4()) {
                return (Some(a), None)
            }
        }
        for (a in addrs) {
            return (Some(a), None) // 族不匹配也兜底返回首个
        }
    } catch (e: Exception) {
        return (None, Some(e))
    }
    return (None, Some(Exception("invalid listen host ${host}")))
}

// ListenPacket：UDP 监听（对照 Go dialer.ListenPacket + listenConfig）
public func ListenPacket(ctx: Context, network: String, address: String, rAddrPort: netip.AddrPort, options: Array<DialOption>): (Option<PacketConn>, Option<Exception>) {
    let opt = applyOptions(options)

    var host = ""
    var portStr = ""
    if (address == "") {
        // Go net.ListenPacket 语义：空地址 = 全网卡 + 临时端口（":0"）
        portStr = "0"
    } else {
        try {
            let hp = SplitHostPort(address)
            host = hp.Host
            portStr = hp.Port
        } catch (e: Exception) {
            return (None, Some(e))
        }
    }
    let portV = match (parsePort(portStr)) {
        case Some(p) =>
            p
        case None =>
            return (None, Some(Exception("listen: invalid port ${portStr}")))
    }
    let (ipOpt, ipErr) = resolveListenHost(host, network)
    if (ipErr.isSome()) {
        return (None, ipErr)
    }

    // 接口绑定（对照 listenConfig；回环目标跳过）
    var ifaceName = resolveInterfaceName(opt.interfaceName, rAddrPort.addr.Unmap())
    if (rAddrPort.addr.Unmap().IsLoopback() || listenAddressIsLoopback(address)) {
        ifaceName = ""
    }
    // fallbackBind（bind.go fallbackBindIfaceToListenConfig + fallbackParseNetwork）：
    // UdpSocket 无 bindToDevice，接口绑定替换监听地址为接口 IP；
    // 族按解析出的监听地址选择（fallbackParseNetwork 语义）
    var bindIP = ipOpt.getOrThrow()
    if (ifaceName != "") {
        let pickNetwork = if (bindIP.isIPv6()) {
            "udp6"
        } else {
            "udp4"
        }
        let (prefixOpt, berr) = LookupLocalPrefixFromIfaceName(ifaceName, pickNetwork, netip.Addr())
        if (berr.isSome()) {
            return (None, Some(Exception("listen: bind interface ${ifaceName}: ${berr.getOrThrow().message}")))
        }
        bindIP = IPAddress.parse(prefixOpt.getOrThrow().addr.Unmap().toString())
    }
    // mark 默认值（对照 listenConfig）
    var mark = opt.routingMark
    if (mark == 0) {
        mark = DefaultRoutingMark.load()
    }

    let sock = UdpSocket(bindAt: IPSocketAddress(bindIP, portV))
    if (opt.addrReuse) {
        // 对照 reuse.go addrReuseToListenConfig → SO_REUSEADDR
        sock.reuseAddress = true
    }
    if (mark != 0) {
        try {
            sock.setSocketOptionIntNative(SOL_SOCKET, SO_MARK, IntNative(mark))
        } catch (e: Exception) {
            sock.close()
            return (None, Some(e))
        }
    }
    try {
        sock.bind()
    } catch (e: Exception) {
        sock.close()
        return (None, Some(e))
    }
    return (Some(SysPacketConn(sock)), None)
}

// Listen：TCP 监听（对照 Go dialer.Listen）
public func Listen(ctx: Context, network: String, address: String, options: Array<DialOption>): (Option<Listener>, Option<Exception>) {
    let opt = applyOptions(options)

    var host = ""
    var portStr = ""
    try {
        let hp = SplitHostPort(address)
        host = hp.Host
        portStr = hp.Port
    } catch (e: Exception) {
        return (None, Some(e))
    }
    let portV = match (parsePort(portStr)) {
        case Some(p) =>
            p
        case None =>
            return (None, Some(Exception("listen: invalid port ${portStr}")))
    }
    let (ipOpt, ipErr) = resolveListenHost(host, network)
    if (ipErr.isSome()) {
        return (None, ipErr)
    }

    // 接口绑定：回环地址跳过（对照 listenConfig）
    var ifaceName = resolveInterfaceName(opt.interfaceName, netip.Addr())
    if (listenAddressIsLoopback(address)) {
        ifaceName = ""
    }
    var mark = opt.routingMark
    if (mark == 0) {
        mark = DefaultRoutingMark.load()
    }

    let svr = TcpServerSocket(bindAt: IPSocketAddress(ipOpt.getOrThrow(), portV))
    if (opt.addrReuse) {
        svr.reuseAddress = true
    }
    // MPTCP（对照 mptcp.SetNetListenConfig(lc, open)）：同 dialTCP——
    // MultipathTCPAvailable=false 恒短路降级（批 42 破案）
    if (opt.mpTcp && mptcp.MultipathTCPAvailable) {
        // 占位：未来 FFI socket(2) IPPROTO_MPTCP 路径在此接入
        ()
    }
    if (ifaceName != "") {
        svr.bindToDevice = ifaceName
    }
    if (mark != 0) {
        try {
            svr.setSocketOptionIntNative(SOL_SOCKET, SO_MARK, IntNative(mark))
        } catch (e: Exception) {
            svr.close()
            return (None, Some(e))
        }
    }
    try {
        svr.bind()
    } catch (e: Exception) {
        svr.close()
        return (None, Some(e))
    }
    return (Some(SysListener(svr)), None)
}

// ParseNetwork：平台特化钩子（Linux 直通，对照 bind_linux.go ParseNetwork）
public func ParseNetwork(network: String, addr: netip.Addr): String {
    return network
}

// Dialer：携带固定选项的拨号器（对照 Go dialer.Dialer）
public class Dialer {
    public let Opt: DialerOption

    public init(opt: DialerOption) {
        this.Opt = opt
    }

    public func DialContext(ctx: Context, network: String, address: String): (Option<Conn>, Option<Exception>) {
        return DialContext(ctx, network, address, [WithOption(this.Opt)])
    }

    public func ListenPacket(ctx: Context, network: String, address: String, rAddrPort: netip.AddrPort): (Option<PacketConn>, Option<Exception>) {
        return ListenPacket(ctx, ParseNetwork(network, rAddrPort.addr), address, rAddrPort, [WithOption(this.Opt)])
    }
}

public func NewDialer(options: Array<DialOption>): Dialer {
    return Dialer(applyOptions(options))
}

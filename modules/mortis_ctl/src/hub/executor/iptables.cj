package mortis_ctl.hub.executor

// tproxy 的 netfilter 配置面，对齐上游 listener/tproxy/tproxy_iptables.go。
//
// 与上游的两处口径差异（都是有意为之，不是遗漏）：
// 1. 上游 cmd.ExecCmd 把整条命令交给 shell 解析；此处逐参数传给 execvp，
//    于是 inbound-interface / bypass 网段这些来自配置文件的串不会先进 shell 再进 iptables。
//    命令与参数序列与上游逐条同序，规则内容不变。
// 2. 上游 -m mark --mark 用 %#x（0x86e），此处用十进制（2158）；iptables 两者解析同值。

import std.process.*
import mutsumi_base.common.netip
import mutsumi_core.component.dialer
import mutsumi_log.log

let PROXY_FWMARK: String = "0x2d0"
let PROXY_ROUTE_TABLE: String = "0x2d0"
// 上游 dialer.DefaultRoutingMark.CompareAndSwap(0, 2158)：2158 == 0x86e
let ROUTING_MARK: Int32 = 2158

// ===== 平台隔离点（P1，gaps §3.1：无 root / 无 iproute2 / OHOS 沙箱）=====

// netfilterAllowed：iptables/ip/sysctl 全部对外命令的总闸。默认 true =
// 独立 Linux CLI 行为逐口不变；受限宿主在装配前置 false ⇒
// setTProxyIPTables 直接报"不支持"、cleanupTProxyIPTables 只复位进程内上下文。
var netfilterAllowed = true

// netCmdRunner：命令执行缝。默认逐 argv 交给 execvp（不经 shell，见文件头口径 1）；
// 宿主/测试可注入记录器或空实现——注入生效后本文件不再触碰任何真实进程执行。
var netCmdRunner: (Array<String>) -> (Bool, String) = defaultNetCmdRunner

func defaultNetCmdRunner(args: Array<String>): (Bool, String) {
    try {
        let (code, _, errOut) = executeWithOutput(args[0], args[1..args.size])
        (code == 0, "exit=${code} ${String.fromUtf8(errOut).trimAscii()}")
    } catch (e: Exception) {
        (false, e.message)
    }
}

// SetNetCmdRunner 注入命令执行实现（P1 平台隔离点）。
public func SetNetCmdRunner(runner: (Array<String>) -> (Bool, String)): Unit {
    netCmdRunner = runner
}

// ResetNetCmdRunner 恢复默认执行实现。
public func ResetNetCmdRunner(): Unit {
    netCmdRunner = defaultNetCmdRunner
}

// SetNetfilterAllowed 开/关 netfilter 面（false=安全降级：不执行、不崩溃、明确报错）。
public func SetNetfilterAllowed(allowed: Bool): Unit {
    netfilterAllowed = allowed
}

// IsNetfilterAllowed 当前 netfilter 总闸状态。
public func IsNetfilterAllowed(): Bool {
    return netfilterAllowed
}

// 清理所需的上下文（上游是同包文件级变量，同形保留）。
var iptInterfaceName: String = ""
var iptTProxyPort: Int64 = 0
var iptDnsRedirect: Bool = false
var iptDnsPort: Int64 = 0

// iptablesAvailable 探测本机有无 iptables（上游 `iptables -V`）。
func iptablesAvailable(): Bool {
    if (!netfilterAllowed) {
        return false
    }
    let (ok, _) = netCmdRunner(["iptables", "-V"])
    return ok
}

// execCmd 执行并吞掉失败——上游 execCmd 同口径：非零只记 Warnln，不改控制流。
func execCmd(args: Array<String>): Unit {
    log.Debugln("[IPTABLES] ${describe(args)}")
    let (ok, msg) = netCmdRunner(args)
    if (!ok) {
        log.Warnln("[IPTABLES] exec cmd: ${msg}")
    }
}

func describe(args: Array<String>): String {
    var out = ""
    for (a in args) {
        if (out != "") {
            out = out + " "
        }
        out = out + a
    }
    return out
}

func chainProbe(args: Array<String>): Bool {
    if (!netfilterAllowed) {
        return false
    }
    let (ok, _) = netCmdRunner(args)
    return ok
}

// 上游 addLocalnetworkToChain 的 15 条私有/保留网段。
let LOCAL_RETURN_CIDRS: Array<String> = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32"
]

// addLocalnetworkToChain 私有/保留网段直通（上游 addLocalnetworkToChain 的 15 条同序）。
func addLocalnetworkToChain(chain: String, bypass: Array<String>): Unit {
    for (bp in bypass) {
        if (netip.ParsePrefix(bp).isNone()) {
            log.Warnln("[IPTABLES] invalid bypass CIDR: ${bp}")
            continue
        }
        execCmd(["iptables", "-t", "mangle", "-A", chain, "-d", bp, "-j", "RETURN"])
    }
    for (cidr in LOCAL_RETURN_CIDRS) {
        execCmd(["iptables", "-t", "mangle", "-A", chain, "-d", cidr, "-j", "RETURN"])
    }
}

// setTProxyIPTables 装 tproxy 所需的 rule/route/iptables 面。返回 None 表示成功。
// P1：netfilter 总闸关闭时零外部命令、明确报因；调用方（updateIPTables）配合
// SetIptablesFatal(false) 实现"受限宿主安全降级不崩"。
public func setTProxyIPTables(ifname: String, bypass: Array<String>, tport: Int64, dnsredir: Bool, dport: Int64): Option<Exception> {
    if (!netfilterAllowed) {
        return Some(Exception("netfilter modifications are disabled by the host (P1 platform isolation)"))
    }
    if (!iptablesAvailable()) {
        return Some(Exception("current operations system are not support iptables or command iptables does not exist"))
    }
    if (ifname == "") {
        return Some(Exception("the 'interface-name' can not be empty"))
    }

    iptInterfaceName = ifname
    iptTProxyPort = tport
    iptDnsRedirect = dnsredir
    iptDnsPort = dport

    // 路由：带 mark 的包查本地路由表，local 路由把包交给本机 socket
    execCmd(["ip", "-f", "inet", "rule", "add", "fwmark", PROXY_FWMARK, "lookup", PROXY_ROUTE_TABLE])
    execCmd(["ip", "-f", "inet", "route", "add", "local", "default", "dev", ifname, "table", PROXY_ROUTE_TABLE])

    // 非 lo 入口需要转发与回程放行
    if (ifname != "lo") {
        execCmd(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        execCmd(["iptables", "-t", "filter", "-A", "FORWARD", "-o", ifname, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"])
        execCmd(["iptables", "-t", "filter", "-A", "FORWARD", "-o", ifname, "-j", "ACCEPT"])
        execCmd(["iptables", "-t", "filter", "-A", "FORWARD", "-i", ifname, "!", "-o", ifname, "-j", "ACCEPT"])
        execCmd(["iptables", "-t", "filter", "-A", "FORWARD", "-i", ifname, "-o", ifname, "-j", "ACCEPT"])
    }

    // divert：已能命中本地 socket 的包只打标不转发
    execCmd(["iptables", "-t", "mangle", "-N", "mihomo_divert"])
    execCmd(["iptables", "-t", "mangle", "-F", "mihomo_divert"])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_divert", "-j", "MARK", "--set-mark", PROXY_FWMARK])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_divert", "-j", "ACCEPT"])

    // prerouting：docker 网段/DNS 本地应答/本机地址/保留网段先 RETURN，其余按 socket 命中或 TPROXY
    execCmd(["iptables", "-t", "mangle", "-N", "mihomo_prerouting"])
    execCmd(["iptables", "-t", "mangle", "-F", "mihomo_prerouting"])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_prerouting", "-s", "172.17.0.0/16", "-j", "RETURN"])
    if (dnsredir) {
        execCmd(["iptables", "-t", "mangle", "-A", "mihomo_prerouting", "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
        execCmd(["iptables", "-t", "mangle", "-A", "mihomo_prerouting", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"])
    }
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_prerouting", "-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"])
    addLocalnetworkToChain("mihomo_prerouting", bypass)
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_prerouting", "-p", "tcp", "-m", "socket", "-j", "mihomo_divert"])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_prerouting", "-p", "udp", "-m", "socket", "-j", "mihomo_divert"])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_prerouting", "-p", "tcp", "-j", "TPROXY", "--on-port", "${tport}", "--tproxy-mark", "${PROXY_FWMARK}/${PROXY_FWMARK}"])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_prerouting", "-p", "udp", "-j", "TPROXY", "--on-port", "${tport}", "--tproxy-mark", "${PROXY_FWMARK}/${PROXY_FWMARK}"])
    execCmd(["iptables", "-t", "mangle", "-A", "PREROUTING", "-j", "mihomo_prerouting"])

    if (dnsredir) {
        execCmd(["iptables", "-t", "nat", "-I", "PREROUTING", "!", "-s", "172.17.0.0/16", "!", "-d", "127.0.0.0/8", "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to", "${dport}"])
        execCmd(["iptables", "-t", "nat", "-I", "PREROUTING", "!", "-s", "172.17.0.0/16", "!", "-d", "127.0.0.0/8", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to", "${dport}"])
    }

    if (ifname != "lo") {
        execCmd(["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", ifname, "-m", "addrtype", "!", "--src-type", "LOCAL", "-j", "MASQUERADE"])
    }

    // output：本进程自己拨出去的包（带 routing mark）不能被再打回 tproxy
    let markDec = "${dialer.DefaultRoutingMark.load()}"
    execCmd(["iptables", "-t", "mangle", "-N", "mihomo_output"])
    execCmd(["iptables", "-t", "mangle", "-F", "mihomo_output"])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_output", "-m", "mark", "--mark", markDec, "-j", "RETURN"])
    if (dnsredir) {
        execCmd(["iptables", "-t", "mangle", "-A", "mihomo_output", "-p", "udp", "-m", "multiport", "--dports", "53,123,137", "-j", "ACCEPT"])
        execCmd(["iptables", "-t", "mangle", "-A", "mihomo_output", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"])
    }
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_output", "-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_output", "-m", "addrtype", "--dst-type", "BROADCAST", "-j", "RETURN"])
    addLocalnetworkToChain("mihomo_output", bypass)
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_output", "-p", "tcp", "-j", "MARK", "--set-mark", PROXY_FWMARK])
    execCmd(["iptables", "-t", "mangle", "-A", "mihomo_output", "-p", "udp", "-j", "MARK", "--set-mark", PROXY_FWMARK])
    execCmd(["iptables", "-t", "mangle", "-I", "OUTPUT", "-o", ifname, "-j", "mihomo_output"])

    if (dnsredir) {
        execCmd(["iptables", "-t", "nat", "-N", "mihomo_dns_output"])
        execCmd(["iptables", "-t", "nat", "-F", "mihomo_dns_output"])
        execCmd(["iptables", "-t", "nat", "-A", "mihomo_dns_output", "-m", "mark", "--mark", markDec, "-j", "RETURN"])
        execCmd(["iptables", "-t", "nat", "-A", "mihomo_dns_output", "-s", "172.17.0.0/16", "-j", "RETURN"])
        execCmd(["iptables", "-t", "nat", "-A", "mihomo_dns_output", "-p", "udp", "-j", "REDIRECT", "--to-ports", "${dport}"])
        execCmd(["iptables", "-t", "nat", "-A", "mihomo_dns_output", "-p", "tcp", "-j", "REDIRECT", "--to-ports", "${dport}"])
        execCmd(["iptables", "-t", "nat", "-I", "OUTPUT", "-p", "tcp", "--dport", "53", "-j", "mihomo_dns_output"])
        execCmd(["iptables", "-t", "nat", "-I", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "mihomo_dns_output"])
    }

    log.Infoln("[IPTABLES] Setting iptables completed")
    return None
}

// cleanupTProxyIPTables 摘掉 setTProxyIPTables 装的东西（幂等：链不在就直接返回）。
public func cleanupTProxyIPTables(): Unit {
    if (iptInterfaceName == "" || iptTProxyPort == 0) {
        return
    }
    if (!netfilterAllowed) {
        // P1：闸后关不得再对外发命令；只复位进程内上下文（规则清理是宿主/root 侧的事）。
        log.Warnln("Cleanup tproxy linux iptables skipped: netfilter disabled by host (P1)")
        if (dialer.DefaultRoutingMark.load() == ROUTING_MARK) {
            dialer.DefaultRoutingMark.store(0)
        }
        iptInterfaceName = ""
        iptTProxyPort = 0
        iptDnsRedirect = false
        iptDnsPort = 0
        return
    }
    let ifname = iptInterfaceName
    let dnsredir = iptDnsRedirect
    let dport = iptDnsPort

    log.Warnln("Cleanup tproxy linux iptables")

    if (dialer.DefaultRoutingMark.load() == ROUTING_MARK) {
        dialer.DefaultRoutingMark.store(0)
    }

    if (!chainProbe(["iptables", "-t", "mangle", "-L", "mihomo_divert"])) {
        // 链不在：规则多半已被外部清掉，只复位上下文
        iptInterfaceName = ""
        iptTProxyPort = 0
        iptDnsPort = 0
        return
    }

    execCmd(["ip", "-f", "inet", "rule", "del", "fwmark", PROXY_FWMARK, "lookup", PROXY_ROUTE_TABLE])
    execCmd(["ip", "-f", "inet", "route", "del", "local", "default", "dev", ifname, "table", PROXY_ROUTE_TABLE])

    if (ifname != "lo") {
        execCmd(["iptables", "-t", "filter", "-D", "FORWARD", "-i", ifname, "!", "-o", ifname, "-j", "ACCEPT"])
        execCmd(["iptables", "-t", "filter", "-D", "FORWARD", "-i", ifname, "-o", ifname, "-j", "ACCEPT"])
        execCmd(["iptables", "-t", "filter", "-D", "FORWARD", "-o", ifname, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"])
        execCmd(["iptables", "-t", "filter", "-D", "FORWARD", "-o", ifname, "-j", "ACCEPT"])
    }

    if (dnsredir) {
        execCmd(["iptables", "-t", "nat", "-D", "PREROUTING", "!", "-s", "172.17.0.0/16", "!", "-d", "127.0.0.0/8", "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to", "${dport}"])
        execCmd(["iptables", "-t", "nat", "-D", "PREROUTING", "!", "-s", "172.17.0.0/16", "!", "-d", "127.0.0.0/8", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to", "${dport}"])
    }
    execCmd(["iptables", "-t", "mangle", "-D", "PREROUTING", "-j", "mihomo_prerouting"])

    if (ifname != "lo") {
        execCmd(["iptables", "-t", "nat", "-D", "POSTROUTING", "-o", ifname, "-m", "addrtype", "!", "--src-type", "LOCAL", "-j", "MASQUERADE"])
    }

    execCmd(["iptables", "-t", "mangle", "-D", "OUTPUT", "-o", ifname, "-j", "mihomo_output"])
    if (dnsredir) {
        execCmd(["iptables", "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "--dport", "53", "-j", "mihomo_dns_output"])
        execCmd(["iptables", "-t", "nat", "-D", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "mihomo_dns_output"])
    }

    execCmd(["iptables", "-t", "mangle", "-F", "mihomo_prerouting"])
    execCmd(["iptables", "-t", "mangle", "-X", "mihomo_prerouting"])
    execCmd(["iptables", "-t", "mangle", "-F", "mihomo_divert"])
    execCmd(["iptables", "-t", "mangle", "-X", "mihomo_divert"])
    execCmd(["iptables", "-t", "mangle", "-F", "mihomo_output"])
    execCmd(["iptables", "-t", "mangle", "-X", "mihomo_output"])
    if (dnsredir) {
        execCmd(["iptables", "-t", "nat", "-F", "mihomo_dns_output"])
        execCmd(["iptables", "-t", "nat", "-X", "mihomo_dns_output"])
    }

    iptInterfaceName = ""
    iptTProxyPort = 0
    iptDnsPort = 0
}

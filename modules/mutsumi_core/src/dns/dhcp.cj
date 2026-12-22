// DHCP DNS 客户端（对照 mihomo dns/dhcp.go）
// "dhcp://<iface>" 形式的 nameserver：从指定网卡的 DHCP 应答提取 DNS 服务器，
// 缓存 1 小时（接口 IPv4 变化时提前失效，20s 接口节流），查询转发给提取到的
// 子客户端（batchExchange 并发取最快）。
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.dhcp
import mutsumi_core.component.iface
import std.collection.ArrayList
import std.sync.Mutex

// 接口存在性/IPv4 检查节流（对照 IfaceTTL = 20s）。
let dhcpIfaceTTL: Int64 = 20_000

// DHCP 结果缓存时长（对照 DHCPTTL = 1h）。
let dhcpDHCPTTL: Int64 = 3_600_000

// DHCP 事务超时（对照 DHCPTimeout = 1min）。
let dhcpDHCPTimeout: Int64 = 60_000

// DhcpClient DHCP DNS 客户端（对照 Go dhcpClient）。
// 差异：
//   - 上游 resolve 为 lock + 后台 goroutine + done channel 扇出（并发 caller 共享
//     一次刷新）；Cangjie 侧 Mutex 全程串行化（首个 caller 持锁同步刷新，并发
//     caller 排队后直接命中缓存，语义等价且无 done 泄漏面）；
//   - resolveFn 可注入（默认真 DHCP 广播），verify 假 DHCP 服务器测试经此钩子接入。
public class DhcpClient <: DnsClient {
    private let ifaceName: String
    private let resolveFn: (String) -> (Option<Array<netip.Addr>>, Option<Exception>)
    private let lock: Mutex = Mutex()
    private var ifaceInvalidate: Int64 = 0
    private var dnsInvalidate: Int64 = 0
    private var ifaceAddr: netip.Prefix = netip.PrefixFrom(netip.Addr(), 0)
    private var clientsOpt: Option<Array<DnsClient>> = None
    private var err: Option<Exception> = None

    public init(ifaceName!: String, resolveFn!: (String) -> (Option<Array<netip.Addr>>, Option<Exception>) = { name => dhcp.ResolveDNSFromDHCP(name) }) {
        this.ifaceName = ifaceName
        this.resolveFn = resolveFn
    }

    // Address 对照 Go dhcpClient.Address：子客户端地址逗号连接（刷新前为空串）。
    public func Address(): String {
        this.lock.lock()
        let snapshot = this.clientsOpt
        this.lock.unlock()
        match (snapshot) {
            case Some(clients) =>
                let parts = ArrayList<String>()
                for (c in clients) {
                    parts.add(c.Address())
                }
                return joinStrings(parts, ",")
            case None =>
                return ""
        }
    }

    // ExchangeContext 对照 Go：resolve 后 batchExchange。
    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        let (clients, rerr) = this.resolve()
        if (rerr.isSome()) {
            return (None, rerr)
        }
        let (msg, _, err) = batchExchange(ctx, clients, m)
        return (msg, err)
    }

    public func ResetConnection(): Unit {
        this.lock.lock()
        let snapshot = this.clientsOpt
        this.lock.unlock()
        match (snapshot) {
            case Some(clients) =>
                for (c in clients) {
                    c.ResetConnection()
                }
            case None =>
                ()
        }
    }

    // resolve 对照 Go dhcpClient.resolve（含 invalidate 缓存决策）。
    private func resolve(): (Array<DnsClient>, Option<Exception>) {
        this.lock.lock()
        let (invalidated, ierr) = this.invalidate()
        if (ierr.isSome()) {
            this.err = ierr
        } else if (invalidated) {
            let (dnsOpt, derr) = this.resolveFn(this.ifaceName)
            if (derr.isSome()) {
                this.err = derr
            } else {
                // dns never empty if err is nil（上游注释）
                let dns = dnsOpt.getOrThrow()
                let nameservers = ArrayList<NameServer>()
                for (item in dns) {
                    nameservers.add(NameServer(
                        net: "",
                        addr: net.JoinHostPort(item.Unmap().toString(), "53"),
                        proxyName: this.ifaceName,
                    ))
                }
                this.clientsOpt = Some(transform(nameservers.toArray(), None))
                this.err = None
            }
        }
        let out = this.clientsOpt
        let outErr = this.err
        this.lock.unlock()
        match (out) {
            case Some(clients) =>
                return (clients, outErr)
            case None =>
                // 刷新前（理论上首帧即刷新；防御分支）
                let e = match (outErr) {
                    case Some(x) => x
                    case None => Exception("dhcp: no dns servers")
                }
                return (Array<DnsClient>(0, { _ => NewSystemClient() }), Some(e))
        }
    }

    // invalidate 对照 Go dhcpClient.invalidate：
    // IfaceTTL 节流接口检查；接口 IPv4 未变且 DNS 未过期则不刷新。
    private func invalidate(): (Bool, Option<Exception>) {
        let now = nowMs()
        if (now < this.ifaceInvalidate) {
            return (false, None)
        }
        this.ifaceInvalidate = now + dhcpIfaceTTL
        let (ifaceObj, ierr) = iface.ResolveInterface(this.ifaceName)
        if (ierr.isSome()) {
            return (false, ierr)
        }
        let (addrOpt, perr) = ifaceObj.getOrThrow().PickIPv4Addr(netip.Addr())
        if (perr.isSome()) {
            return (false, perr)
        }
        let addr = addrOpt.getOrThrow()
        if (now < this.dnsInvalidate && this.ifaceAddr == addr) {
            return (false, None)
        }
        this.dnsInvalidate = now + dhcpDHCPTTL
        this.ifaceAddr = addr
        return (true, None)
    }
}

// joinStrings：ArrayList<String> 以 sep 连接。
func joinStrings(parts: ArrayList<String>, sep: String): String {
    if (parts.size == 0) {
        return ""
    }
    let sb = StringBuilder()
    for (i in 0..parts.size) {
        if (i > 0) {
            sb.append(sep)
        }
        sb.append(parts[i])
    }
    return sb.toString()
}

// NewDhcpClient 构造 DHCP DNS 客户端（对照 Go newDHCPClient）。
public func NewDhcpClient(ifaceName: String): DhcpClient {
    return DhcpClient(ifaceName: ifaceName)
}

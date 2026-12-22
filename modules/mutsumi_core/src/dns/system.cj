// 系统 DNS 客户端（对照 mihomo dns/system.go + system_common.go + system_posix.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.resolver
import mutsumi_log.log
import std.collection.{ArrayList, HashMap}
import std.fs
import std.sync.Mutex

public const SystemDnsFlushTime: Int64 = 5 * 60 * 1000 // 5 分钟（毫秒）
public const SystemDnsDeleteTimes: Int64 = 12 // 12*5 = 60min

// SystemDnsClient 单个系统 DNS 客户端及其禁用计数
class SystemDnsClient {
    var disableTimes: Int64 = 0
    let client: DnsClient

    init(client: DnsClient) {
        this.client = client
    }
}

// SystemClient 系统解析客户端（/etc/resolv.conf 自动发现 + defaultNS 兜底）
public class SystemClient <: DnsClient {
    let mu: Mutex = Mutex()
    let dnsClients: HashMap<String, SystemDnsClient> = HashMap<String, SystemDnsClient>()
    var lastFlush: Int64 = 0 // Unix 毫秒
    var defaultNS: Array<DnsClient> = Array<DnsClient>()

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        let (dnsClients0, err) = getDnsClients()
        var use = dnsClients0
        var useErr = err
        if (use.size == 0 && defaultNS.size > 0) {
            use = defaultNS
            useErr = None
        }
        if (useErr.isSome()) {
            return (None, useErr)
        }
        let (msg, _, berr) = batchExchange(ctx, use, m)
        return (msg, berr)
    }

    // getDnsClients 返回可用系统 DNS 客户端（对照 Go system_common.go）
    func getDnsClients(): (Array<DnsClient>, Option<Exception>) {
        mu.lock()
        var err: Option<Exception> = None
        if (nowMs() - lastFlush > SystemDnsFlushTime) {
            let (nameservers, rerr) = dnsReadConfig()
            if (rerr.isNone()) {
                var nsList = nameservers
                if (resolver.IsSystemDnsBlacklisted(nsList)) {
                    nsList = Array<String>(0, repeat: "")
                }
                log.Debugln("[DNS] system dns update to ${joinStrings(nsList, ",")}")
                for (addr in nsList) {
                    if (dnsClients.contains(addr)) {
                        continue
                    }
                    let clients = transform(
                        [NameServer(net: "udp", addr: net.JoinHostPort(addr, "53"))],
                        None,
                    )
                    if (clients.size > 0) {
                        dnsClients.add(addr, SystemDnsClient(clients[0]))
                    }
                }
                var available: Int64 = 0
                let toDelete = ArrayList<String>()
                for ((nameserver, sdc) in dnsClients) {
                    var contained = false
                    for (ns in nsList) {
                        if (ns == nameserver) {
                            contained = true
                            break
                        }
                    }
                    if (contained) {
                        sdc.disableTimes = 0 // enable
                        available += 1
                    } else {
                        if (sdc.disableTimes > SystemDnsDeleteTimes) {
                            toDelete.add(nameserver) // drop too old dnsClient
                        } else {
                            sdc.disableTimes += 1
                        }
                    }
                }
                for (name in toDelete) {
                    dnsClients.remove(name)
                }
                if (available > 0) {
                    lastFlush = nowMs()
                }
            } else {
                err = rerr
            }
        }
        let out = ArrayList<DnsClient>()
        for ((_, sdc) in dnsClients) {
            if (sdc.disableTimes == 0) {
                out.add(sdc.client)
            }
        }
        mu.unlock()
        if (out.size > 0) {
            return (out.toArray(), None)
        }
        return (Array<DnsClient>(), err)
    }

    // setDefaultNS 供 InitSystemResolver 设置兜底 NS
    public func setDefaultNS(defaultNS: Array<DnsClient>): Unit {
        this.defaultNS = defaultNS
    }

    // Address implements DnsClient
    public func Address(): String {
        let (dnsClients0, _) = getDnsClients()
        var isDefault = ""
        var use = dnsClients0
        if (use.size == 0 && defaultNS.size > 0) {
            use = defaultNS
            isDefault = "[defaultNS]"
        }
        let addrs = ArrayList<String>()
        for (c in use) {
            addrs.add(c.Address())
        }
        return "system${isDefault}(${joinStrings(addrs.toArray(), ",")})"
    }

    public func ResetConnection(): Unit {}
}

// NewSystemClient 对照 Go newSystemClient
public func NewSystemClient(): SystemClient {
    return SystemClient()
}

const resolvConf: String = "/etc/resolv.conf"

// fields 按空白切分（对照 Go strings.Fields）
func fields(line: String): Array<String> {
    let out = ArrayList<String>()
    let bytes = line.toArray()
    var start = -1
    for (i in 0..bytes.size) {
        let b = bytes[i]
        if (b == 32 || b == 9) {
            if (start >= 0) {
                out.add(String.fromUtf8(bytes[start..i]))
                start = -1
            }
        } else {
            if (start < 0) {
                start = i
            }
        }
    }
    if (start >= 0) {
        out.add(String.fromUtf8(bytes[start..bytes.size]))
    }
    return out.toArray()
}

// dnsReadConfig 读取 /etc/resolv.conf 的 nameserver（对照 Go system_posix.go）
func dnsReadConfig(): (Array<String>, Option<Exception>) {
    let content: String
    try {
        let raw = fs.File.readFrom(resolvConf)
        content = String.fromUtf8(raw)
    } catch (e: Exception) {
        return (Array<String>(), Some(Exception("failed to read ${resolvConf}: ${e.toString()}")))
    }

    let servers = ArrayList<String>()
    for (rawLine in content.split("\n")) {
        let line = rawLine
        let lb = line.toArray()
        if (lb.size > 0 && (lb[0] == 59 || lb[0] == 35)) {
            // ';' 或 '#' 开头：注释
            continue
        }
        let f = fields(line)
        if (f.size < 1) {
            continue
        }
        if (f[0] == "nameserver") { // add one name server
            if (f.size > 1) {
                match (netip.ParseAddr(f[1])) {
                    case Some(addr) =>
                        servers.add(addr.toString())
                    case None =>
                        ()
                }
            }
        }
    }
    return (servers.toArray(), None)
}

// InitSystemResolver 对照 Go system.go init()：构造 114/8.8.8.8 兜底的系统 resolver。
// 差异：Go init() 自动执行，Cangjie 需 main 显式调用。
public func InitSystemResolver(): Unit {
    let c = NewSystemClient()
    c.setDefaultNS(transform(
        [
            NameServer(net: "udp", addr: "114.114.114.114:53"),
            NameServer(net: "udp", addr: "8.8.8.8:53"),
        ],
        None,
    ))
    let r = Resolver(mainClients: [c], cache: Config().newCache())
    resolver.SystemResolver = Some(r)
}

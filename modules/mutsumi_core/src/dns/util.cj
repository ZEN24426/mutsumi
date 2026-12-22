// DNS 工具函数（对照 mihomo dns/util.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.netip
import mutsumi_base.common.picker
import mutsumi_core.component.ech.echparser
import mutsumi_core.component.resolver
import mutsumi_log.log
import std.collection.{ArrayList, HashMap, HashSet}
import std.time.DateTime

public const MaxMsgSize: Int64 = 65535

const serverFailureCacheTTL: UInt32 = 5

// wrapSub32 复现 Go uint32 减法回绕语义（Cangjie UInt32 下溢会 panic）
func wrapSub32(a: UInt32, b: UInt32): UInt32 {
    return UInt32((Int64(a) - Int64(b)) & 0xFFFFFFFF)
}

// clamp32 复现 lo.Clamp(v, lo, hi)：先压上界再抬下界
func clamp32(v: UInt32, lo: UInt32, hi: UInt32): UInt32 {
    var x = v
    if (x > hi) {
        x = hi
    }
    if (x < lo) {
        x = lo
    }
    return x
}

func minimalTTL(records: ArrayList<dnsmsg.RR>): UInt32 {
    var min: Option<UInt32> = None
    for (r in records) {
        let ttl = r.Header().Ttl
        match (min) {
            case None => min = Some(ttl)
            case Some(m) =>
                if (ttl < m) {
                    min = Some(ttl)
                }
        }
    }
    match (min) {
        case Some(m) => return m
        case None => return 0
    }
}

func updateTTL(records: ArrayList<dnsmsg.RR>, ttl: UInt32): Unit {
    if (records.size == 0) {
        return
    }
    let delta = wrapSub32(minimalTTL(records), ttl)
    for (i in 0..records.size) {
        let old = records[i].Header().Ttl
        records[i].Header().Ttl = clamp32(wrapSub32(old, delta), 1, old)
    }
}

// getMsgFromCache 返回缓存消息（副本）；hit 语义：首返回值 Some 即命中
func getMsgFromCache(c: DnsCache, q: dnsmsg.Question): (Option<dnsmsg.Msg>, Option<DateTime>) {
    let (msg, expireTime) = c.GetWithExpire(q.toString())
    match (msg) {
        case Some(m) =>
            return (Some(m.Copy()), expireTime)
        case None =>
            return (None, expireTime)
    }
}

// putMsgToCache 存入缓存（先 Copy）；OPT 记录不入缓存；SERVFAIL TTL=5s
func putMsgToCache(c: DnsCache, q: dnsmsg.Question, msg: dnsmsg.Msg): Unit {
    // skip dns cache for acme challenge
    if (q.Qtype == dnsmsg.TypeTXT && q.Name.startsWith("_acme-challenge.")) {
        log.Debugln("[DNS] dns cache ignored because of acme challenge for: ${q.Name}")
        return
    }

    let m = msg.Copy() // never modify the original msg

    // OPT RRs MUST NOT be cached, forwarded, or stored in or loaded from master files.
    let filteredExtra = ArrayList<dnsmsg.RR>()
    for (rr in m.Extra) {
        if (rr.Header().Rrtype != dnsmsg.TypeOPT) {
            filteredExtra.add(rr)
        }
    }
    m.Extra = filteredExtra

    var ttl: UInt32 = 0
    if (m.Rcode == dnsmsg.RcodeServerFailure) {
        // [...] a resolver MAY cache a server failure response.
        // If it does so it MUST NOT cache it for longer than five (5) minutes [...]
        ttl = serverFailureCacheTTL
    } else {
        // lo.Concat(Answer, Ns, Extra) 的最小 TTL
        var min: UInt32 = UInt32.Max
        var any: Bool = false
        for (rr in m.Answer) {
            any = true
            if (rr.Header().Ttl < min) {
                min = rr.Header().Ttl
            }
        }
        for (rr in m.Ns) {
            any = true
            if (rr.Header().Ttl < min) {
                min = rr.Header().Ttl
            }
        }
        for (rr in m.Extra) {
            any = true
            if (rr.Header().Ttl < min) {
                min = rr.Header().Ttl
            }
        }
        if (any) {
            ttl = min
        }
    }
    if (ttl == 0) {
        return
    }

    let expire = DateTime.fromUnixTimeStamp(Duration.millisecond * (nowMs() + Int64(ttl) * 1000))
    c.SetWithExpire(q.toString(), m, expire)
}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func setMsgTTL(msg: dnsmsg.Msg, ttl: UInt32): Unit {
    for (answer in msg.Answer) {
        answer.Header().Ttl = ttl
    }

    for (ns in msg.Ns) {
        ns.Header().Ttl = ttl
    }

    for (extra in msg.Extra) {
        if (extra.Header().Rrtype == dnsmsg.TypeOPT) {
            // TTL section in OPT is the extended RCODE and flags (RFC 6891), not real TTL value
            continue
        }
        extra.Header().Ttl = ttl
    }
}

func updateMsgTTL(msg: dnsmsg.Msg, ttl: UInt32): Unit {
    updateTTL(msg.Answer, ttl)
    updateTTL(msg.Ns, ttl)
    updateTTL(msg.Extra, ttl)
}

func isIPRequest(q: dnsmsg.Question): Bool {
    return q.Qclass == dnsmsg.ClassINET && (q.Qtype == dnsmsg.TypeA || q.Qtype == dnsmsg.TypeAAAA || q.Qtype == dnsmsg.TypeCNAME)
}

// transform 按 NameServer.Net 分派底层客户端构造。
// 差异：quic 依赖 QUIC，对应分支 Warnln 后跳过；
// tls/https 自第三十四批起由 dot.cj/doh.cj 接 mutsumi_core.component.tls 支持；
// dhcp 自第四十一批起由 dns/dhcp.cj 接 mutsumi_core.component.dhcp 支持。
func transform(servers: Array<NameServer>, r: Option<resolver.Resolver>): Array<DnsClient> {
    let ret = ArrayList<DnsClient>()
    for (s in servers) {
        var c: Option<DnsClient> = None
        match (s.Net) {
            case "tls" =>
                c = Some(NewDoTClient(s.Addr, r, s.Params, s.ProxyAdapter, s.ProxyName))
            case "https" =>
                c = Some(NewDoHClient(s.Addr, r, s.PreferH3, s.Params, s.ProxyAdapter, s.ProxyName))
            case "quic" =>
                log.Warnln("[DNS] transport [quic] is not supported on this platform, skip ${s.Addr}")
            case "dhcp" =>
                // s.Addr 为接口名（"dhcp://lo" 解析后 Addr="lo"）
                c = Some(NewDhcpClient(s.Addr))
            case "system" =>
                c = Some(NewSystemClient())
            case "tailscale" =>
                c = Some(NewTailscaleClient(s.Addr))
            case "easytier" =>
                c = Some(NewEasyTierClient(s.Addr))
            case "rcode" =>
                c = Some(NewRCodeClient(s.Addr))
            case _ =>
                c = Some(NewClient(s.Addr, r, s.Net, s.Params, s.ProxyAdapter, s.ProxyName))
        }
        match (c) {
            case Some(client) =>
                ret.add(rewrapClient(client, s.Params))
            case None =>
                ()
        }
    }
    return ret.toArray()
}

// rewrapClient 剥离既有 wrapper 层得到裸传输客户端，再按 params 重新包装。
// 传裸客户端时剥离是 no-op，可让共享裸传输按 name server 各自重包装。
func rewrapClient(c: DnsClient, params: HashMap<String, String>): DnsClient {
    var cur = c
    while (true) {
        match (cur as Wrapper) {
            case Some(u) =>
                cur = u.Unwrap()
            case None =>
                break
        }
    }
    cur = wrapClientWithEdns0Subnet(cur, params)
    cur = wrapClientWithDisableTypes(cur, params)
    return cur
}

// isWrapperOnlyParam 报告某 param 是否只影响 wrapper 层而不影响传输连接
func isWrapperOnlyParam(key: String): Bool {
    return isDisableTypesParam(key) || isEdns0SubnetParam(key)
}

// ClientWithDisableTypes 按类型过滤请求/应答的包装客户端
public class ClientWithDisableTypes <: DnsClient & Wrapper {
    public let inner: DnsClient
    public let disableTypes: HashSet<UInt16>

    public init(inner: DnsClient, disableTypes: HashSet<UInt16>) {
        this.inner = inner
        this.disableTypes = disableTypes
    }

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        // filter dns request
        var inQuestion = false
        for (q in m.Question) {
            if (disableTypes.contains(q.Qtype)) {
                inQuestion = true
                break
            }
        }
        if (inQuestion) {
            // DNS 请求不允许包含多个 question，命中禁用类型时整个请求丢弃
            return (Some(handleMsgWithEmptyAnswer(m)), None)
        }

        // do real exchange
        let (msgOpt, err) = inner.ExchangeContext(ctx, m)
        if (err.isSome()) {
            return (msgOpt, err)
        }
        match (msgOpt) {
            case None =>
                return (None, err)
            case Some(msg) =>
                // filter dns response
                let answer = ArrayList<dnsmsg.RR>()
                for (rr in msg.Answer) {
                    if (!disableTypes.contains(rr.Header().Rrtype)) {
                        answer.add(rr)
                    }
                }
                msg.Answer = answer
                let ns = ArrayList<dnsmsg.RR>()
                for (rr in msg.Ns) {
                    if (!disableTypes.contains(rr.Header().Rrtype)) {
                        ns.add(rr)
                    }
                }
                msg.Ns = ns
                let extra = ArrayList<dnsmsg.RR>()
                for (rr in msg.Extra) {
                    if (!disableTypes.contains(rr.Header().Rrtype)) {
                        extra.add(rr)
                    }
                }
                msg.Extra = extra
                return (Some(msg), None)
        }
    }

    public func Address(): String {
        return inner.Address()
    }

    public func ResetConnection(): Unit {
        inner.ResetConnection()
    }

    public func Unwrap(): DnsClient {
        return inner
    }
}

// isDisableTypesParam 报告 wrapClientWithDisableTypes 消费的参数
func isDisableTypesParam(key: String): Bool {
    if (key == "disable-ipv4" || key == "disable-ipv6") {
        return true
    }
    return key.startsWith("disable-qtype-")
}

// parseQtype 解析 disable-qtype-N 的 N（10 进制、0..65535）
func parseQtype(s: String): Option<UInt16> {
    if (s.size == 0) {
        return None
    }
    var v: Int64 = 0
    let bytes = s.toArray()
    for (b in bytes) {
        if (b < 48 || b > 57) {
            return None
        }
        v = v * 10 + Int64(b - 48)
        if (v > 65535) {
            return None
        }
    }
    return Some(UInt16(v))
}

func wrapClientWithDisableTypes(c: DnsClient, params: HashMap<String, String>): DnsClient {
    let disableTypes = HashSet<UInt16>()
    if ((params.get("disable-ipv4") ?? "") == "true") {
        disableTypes.add(dnsmsg.TypeA)
    }
    if ((params.get("disable-ipv6") ?? "") == "true") {
        disableTypes.add(dnsmsg.TypeAAAA)
    }
    for ((key, value) in params) {
        let prefix = "disable-qtype-"
        if (key.startsWith(prefix) && value == "true") { // eg: disable-qtype-65=true
            match (parseQtype(key[prefix.size..])) {
                case Some(qType) =>
                    if (!dnsmsg.TypeToRR.contains(qType)) { // check valid RR_Header.Rrtype and Question.qtype
                        continue
                    }
                    disableTypes.add(qType)
                case None =>
                    continue
            }
        }
    }
    if (disableTypes.size > 0) {
        return ClientWithDisableTypes(c, disableTypes)
    }
    return c
}

// ClientWithEdns0Subnet 注入 EDNS0 Client Subnet 的包装客户端
public class ClientWithEdns0Subnet <: DnsClient & Wrapper {
    public let inner: DnsClient
    public let ecsPrefix: netip.Prefix
    public let ecsOverride: Bool

    public init(inner: DnsClient, ecsPrefix: netip.Prefix, ecsOverride: Bool) {
        this.inner = inner
        this.ecsPrefix = ecsPrefix
        this.ecsOverride = ecsOverride
    }

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        let mm = m.Copy()
        SetEdns0Subnet(mm, ecsPrefix, ecsOverride)
        return inner.ExchangeContext(ctx, mm)
    }

    public func Address(): String {
        return inner.Address()
    }

    public func ResetConnection(): Unit {
        inner.ResetConnection()
    }

    public func Unwrap(): DnsClient {
        return inner
    }
}

// isEdns0SubnetParam 报告 wrapClientWithEdns0Subnet 消费的参数
func isEdns0SubnetParam(key: String): Bool {
    return key == "ecs" || key == "ecs-override"
}

func wrapClientWithEdns0Subnet(c: DnsClient, params: HashMap<String, String>): DnsClient {
    var ecsPrefix = netip.PrefixFrom(netip.Addr(), 0)
    let ecs = params.get("ecs") ?? ""
    if (ecs != "") {
        match (netip.ParsePrefix(ecs)) {
            case Some(prefix) =>
                ecsPrefix = prefix
            case None =>
                match (netip.ParseAddr(ecs)) {
                    case Some(addr) =>
                        ecsPrefix = netip.PrefixFrom(addr, addr.BitLen())
                    case None =>
                        log.Warnln("DNS [${c.Address()}] config with invalid ecs: ${ecs}")
                }
        }
    }

    if (ecsPrefix.IsValid()) {
        log.Debugln("DNS [${c.Address()}] config with ecs: ${ecsPrefix.toString()}")
        var ecsOverride = false
        if ((params.get("ecs-override") ?? "") == "true") {
            ecsOverride = true
        }
        return ClientWithEdns0Subnet(c, ecsPrefix, ecsOverride)
    }
    return c
}

func handleMsgWithEmptyAnswer(r: dnsmsg.Msg): dnsmsg.Msg {
    let msg = dnsmsg.Msg()
    msg.SetRcode(r, dnsmsg.RcodeSuccess)
    msg.Authoritative = true
    msg.RecursionAvailable = true
    return msg
}

func msgToIP(msg: dnsmsg.Msg): Array<netip.Addr> {
    let ips = ArrayList<netip.Addr>()
    for (answer in msg.Answer) {
        var ipOpt: Option<netip.Addr> = None
        match (answer) {
            case aaaa: dnsmsg.AAAA =>
                ipOpt = netip.AddrFromSlice(aaaa.AAAA)
            case a: dnsmsg.A =>
                ipOpt = netip.AddrFromSlice(a.A)
            case _ =>
                continue
        }
        match (ipOpt) {
            case Some(ip0) =>
                let ip = ip0.Unmap()
                ips.add(ip)
            case None =>
                continue
        }
    }
    return ips.toArray()
}

// trimTrailingDots 对照 Go strings.TrimRight(s, ".")
func trimTrailingDots(s: String): String {
    var r = s
    while (r.size > 0 && r.endsWith(".")) {
        r = r[0..r.size - 1]
    }
    return r
}

func msgToDomain(msg: dnsmsg.Msg): String {
    if (msg.Question.size > 0) {
        return trimTrailingDots(msg.Question[0].Name)
    }
    return ""
}

func msgToQtype(msg: dnsmsg.Msg): (UInt16, String) {
    if (msg.Question.size > 0) {
        let qType = msg.Question[0].Qtype
        return (qType, dnsmsg.typeToString(qType))
    }
    return (0, "")
}

// msgToHTTPSRRInfo 提取 HTTPS RR 中的 alpn/publicName/ipv4hint/ipv6hint 概要
// （Go 局部闭包 collect 展开为两趟显式循环：先取首个非空 Alpn，再收其余特征）
func msgToHTTPSRRInfo(msg: dnsmsg.Msg): String {
    var publicName = ""
    var hasIPv4 = false
    var hasIPv6 = false

    var alpns = Array<String>(0, repeat: "")
    for (rr in msg.Answer) {
        match (rr) {
            case h: dnsmsg.HTTPS =>
                for (kv in h.Value) {
                    match (kv) {
                        case v: dnsmsg.SVCBAlpn =>
                            if (alpns.size == 0 && v.Alpn.size > 0) {
                                alpns = v.Alpn.toArray()
                            }
                        case _ =>
                            ()
                    }
                }
            case _ =>
                ()
        }
    }

    for (rr in msg.Answer) {
        match (rr) {
            case h: dnsmsg.HTTPS =>
                for (kv in h.Value) {
                    match (kv) {
                        case v: dnsmsg.SVCBIPv4Hint =>
                            if (v.Hint.size > 0) {
                                hasIPv4 = true
                            }
                        case v: dnsmsg.SVCBIPv6Hint =>
                            if (v.Hint.size > 0) {
                                hasIPv6 = true
                            }
                        case v: dnsmsg.SVCBECHConfig =>
                            if (publicName == "" && v.ECH.size > 0) {
                                let (cfgs, perr) = echparser.ParseECHConfigList(v.ECH)
                                if (perr.isNone() && cfgs.size > 0) {
                                    try {
                                        publicName = String.fromUtf8(cfgs[0].PublicName)
                                    } catch (e: IllegalArgumentException) {
                                        publicName = ""
                                    }
                                }
                            }
                        case _ =>
                            ()
                    }
                }
            case _ =>
                ()
        }
    }

    if (alpns.size == 0 && publicName == "" && !hasIPv4 && !hasIPv6) {
        return ""
    }

    let parts = ArrayList<String>()
    if (alpns.size > 0) {
        parts.add("alpn:" + joinStrings(alpns, ","))
    }
    if (publicName != "") {
        parts.add("pn:" + publicName)
    }
    if (hasIPv4) {
        parts.add("ipv4hint")
    }
    if (hasIPv6) {
        parts.add("ipv6hint")
    }

    return joinStrings(parts.toArray(), ";")
}

func joinStrings(items: Array<String>, sep: String): String {
    var s = ""
    for (i in 0..items.size) {
        if (i > 0) {
            s += sep
        }
        s += items[i]
    }
    return s
}

func msgToLogString(msg: dnsmsg.Msg): String {
    let (qType, qTypeStr) = msgToQtype(msg)
    if (qType == dnsmsg.TypeHTTPS) {
        return "[${msgToHTTPSRRInfo(msg)}] ${qTypeStr}"
    }
    return "${ipsLogString(msgToIP(msg))} ${qTypeStr}"
}

func ipsLogString(ips: Array<netip.Addr>): String {
    var s = "["
    for (i in 0..ips.size) {
        if (i > 0) {
            s += " "
        }
        s += ips[i].toString()
    }
    s += "]"
    return s
}

// batchExchange 并发向多客户端发起交换，取最快成功者。
// 返回 (msg, cache, err)：cache=false 表示来自 RcodeClient（不缓存）。
func batchExchange(ctx: context.Context, clients: Array<DnsClient>, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Bool, Option<Exception>) {
    let cache = true
    let (fast, fastCtx) = picker.WithTimeout<Option<dnsmsg.Msg>>(ctx, Duration.millisecond * resolver.DefaultDNSTimeout)
    let domain = msgToDomain(m)
    let (_, qTypeStr) = msgToQtype(m)
    for (client in clients) {
        if (client is RcodeClient) {
            let (msg, err) = client.ExchangeContext(fastCtx, m)
            fast.Close()
            return (msg, false, err)
        }
        let cl = client // 影子绑定，确保闭包捕获值不随循环变化
        fast.Go({ =>
            log.Debugln("[DNS] resolve ${domain} ${qTypeStr} from ${cl.Address()}")
            let (mm, err) = cl.ExchangeContext(fastCtx, m)
            if (err.isSome()) {
                return (None, err)
            }
            match (mm) {
                case Some(rm) =>
                    if (rm.Rcode == dnsmsg.RcodeServerFailure || rm.Rcode == dnsmsg.RcodeRefused) {
                        // cache 当前表示 msg 是否来自 RCode client，
                        // 故忽略 RCode client 的 RCode 错误
                        let rcs = dnsmsg.RcodeToString.get(rm.Rcode) ?? "UNKNOWN"
                        return (None, Exception("server failure: " + rcs))
                    }
                    log.Debugln("[DNS] ${domain} --> ${msgToLogString(rm)} from ${cl.Address()}")
                    return (Some(rm), None)
                case None =>
                    return (None, None)
            }
        })
    }

    let msg = fast.Wait()
    fast.Close()
    if (msg.isNone()) {
        var err: Exception = Exception("all DNS requests failed")
        match (fast.Error()) {
            case Some(fErr) =>
                err = Exception("all DNS requests failed, first error: ${fErr.toString()}")
            case None =>
                ()
        }
        return (None, cache, Some(err))
    }
    return (msg.getOrThrow(), cache, None)
}

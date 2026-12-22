package mutsumi_core.component.sniffer

// 对照 mihomo component/sniffer/dispatcher.go。
// Dispatcher：嗅探调度——按配置顺序尝试各协议嗅探器，
// 域名替换（SniffHost / Host / DstIP 清空 / DNSMode=Normal）+ 失败 LRU 记账。
// skipList：128 条 / 600s，连续失败 >5 次的 dst 短路。
// TCPSniff 的多轮 Peek 引擎以 SniffResult.NeedMore(n) 驱动下一轮读取长度。

import std.collection.ArrayList
import std.time.DateTime

import mutsumi_base.common.context.CanceledException
import mutsumi_base.common.io
import mutsumi_base.common.lru
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_contract.constant.sniffer
import mutsumi_log.log.{Debugln, Errorln}

// shouldCacheSniffFailure：连接在任何字节到达前就关闭/取消（如投机预连接）
// 不携带协议证据，不得污染共享同一 dst 的 skipList；超时与"读到无法识别载荷"
// 仍是有效证据（对齐上游 faf5a5e0）。
func shouldCacheSniffFailure(conn: net.BufferedConn, err: Exception): Bool {
    if (conn.Buffered() == 0) {
        if (err is io.EOFException || err is io.ErrUnexpectedEOFException ||
            err is net.ErrClosedException || err is CanceledException) {
            return false
        }
    }
    return true
}

// maxSniffBufferSize：TCP 嗅探预读内存上限（64 KiB 覆盖 h2 preface
// 与若干默认大小帧，同时约束来自不可信协议头的读取长度）。
let maxSniffBufferSize: Int64 = 64 * 1024

public class ErrorUnsupportedSnifferException <: Exception {
    public init() {
        super("unsupported sniffer")
    }
}

public class ErrorSniffFailedException <: Exception {
    public init() {
        super("all sniffer failed")
    }
}

// configuredSniffer：协议行为与策略同存，成功嗅探器的策略应用于其结果。
// （Go 测试与实现同包，MiaoMeng verify 测试跨包，故公开供测试直查。）
public class configuredSniffer {
    public let s: sniffer.Sniffer
    public let config: SnifferConfig

    public init(s: sniffer.Sniffer, config: SnifferConfig) {
        this.s = s
        this.config = config
    }

    func supportsNetwork(network: constant.NetWork): Bool {
        let supported = s.SupportNetwork()
        return supported == network || supported == constant.NetWork.ALLNet
    }
}

// candidate：sniffDomain 的活跃候选（嗅探器 + 下轮最小读取长度）。
class Candidate {
    let sniffer: configuredSniffer
    var want: Int64 // 下次尝试前所需最小缓冲长度

    init(sniffer: configuredSniffer, want: Int64) {
        this.sniffer = sniffer
        this.want = want
    }
}

public class Dispatcher {
    var enable: Bool
    public let sniffers: ArrayList<configuredSniffer>
    let forceDomain: Array<constant.DomainMatcher>
    let skipSrcAddress: Array<constant.IpMatcher>
    let skipDstAddress: Array<constant.IpMatcher>
    let skipDomain: Array<constant.DomainMatcher>
    public let skipList: lru.LruCache<netip.AddrPort, UInt8>
    let forceDnsMapping: Bool
    let parsePureIp: Bool

    // （init 公开：verify 跨包测试需直接构造 Dispatcher，对齐 Go 同包测试可见性。）
    public init(config: Config) {
        this.enable = config.Enable
        this.forceDomain = config.ForceDomain
        this.skipSrcAddress = config.SkipSrcAddress
        this.skipDstAddress = config.SkipDstAddress
        this.skipDomain = config.SkipDomain
        this.skipList = lru.LruCache<netip.AddrPort, UInt8>([lru.WithSize(128), lru.WithAge(600)])
        this.forceDnsMapping = config.ForceDnsMapping
        this.parsePureIp = config.ParsePureIp
        this.sniffers = ArrayList<configuredSniffer>()
    }

    func shouldOverride(metadata: constant.Metadata): Bool {
        for (matcher in skipDstAddress) {
            if (matcher.MatchIp(metadata.DstIP)) {
                return false
            }
        }
        for (matcher in skipSrcAddress) {
            if (matcher.MatchIp(metadata.SrcIP)) {
                return false
            }
        }
        if (metadata.Host == "" && parsePureIp) {
            return true
        }
        if (metadata.DNSMode == constant.DNSMode.DNSMapping && forceDnsMapping) {
            return true
        }
        return forceSniff(metadata)
    }

    func forceSniff(metadata: constant.Metadata): Bool {
        for (matcher in forceDomain) {
            if (matcher.MatchDomain(metadata.Host)) {
                return true
            }
        }
        return false
    }

    // UDPSniff：UDP NAT 建立且收到首个初始化包时调用；可返回包装后的
    // packetSender 以等待多个包。必须非阻塞。
    public func UDPSniff(packet: constant.PacketAdapter, packetSender: constant.PacketSender): constant.PacketSender {
        let metadata = packet.Metadata()
        if (shouldOverride(metadata)) {
            for (current in sniffers) {
                if (current.supportsNetwork(constant.NetWork.UDP)) {
                    let inWhitelist = current.s.SupportPort(metadata.DstPort)
                    let overrideDest = current.config.OverrideDest

                    if (inWhitelist) {
                        func replaceDomainCb(m: constant.Metadata, host: String): Unit {
                            if (domainCanReplace(host)) {
                                replaceDomain(m, host, overrideDest)
                            } else {
                                Debugln("[Sniffer] Skip sni[${host}]")
                            }
                        }

                        if (let Some(wrapable) <- (current.s as sniffer.MultiPacketSniffer)) {
                            return wrapable.WrapperSender(packetSender, replaceDomainCb)
                        }

                        match (current.s.SniffData(packet.Data())) {
                            case sniffer.SniffResult.Host(host) =>
                                replaceDomainCb(metadata, host)
                                return packetSender
                            case _ =>
                                continue
                        }
                    }
                }
            }
        }
        return packetSender
    }

    // TCPSniff：嗅探到域名返回 true。
    public func TCPSniff(conn: net.BufferedConn, metadata: constant.Metadata): Bool {
        if (shouldOverride(metadata)) {
            var inWhitelist = false
            for (current in sniffers) {
                if (current.supportsNetwork(constant.NetWork.TCP)) {
                    inWhitelist = current.s.SupportPort(metadata.DstPort)
                    if (inWhitelist) {
                        break
                    }
                }
            }
            if (!inWhitelist) {
                return false
            }
            let forceSniffer = forceSniff(metadata)

            let dst = metadata.AddrPort()
            if (!forceSniffer) {
                match (skipList.Get(dst)) {
                    case Some(count) =>
                        if (count > 5) {
                            Debugln("[Sniffer] Skip sniffing[${dst}] due to multiple failures")
                            return false
                        }
                    case None =>
                        ()
                }
            }

            var host = ""
            var overrideDest = false
            try {
                let (h, config) = sniffDomain(conn, metadata)
                host = h
                overrideDest = config.OverrideDest
            } catch (e: Exception) {
                if (!forceSniffer && shouldCacheSniffFailure(conn, e)) {
                    cacheSniffFailed(metadata)
                }
                Debugln("[Sniffer] All sniffing sniff failed with from [${metadata.SrcIP}:${metadata.SrcPort}] to [${metadata}:${metadata.DstPort}]")
                return false
            }

            if (!domainCanReplace(host)) {
                Debugln("[Sniffer] Skip sni[${host}]")
                return false
            }

            skipList.Delete(dst)

            replaceDomain(metadata, host, overrideDest)
            return true
        }
        return false
    }

    func domainCanReplace(host: String): Bool {
        if (!isValidSniffHost(host)) {
            return false
        }
        for (matcher in skipDomain) {
            if (matcher.MatchDomain(host)) {
                return false
            }
        }
        return true
    }

    public func Enable(): Bool {
        return enable
    }

    // sniffDomain：多轮 Peek 引擎；失败以异常抛出（ErrorSniffFailedException 等）。
    // （公开供 verify 测试直查，对齐 Go 同包测试可见性。）
    public func sniffDomain(conn: net.BufferedConn, metadata: constant.Metadata): (String, SnifferConfig) {
        // 保持配置顺序，剔除不适用于本连接的协议；各候选自带 OverrideDest 策略
        let candidates = ArrayList<Candidate>()
        for (current in sniffers) {
            if (current.supportsNetwork(constant.NetWork.TCP) && current.s.SupportPort(metadata.DstPort)) {
                candidates.add(Candidate(current, 1))
            }
        }
        if (candidates.size == 0) {
            throw ErrorSniffFailedException()
        }

        // 首字节独占 1s 窗口：客户端数据可能尚未到达；Peek 通常缓冲整个可用段
        conn.SetReadDeadline(DateTime.now().toUnixTimeStamp().toMilliseconds() + 1000)
        let (_, err0) = conn.Peek(1)
        conn.SetReadDeadline(0)
        if (err0.isSome()) {
            // 失败记账与连接生命周期归调用方所有。服务端先发协议的初始数据
            // 不可能是有效嗅探输入，但 deadline 到期不应导致关闭连接。
            Debugln("[Sniffer] [${metadata.DstIP}] the data length not enough, error: ${err0.getOrThrow()}")
            throw err0.getOrThrow()
        }

        // 初始读取完成后，所有候选与重试共享新预算
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + 1000
        var want = conn.Buffered()
        while (candidates.size > 0) {
            // 超限请求先于 Peek 拒绝，否则 Peek 会先填满有界缓冲才报不满足
            if (want > maxSniffBufferSize && want > conn.Buffered()) {
                throw ErrorSniffFailedException() // bufio.ErrBufferFull
            }

            conn.SetReadDeadline(deadline)
            let (_, err) = conn.Peek(want)
            conn.SetReadDeadline(0)
            if (err.isSome()) {
                // 已收到初始数据，连接保持打开由调用方继续转发（无嗅探域名）
                Debugln("[Sniffer] [${metadata.DstIP}] the data length not enough, error: ${err.getOrThrow()}")
                throw err.getOrThrow()
            }

            // 首次 Peek 可能缓冲多于请求量；Buffered 报告的都已在缓冲，二次 Peek 不会读或失败
            let (data, _) = conn.Peek(conn.Buffered())

            // 原地压缩活跃集：仅保留有更大输入需求的候选；
            // 永久失败与无效成功结果直接剔除
            let remaining = ArrayList<Candidate>()
            var nextWant: Int64 = 0
            for (current in candidates) {
                if (current.want <= data.size) {
                    match (current.sniffer.s.SniffData(data)) {
                        case sniffer.SniffResult.Host(host) =>
                            if (isValidSniffHost(host)) {
                                return (host, current.sniffer.config)
                            }
                            continue
                        case sniffer.SniffResult.NeedMore(need) =>
                            if (need <= data.size) {
                                continue
                            }
                            current.want = need
                        case sniffer.SniffResult.Fail =>
                            continue
                    }
                }

                remaining.add(current)
                if (nextWant == 0 || current.want < nextWant) {
                    nextWant = current.want
                }
            }

            candidates.clear()
            for (c in remaining) {
                candidates.add(c)
            }
            want = nextWant
        }

        throw ErrorSniffFailedException()
    }

    func cacheSniffFailed(metadata: constant.Metadata): Unit {
        let dst = metadata.AddrPort()
        skipList.Compute(dst, { oldValue, _ =>
            var v = oldValue
            match (v) {
                case Some(count) =>
                    if (count <= 5) {
                        v = Some(count + 1)
                    }
                case None =>
                    v = Some(1)
            }
            return (v.getOrThrow(), false)
        })
    }
}

func replaceDomain(metadata: constant.Metadata, host: String, overrideDest: Bool): Unit {
    metadata.SniffHost = host
    if (overrideDest) {
        Debugln("[Sniffer] Sniff ${metadata.NetWork.toString()} [${metadata.SourceDetail()}]-->[${metadata.RemoteAddress()}] success, replace domain [${metadata.Host}]-->[${host}]")
        metadata.Host = host
        metadata.DstIP = netip.Addr()
    }
    metadata.DNSMode = constant.DNSMode.DNSNormal
}

func isValidSniffHost(host: String): Bool {
    // 对照 Go dispatcher.go isValidSniffHost：
    //   host != "." && metadata.IsDomainName(host)
    // 其中 sing metadata.IsDomainName 经 linkname 指向 Go 标准库
    // net.isDomainName（严格 LDH 校验），而非 miekg dns 的宽松版本
    //（后者允许任意 8 位字符）。此处按 net/dnsclient.go 语义移植。
    return host != "." && isDomainNameStrict(host)
}

// isDomainNameStrict：Go net.isDomainName 移植（RFC 1035/3696 展示格式）。
// 允许字符仅限字母/数字/'-'/'_'/'.'；'-' 不得紧跟 '.'；
// '.' 不得紧跟 '.' 或 '-'；label 长 1..63；末字符不得为 '-'；
// 整串必须含至少一个非数字字符（字母/'-'/'_'）。
func isDomainNameStrict(s: String): Bool {
    if (s == ".") {
        return true // 根域名合法
    }
    let b = s.toArray()
    let l = b.size
    if (l == 0 || l > 254 || (l == 254 && b[l - 1] != 0x2E)) {
        return false
    }
    var last: UInt8 = 0x2E // '.'
    var nonNumeric = false
    var partlen: Int64 = 0
    for (i in 0..l) {
        let c = b[i]
        if ((c >= 0x61 && c <= 0x7A) || (c >= 0x41 && c <= 0x5A) || c == 0x5F) { // a-z A-Z '_'
            nonNumeric = true
            partlen += 1
        } else if (c >= 0x30 && c <= 0x39) { // 0-9
            partlen += 1
        } else if (c == 0x2D) { // '-'
            if (last == 0x2E) { // 点后不得连横线
                return false
            }
            partlen += 1
            nonNumeric = true
        } else if (c == 0x2E) { // '.'
            if (last == 0x2E || last == 0x2D) { // 不得连续点/横线后加点
                return false
            }
            if (partlen > 63 || partlen == 0) {
                return false
            }
            partlen = 0
        } else {
            return false
        }
        last = c
    }
    if (last == 0x2D || partlen > 63) {
        return false
    }
    return nonNumeric
}

// NewDispatcher：按 sniffer.List 顺序确定性构造；未列于 List 的配置项报错。
public func NewDispatcher(snifferConfig: Config): (Dispatcher, Option<Exception>) {
    let dispatcher = Dispatcher(snifferConfig)

    // 配置基于 map，但多嗅探器覆盖同端口时协议顺序必须确定
    for (snifferName in sniffer.List) {
        match (snifferConfig.Sniffers.get(snifferName)) {
            case Some(config) =>
                try {
                    let s = NewSniffer(snifferName, config)
                    dispatcher.sniffers.add(configuredSniffer(s, config))
                } catch (e: Exception) {
                    Errorln("Sniffer name[${snifferName.toString()}] is error")
                    let disabled = Dispatcher(snifferConfig)
                    disabled.enable = false
                    return (disabled, Some(e))
                }
            case None =>
                ()
        }
    }
    // sniffer.List 之外的条目由上述有序构造遗漏——保持拒绝该类配置的原行为
    if (dispatcher.sniffers.size != snifferConfig.Sniffers.size) {
        for ((snifferName, _) in snifferConfig.Sniffers) {
            var found = false
            for (supported in sniffer.List) {
                if (snifferName == supported) {
                    found = true
                    break
                }
            }
            if (!found) {
                Errorln("Sniffer name[${snifferName.toString()}] is error")
                let disabled = Dispatcher(snifferConfig)
                disabled.enable = false
                return (disabled, Some(ErrorUnsupportedSnifferException()))
            }
        }
    }

    return (dispatcher, None)
}

func NewSniffer(name: sniffer.Type, snifferConfig: SnifferConfig): sniffer.Sniffer {
    match (name) {
        case sniffer.Type.TLS =>
            return TLSSniffer(snifferConfig)
        case sniffer.Type.HTTP =>
            return HTTPSniffer(snifferConfig)
        case sniffer.Type.QUIC =>
            return QUICSniffer(snifferConfig)
    }
}

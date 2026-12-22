package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/direct.go。
// 差异：loopback.Detector 为 Option（DISABLE_LOOPBACK_DETECTOR 时 None 直通）；
// DirectHostResolver 为 Option<Resolver>，Some 时追加 WithResolver。

import std.collection.ArrayList

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_core.component.dialer
import mutsumi_core.component.loopback
import mutsumi_core.component.resolver
import mutsumi_contract.constant

public class Direct <: Base {
    private let loopBack: Option<loopback.Detector>

    init(opt: BaseOption) {
        super(opt)
        loopBack = loopback.NewDetector()
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        match (loopBack) {
            case Some(det) =>
                match (loopback.CheckConn(det, metadata)) {
                    case Some(e) =>
                        throw e
                    case None =>
                        ()
                }
            case None =>
                ()
        }
        let opts = ArrayList<dialer.DialOption>()
        for (o in DialOptions()) {
            opts.add(o)
        }
        match (resolver.DirectHostResolver) {
            case Some(r) =>
                opts.add(dialer.WithResolver(r))
            case None =>
                ()
        }
        let (cOpt, derr) = dialer.DialContext(ctx, "tcp", metadata.RemoteAddress(), opts.toArray())
        if (derr.isSome()) {
            throw derr.getOrThrow()
        }
        let c = NewConn(cOpt.getOrThrow(), this)
        match (loopBack) {
            case Some(det) =>
                return loopback.NewConn(det, c)
            case None =>
                return c
        }
    }

    // ListenPacketContext implements C.ProxyAdapter
    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        match (loopBack) {
            case Some(det) =>
                match (loopback.CheckPacketConn(det, metadata)) {
                    case Some(e) =>
                        throw e
                    case None =>
                        ()
                }
            case None =>
                ()
        }
        let rerr = ResolveUDP(ctx, metadata)
        if (rerr.isSome()) {
            throw rerr.getOrThrow()
        }
        let (pcOpt, derr) = dialer.NewDialer(DialOptions()).ListenPacket(ctx, "udp", "", metadata.AddrPort())
        if (derr.isSome()) {
            throw derr.getOrThrow()
        }
        let pc = NewPacketConn(pcOpt.getOrThrow(), this)
        match (loopBack) {
            case Some(det) =>
                return loopback.NewPacketConn(det, pc)
            case None =>
                return pc
        }
    }

    public func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Option<Exception> {
        if ((!metadata.Resolved() || resolver.DirectHostResolverDiffersDefault()) && metadata.Host != "") {
            let (ip, rerr) = resolveIPWithResolver(ctx, metadata.Host, preferV, resolver.DirectHostResolver)
            if (rerr.isSome()) {
                return Some(Exception("can't resolve ip: ${rerr.getOrThrow().message}"))
            }
            metadata.DstIP = ip
        }
        return None
    }

    public func IsL3Protocol(metadata: constant.Metadata): Bool {
        return true // 告知 DNSDialer 不要把域名交给 DialContext，避免回环到 DefaultResolver
    }
}

public class DirectOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""

    public init() {
    }
}

public func NewDirectWithOption(option: DirectOption): Direct {
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Type = constant.AdapterType.Direct
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = true
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    return Direct(opt)
}

public func NewDirect(): Direct {
    let opt = BaseOption()
    opt.Name = "DIRECT"
    opt.Type = constant.AdapterType.Direct
    opt.UDP = true
    opt.Prefer = constant.DNSPrefer.DualStack
    return Direct(opt)
}

public func NewCompatible(): Direct {
    let opt = BaseOption()
    opt.Name = "COMPATIBLE"
    opt.Type = constant.AdapterType.Compatible
    opt.UDP = true
    opt.Prefer = constant.DNSPrefer.DualStack
    return Direct(opt)
}

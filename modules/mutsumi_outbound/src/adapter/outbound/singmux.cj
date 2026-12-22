package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/singmux.go（SingMux 包装器）。
// 在已解析的出站 proxy 外层套 sing-mux 客户端：每条逻辑连接先经 base 代理
// 拨到 MagicDestination，再在 h2mux 会话上开一条流（StreamRequest 携带真实目标）。
// 差异（[-]）：brutal 未实现；支持 h2mux/smux(xtaci)/yamux + padding；
//   statistic 字段解码忽略。

import std.collection.ArrayList

import mutsumi_base.common.context
import mutsumi_schema.common.json
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_core.component.resolver
import mutsumi_contract.constant
import mutsumi_proto.transport.smux

// BrutalOption：TCP Brutal 配置（未移植，仅解码）。
public class BrutalOption {
    @Tag["enabled,omitempty"]
    public var Enabled: Bool = false
    @Tag["up,omitempty"]
    public var Up: String = ""
    @Tag["down,omitempty"]
    public var Down: String = ""

    public init() {
    }
}

// SingMuxOption：proxy 级 `smux:` 配置块。
public class SingMuxOption {
    @Tag["enabled,omitempty"]
    public var Enabled: Bool = false
    @Tag["protocol,omitempty"]
    public var Protocol: String = ""
    @Tag["max-connections,omitempty"]
    public var MaxConnections: Int64 = 0
    @Tag["min-streams,omitempty"]
    public var MinStreams: Int64 = 0
    @Tag["max-streams,omitempty"]
    public var MaxStreams: Int64 = 0
    @Tag["padding,omitempty"]
    public var Padding: Bool = false
    @Tag["statistic,omitempty"]
    public var Statistic: Bool = false
    @Tag["only-tcp,omitempty"]
    public var OnlyTcp: Bool = false
    @Tag["brutal-opts,omitempty"]
    public var BrutalOpts: BrutalOption = BrutalOption()

    public init() {
    }
}

// SingMux：ProxyAdapter 包装器（委托 base + mux 会话池）。
public class SingMux <: ProxyAdapter {
    private let base: ProxyAdapter
    private let client: smux.Client
    private let onlyTcp: Bool

    init(base: ProxyAdapter, client: smux.Client, onlyTcp: Bool) {
        this.base = base
        this.client = client
        this.onlyTcp = onlyTcp
    }

    private func destBytes(metadata: constant.Metadata): Array<Byte> {
        return smux.EncodeSocksAddr(metadata.Host, metadata.DstIP, metadata.DstPort)
    }

    public func Name(): String {
        return this.base.Name()
    }

    public func Type(): constant.AdapterType {
        return this.base.Type()
    }

    public func Addr(): String {
        return this.base.Addr()
    }

    public func SupportUDP(): Bool {
        if (this.onlyTcp) {
            return this.base.SupportUDP()
        }
        return true
    }

    public func SupportUOT(): Bool {
        if (this.onlyTcp) {
            return this.base.SupportUOT()
        }
        return true
    }

    public func ProxyInfo(): constant.ProxyInfo {
        let info = this.base.ProxyInfo()
        info.SMUX = true
        return info
    }

    // WriteMapping implements ProxyAdapter：包装器把本层键值直接转给内层（对齐 Go 内嵌 Base）
    public func WriteMapping(m: json.JsonMapping): Unit {
        this.base.WriteMapping(m)
    }

    public func MarshalJSON(): Array<Byte> {
        return this.base.MarshalJSON()
    }

    public func IsL3Protocol(metadata: constant.Metadata): Bool {
        return this.base.IsL3Protocol(metadata)
    }

    public func Unwrap(metadata: constant.Metadata, touch: Bool): Option<constant.Proxy> {
        return this.base.Unwrap(metadata, touch)
    }

    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let dest = this.destBytes(metadata)
        let (stOpt, err) = this.client.DialTCP(ctx, dest)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        return NewConn(stOpt.getOrThrow(), this)
    }

    public func ListenPacketContext(ctx: context.Context,
        metadata: constant.Metadata): constant.PacketConn {
        if (this.onlyTcp) {
            return this.base.ListenPacketContext(ctx, metadata)
        }
        if (!metadata.DstIP.IsValid()) {
            let (ip, rerr) = resolver.ResolveIP(ctx, metadata.Host)
            if (rerr.isSome()) {
                throw Exception("can't resolve ip: ${rerr.getOrThrow().message}")
            }
            metadata.DstIP = ip
        }
        let rAddrOpt = metadata.UDPAddr()
        if (rAddrOpt.isNone()) {
            throw Exception("invalid udp addr")
        }
        let rAddr = rAddrOpt.getOrThrow()
        let dest = this.destBytes(metadata)
        let (pcOpt, perr) = this.client.DialUDP(ctx, dest, rAddr)
        if (perr.isSome()) {
            throw perr.getOrThrow()
        }
        return NewPacketConn(pcOpt.getOrThrow(), this)
    }

    public func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Option<Exception> {
        return this.base.ResolveUDP(ctx, metadata)
    }

    public func DialOptions(): Array<dialer.DialOption> {
        return this.base.DialOptions()
    }

    public func Close(): Unit {
        this.client.Close()
        this.base.Close()
    }
}

// NewSingMux：构建 mux 包装器（protocol 缺省 h2mux）。
public func NewSingMux(option: SingMuxOption,
    proxy: ProxyAdapter): (Option<ProxyAdapter>, Option<Exception>) {
    let protocolName = option.Protocol
    var proto: Byte = smux.ProtocolH2Mux
    if (protocolName == "" || protocolName == "h2mux") {
        proto = smux.ProtocolH2Mux
    } else if (protocolName == "smux") {
        proto = 0
    } else if (protocolName == "yamux") {
        proto = 1
    } else {
        return (None, Some(Exception("smux: protocol ${protocolName} is not supported [-]")))
    }
    if (option.BrutalOpts.Enabled) {
        return (None, Some(Exception("smux: brutal is not supported [-]")))
    }
    let baseProxy = proxy
    let dialFn: (context.Context) -> (Option<net.Conn>, Option<Exception>) = { cctx: context.Context => try {
        let md = constant.Metadata()
        md.NetWork = constant.NetWork.TCP
        md.Host = smux.MagicHost
        md.DstPort = smux.MagicPort
        (Some(baseProxy.DialContext(cctx, md)), None)
    } catch (e: Exception) {
        (None, Some(e))
    } }
    let c = smux.Client(dialFn: dialFn, protocol: proto, padding: option.Padding,
        maxConnections: option.MaxConnections,
        minStreams: option.MinStreams, maxStreams: option.MaxStreams)
    let mux = SingMux(baseProxy, c, option.OnlyTcp)
    return (Some(mux), None)
}
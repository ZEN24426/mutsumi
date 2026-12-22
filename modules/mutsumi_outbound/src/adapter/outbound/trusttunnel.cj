package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/trusttunnel.go（TCP + UDP `_udp2` + 会话池）。
// 差异（[-]）：ICMP、QUIC、health-check、ECH/uTLS 未实现。

import std.collection.ArrayList

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_proto.transport.trusttunnel as tt

public class TrustTunnel <: Base {
    private let option: TrustTunnelOption
    private let client: tt.Client

    init(baseOpt: BaseOption, option: TrustTunnelOption, client: tt.Client) {
        super(baseOpt)
        this.option = option
        this.client = client
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let (cOpt, ce) = client.Dial(ctx, metadata.RemoteAddress())
        if (ce.isSome()) {
            throw Exception("${addrV} connect error: ${ce.getOrThrow().message}")
        }
        return NewConn(cOpt.getOrThrow(), this)
    }

    // ListenPacketContext implements C.ProxyAdapter（UDP `_udp2` 包隧道）
    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        let rerr = ResolveUDP(ctx, metadata)
        if (rerr.isSome()) {
            throw rerr.getOrThrow()
        }
        let (pcOpt, pe) = client.ListenPacket(ctx)
        if (pe.isSome()) {
            throw Exception("${addrV} connect error: ${pe.getOrThrow().message}")
        }
        return NewPacketConn(pcOpt.getOrThrow(), this)
    }

    // SupportUOT implements C.ProxyAdapter
    public func SupportUOT(): Bool {
        return true
    }

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }

    public func Close(): Unit {
        client.Close()
        super.Close()
    }
}

public class TrustTunnelOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["username,omitempty"]
    public var UserName: String = ""
    @Tag["password,omitempty"]
    public var Password: String = ""
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
    @Tag["sni,omitempty"]
    public var SNI: String = ""
    @Tag["skip-cert-verify,omitempty"]
    public var SkipCertVerify: Bool = false
    @Tag["name-cert-verify,omitempty"]
    public var NameCertVerify: String = ""
    @Tag["fingerprint,omitempty"]
    public var Fingerprint: String = ""
    @Tag["certificate,omitempty"]
    public var Certificate: String = ""
    @Tag["private-key,omitempty"]
    public var PrivateKey: String = ""
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["max-connections,omitempty"]
    public var MaxConnections: Int64 = 0
    @Tag["min-streams,omitempty"]
    public var MinStreams: Int64 = 0
    @Tag["max-streams,omitempty"]
    public var MaxStreams: Int64 = 0

    public init() {
    }
}

public func NewTrustTunnel(option: TrustTunnelOption): (TrustTunnel, Option<Exception>) {
    let addr = net.JoinHostPort(option.Server, option.Port.toString())
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = addr
    opt.Type = constant.AdapterType.TrustTunnel
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    let dOpts = Base(opt).DialOptions()

    var alpn = ArrayList<String>()
    if (option.ALPN.size == 0) {
        alpn.add("h2")
    } else {
        var hasH2 = false
        for (p in option.ALPN) {
            if (p == "h2") {
                hasH2 = true
            }
            alpn.add(p)
        }
        if (!hasH2) {
            return (TrustTunnel(opt, option, tt.Client(
                dialFn: { _: context.Context => (None, Some(Exception("unused"))) },
                tlsConfig: tls.TLSConfig(), username: "", password: "",
                maxConnections: 0, minStreams: 0, maxStreams: 0)),
                Some(Exception("trusttunnel: require alpn h2")))
        }
    }
    let tcfg = tls.TLSConfig()
    tcfg.ServerName = if (option.SNI != "") { option.SNI } else { option.Server }
    tcfg.InsecureSkipVerify = option.SkipCertVerify
    tcfg.NameCertVerify = option.NameCertVerify
    tcfg.CertificatePem = option.Certificate
    tcfg.KeyPem = option.PrivateKey
    tcfg.Fingerprint = option.Fingerprint
    for (p in alpn) {
        tcfg.NextProtos.add(p)
    }

    let d = option.Basic.NewDialer(dOpts)
    let target = addr
    let dialFn: (context.Context) -> (Option<net.Conn>, Option<Exception>) = { cctx: context.Context => try {
        (Some(d.DialContext(cctx, "tcp", target)), None)
    } catch (e: Exception) {
        (None, Some(e))
    } }
    let client = tt.Client(dialFn: dialFn, tlsConfig: tcfg,
        username: option.UserName, password: option.Password,
        maxConnections: option.MaxConnections, minStreams: option.MinStreams,
        maxStreams: option.MaxStreams)
    return (TrustTunnel(opt, option, client), None)
}
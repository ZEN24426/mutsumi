package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/vless.go。
// 差异：
//   - TLS：default tcp 分支已接 mutsumi_core.component.tls（批 33）：
//     ServerName 空兜底 Server、SkipCertVerify/ALPN 直映射；
//     [-] fingerprint/name-cert-verify/certificate/private-key 字段保留解码不消费
//     （OpenSSL 后端已实现 pin/mTLS 的走 wrapTLSClient 入参）；
//   - 传输（批 87）：tcp（默认）/ws/h2（component.http2 单流）/
//     grpc（transport.gun，h2/grpc 强制 ALPN=h2；h2 host 缺省
//     www.example.com、grpc 连接池 [-]）；xhttp [-]；
//     ech/shadow-tls/restls/jls 仍构造期拒绝（opts 字段未声明）；
//   - reality-opts + client-fingerprint（批 150-D）：纯仓颉 uTLS/TLS1.3 客户端，
//     见 component/tls/reality.cj；REALITY 命中时跳过 std-TLS（对齐
//     transport/vmess/tls.go:114-132），skip-cert-verify/fingerprint 等字段不参与；
//   - [-] encryption（mlkem768x25519plus 后量子套件）：构造期拒绝；
//   - [-] vision（XRV flow）：NewVless 构造期放行（对齐上游）、
//     transport/vless newConn 阶段显式拒绝（vision 的 TLS 内层
//     padding 未移植）；
//   - XUDP/packetaddr/plain 三分支 UDP 全实现（XUDP 为默认路径，
//     对照 sing-vmess；GlobalID 用 cryptoRand 8B）；
//   - N.NewThreadSafePacketConn 包装省略（MiaoMeng 无该包装类；
//     与 vmess/socks5 出站一致策略）。

import std.collection.{ArrayList, HashMap}

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_core.component.http2
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_proto.transport.gun
import mutsumi_proto.transport.vless
import mutsumi_proto.transport.vmess as vmws

public class Vless <: Base {
    private let option: VlessOption
    private let client: vless.Client
    private let dialerV: constant.Dialer
    private let gunClient: Option<gun.GunClient>
    // 批150-D：reality-opts 解析结果（None = 未配 REALITY，走 OpenSSL/vmess 常规 TLS）
    private let realityConfig: Option<tls.RealityConfig>

    init(baseOpt: BaseOption, option: VlessOption, dOpts: Array<dialer.DialOption>,
        client: vless.Client, gunClient!: Option<gun.GunClient> = None,
        realityConfig!: Option<tls.RealityConfig> = None) {
        super(baseOpt)
        this.option = option
        this.client = client
        this.dialerV = option.Basic.NewDialer(dOpts)
        this.gunClient = gunClient
        this.realityConfig = realityConfig
    }

    private func dialGun(ctx: context.Context): (Option<net.Conn>, Option<Exception>) {
        match (this.gunClient) {
            case Some(g) =>
                return g.Dial(ctx)
            case None =>
                return (None, Some(Exception("grpc client not initialized")))
        }
    }

    public func Close(): Unit {
        match (this.gunClient) {
            case Some(g) =>
                g.Close()
            case None =>
                ()
        }
        super.Close()
    }

    // metadata → vless.DstAddr（Atyp：IPv4=1/Domain=2/IPv6=3，vless 域值）。
    private func parseVlessAddr(metadata: constant.Metadata, xudp: Bool): vless.DstAddr {
        let addrType = metadata.ToAddrType()
        var atyp: Byte = vless.ATYP_DOMAIN_NAME
        var addr: Array<Byte> = Array<Byte>(0, repeat: 0)
        match (addrType) {
            case constant.AddrType.AtypIPv4 =>
                atyp = vless.ATYP_IPV4
                addr = metadata.DstIP.AsSlice()
            case constant.AddrType.AtypIPv6 =>
                atyp = vless.ATYP_IPV6
                addr = metadata.DstIP.As16()
            case _ =>
                atyp = vless.ATYP_DOMAIN_NAME
                // [len][host]
                let hostArr = metadata.Host.toArray()
                addr = Array<Byte>(hostArr.size + 1, { i =>
                    if (i == 0) {
                        UInt8(hostArr.size)
                    } else {
                        hostArr[i - 1]
                    }
                })
        }
        return vless.DstAddr(UDP: metadata.NetWork == constant.NetWork.UDP,
            AddrType: atyp, Addr: addr, Port: metadata.DstPort,
            Mux: metadata.NetWork == constant.NetWork.UDP && xudp)
    }

    // tlsWrap：default tcp 分支的 TLS 包裹（对照上游 streamTLSConn：
    // Host=SplitHostPort(addr) 即 Server，ServerName 非空覆盖）。
    // h2/grpc 强制 ALPN=h2（上游 isH2 分支覆盖 option.ALPN）。
    private func tlsWrap(c: net.Conn): (net.Conn, Option<Exception>) {
        if (!option.TLS) {
            return (c, None)
        }
        var sni = option.Server
        if (option.ServerName != "") {
            sni = option.ServerName
        }
        // REALITY（对照 transport/vmess/tls.go:114-132）：reality 命中时整条
        // 常规 TLS 路径被替换——uConfig/ECH/InsecureSkipVerify 都不参与，
        // 证书核验换成 HMAC-SHA512 指纹核验，skip-cert-verify 等字段被忽略。
        match (this.realityConfig) {
            case Some(rc) =>
                let (tc, e) = tls.getRealityConn(c, sni, rc)
                if (e.isSome()) {
                    return (c, e)
                }
                let real: net.Conn = tc.getOrThrow()
                return (real, None)
            case None =>
                ()
        }
        var alpn = option.ALPN
        if (option.Network == "h2" || option.Network == "grpc") {
            alpn = ArrayList<String>()
            alpn.add("h2")
        }
        return wrapTLSClient(c, sni, option.SkipCertVerify, alpn,
            nameCertVerify: option.NameCertVerify,
            certPem: option.Certificate, keyPem: option.PrivateKey,
            fingerprint: option.Fingerprint)
    }

    // transportWrap：TLS → 传输层（ws / h2 / grpc）。
    private func transportWrap(c: net.Conn): (net.Conn, Option<Exception>) {
        let (tconn, terr) = tlsWrap(c)
        if (terr.isSome()) {
            return (c, terr)
        }
        if (option.Network == "h2") {
            if (option.H2Opts.Host.size == 0) {
                return (c, Some(Exception("h2: hosts is empty")))
            }
            let host = option.H2Opts.Host[0]
            let path = if (option.H2Opts.Path != "") { option.H2Opts.Path } else { "/" }
            let (scOpt, herr) = http2.OpenStream(tconn, host, path, "PUT", "", "")
            if (herr.isSome()) {
                return (c, herr)
            }
            return (scOpt.getOrThrow(), None)
        }
        if (option.Network == "grpc") {
            var host = net.JoinHostPort(option.Server, option.Port.toString())
            if (option.ServerName != "") {
                host = option.ServerName
            }
            let gcfg = gun.GunConfig()
            gcfg.Host = host
            gcfg.ServiceName = option.GrpcOpts.GrpcServiceName
            gcfg.UserAgent = option.GrpcOpts.GrpcUserAgent
            gcfg.PingInterval = option.GrpcOpts.PingInterval
            let (gcOpt, gerr) = gun.StreamGun(tconn, gcfg)
            if (gerr.isSome()) {
                return (c, gerr)
            }
            return (gcOpt.getOrThrow(), None)
        }
        if (option.Network != "ws") {
            return (tconn, None)
        }
        var host = option.Server
        if (let Some(h) <- option.WsOpts.Headers.get("Host")) {
            host = h
        } else if (let Some(h2) <- option.WsOpts.Headers.get("host")) {
            host = h2
        }
        let wcfg = vmws.WebsocketConfig()
        wcfg.Host = host
        wcfg.Path = option.WsOpts.Path
        wcfg.Headers = option.WsOpts.Headers
        wcfg.MaxEarlyData = option.WsOpts.MaxEarlyData
        wcfg.EarlyDataHeaderName = option.WsOpts.EarlyDataHeaderName
        wcfg.V2rayHttpUpgrade = option.WsOpts.V2rayHttpUpgrade
        wcfg.V2rayHttpUpgradeFastOpen = option.WsOpts.V2rayHttpUpgradeFastOpen
        let (wc, we) = vmws.StreamWebsocketConn(tconn, wcfg)
        if (we.isSome()) {
            return (c, we)
        }
        return (wc, None)
    }

    // StreamConnContext implements C.ProxyAdapter
    public func StreamConnContext(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        let (conn, terr) = transportWrap(c)
        if (terr.isSome()) {
            return (c, terr)
        }
        let (sc, err) = streamConnContext(ctx, conn, metadata)
        if (err.isSome()) {
            return (conn, err)
        }
        return (sc, None)
    }

    private func streamConnContext(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        let _ = ctx
        if (metadata.NetWork == constant.NetWork.UDP) {
            var m = metadata
            if (option.PacketAddr) {
                m = constant.Metadata()
                m.NetWork = constant.NetWork.UDP
                m.Host = vless.SeqPacketMagicAddress
                m.DstPort = 443
            } else {
                // a clear metadata only contains ip
                m = constant.Metadata()
                m.NetWork = constant.NetWork.UDP
                m.DstIP = metadata.DstIP
                m.DstPort = metadata.DstPort
            }
            return client.StreamConn(c, parseVlessAddr(m, option.XUDP))
        }
        return client.StreamConn(c, parseVlessAddr(metadata, false))
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        if (option.Network == "grpc") {
            let (connOpt, gerr) = dialGun(ctx)
            if (gerr.isSome()) {
                throw Exception("${addrV} connect error: ${gerr.getOrThrow().message}")
            }
            let gconn = connOpt.getOrThrow()
            let (sc, err) = streamConnContext(ctx, gconn, metadata)
            if (err.isSome()) {
                safeConnClose(gconn, err)
                throw Exception("${addrV} connect error: ${err.getOrThrow().message}")
            }
            return NewConn(sc, this)
        }
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addrV)
        } catch (e: Exception) {
            throw Exception("${addrV} connect error: ${e.message}")
        }
        let (sc, err) = StreamConnContext(ctx, c, metadata)
        if (err.isSome()) {
            safeConnClose(c, err)
            throw Exception("${addrV} connect error: ${err.getOrThrow().message}")
        }
        return NewConn(sc, this)
    }

    // ListenPacketContext implements C.ProxyAdapter
    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        let rerr = ResolveUDP(ctx, metadata)
        if (rerr.isSome()) {
            throw rerr.getOrThrow()
        }
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addrV)
        } catch (e: Exception) {
            throw Exception("${addrV} connect error: ${e.message}")
        }

        let rAddrOpt = metadata.UDPAddr()
        if (rAddrOpt.isNone()) {
            safeConnClose(c, Some(Exception("invalid udp addr")))
            throw Exception("invalid udp addr")
        }
        let rAddr = rAddrOpt.getOrThrow()

        if (option.Network == "grpc") {
            let (connOpt, gerr) = dialGun(ctx)
            if (gerr.isSome()) {
                safeConnClose(c, gerr)
                throw Exception("${addrV} connect error: ${gerr.getOrThrow().message}")
            }
            let gconn = connOpt.getOrThrow()
            safeConnClose(c, None)
            let (sc0, err0) = streamConnContext(ctx, gconn, metadata)
            if (err0.isSome()) {
                safeConnClose(gconn, err0)
                throw Exception("${addrV} connect error: ${err0.getOrThrow().message}")
            }
            return wrapPacket(sc0, rAddr, metadata)
        }
        let (sc, err) = StreamConnContext(ctx, c, metadata)
        if (err.isSome()) {
            safeConnClose(c, err)
            throw Exception("${addrV} connect error: ${err.getOrThrow().message}")
        }
        return wrapPacket(sc, rAddr, metadata)
    }

    // wrapPacket：XUDP / packetaddr / plain 三种 UDP 包装（grpc 与常规路径共用）。
    private func wrapPacket(sc: net.Conn, rAddr: net.UDPAddr,
        metadata: constant.Metadata): constant.PacketConn {
        if (option.XUDP) {
            var globalID: Array<Byte> = Array<Byte>(8, repeat: 0)
            if (metadata.SourceValid()) {
                globalID = vless.NewGlobalID()
            }
            let xudp = vless.XUDPConn(sc, globalID, rAddr)
            return NewPacketConn(xudp, this)
        } else if (option.PacketAddr) {
            let pc = vless.PacketAddrConn(client.PacketConn(sc, rAddr), rAddr)
            return NewPacketConn(pc, this)
        }
        return NewPacketConn(client.PacketConn(sc, rAddr), this)
    }

    // SupportUOT：Base 默认 false（上游 vless 返回 true；与 vmess 出站一致
    // 不覆写——Base.SupportUOT 非 open）

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }
}

public func NewVless(option: VlessOption): (Vless, Option<Exception>) {
    // 传输：tcp（默认）/ws/h2/grpc；其余（xhttp）[-]
    if (option.Network != "" && option.Network != "tcp" && option.Network != "ws" &&
        option.Network != "h2" && option.Network != "grpc") {
        return (Vless(BaseOption(), VlessOption(), Base(BaseOption()).DialOptions(), blankClient()),
            Some(Exception("vless outbound network ${option.Network} is not supported [-]")))
    }
    // h2 host 缺省（对照上游 NewVless）
    if (option.Network == "h2" && option.H2Opts.Host.size == 0) {
        option.H2Opts.Host.add("www.example.com")
    }
    // [-] encryption（mlkem768x25519plus 后量子套件依赖 MLKEM/TLS）
    if (option.Encryption != "" && option.Encryption != "none") {
        return (Vless(BaseOption(), VlessOption(), Base(BaseOption()).DialOptions(), blankClient()),
            Some(Exception("invaild vless encryption value: ${option.Encryption}")))
    }

    // reality-opts（对照 vless.go:532 + securityModes）：解析失败即构造失败；
    // Go 的 securityModes 互斥组里本端只有 REALITY 会成功解析（ech/restls/jls/
    // shadow-tls 的 opts 字段未接线），所以只需补上"REALITY requires TLS"。
    let (realityCfg, rerr) = parseRealityOpts(option.RealityOpts, option.ClientFingerprint)
    if (rerr.isSome()) {
        return (Vless(BaseOption(), VlessOption(), Base(BaseOption()).DialOptions(), blankClient()),
            rerr)
    }
    if (realityCfg.isSome() && !option.TLS) {
        return (Vless(BaseOption(), VlessOption(), Base(BaseOption()).DialOptions(), blankClient()),
            Some(Exception("REALITY requires TLS")))
    }

    var addons: Option<vless.Addons> = None
    if (option.Flow.size >= 16) {
        option.Flow = option.Flow[0..16]
        if (option.Flow != vless.XRV) {
            return (Vless(BaseOption(), VlessOption(), Base(BaseOption()).DialOptions(), blankClient()),
                Some(Exception("unsupported xtls flow type: ${option.Flow}")))
        }
        // XRV 构造期放行（对齐上游）；newConn 阶段报
        // "vless xtls-rprx-vision (vision) is not supported [-]"（vision 依赖 TLS 层）
        addons = Some(vless.Addons(Flow: option.Flow, Seed: Array<Byte>(0, repeat: 0)))
    }

    // packet-encoding 归一（对照上游）
    match (option.PacketEncoding) {
        case "packetaddr" | "packet" =>
            option.PacketAddr = true
            option.XUDP = false
        case _ =>
            // https://github.com/XTLS/Xray-core/pull/1567#issuecomment-1407305458
            if (!option.PacketAddr) {
                option.XUDP = true
            }
    }
    if (option.XUDP) {
        option.PacketAddr = false
    }

    let (client, cerr) = vless.NewClient(option.UUID, addons)
    if (cerr.isSome()) {
        return (Vless(BaseOption(), VlessOption(), Base(BaseOption()).DialOptions(), client), cerr)
    }

    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.Vless
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
    opt.XUDP = option.XUDP
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    let dOpts = Base(opt).DialOptions()
    var gunC: Option<gun.GunClient> = None
    if (option.Network == "grpc") {
        let d = option.Basic.NewDialer(dOpts)
        let target = opt.Addr
        let dialFn: (context.Context) -> (Option<net.Conn>, Option<Exception>) = { cctx: context.Context => try {
            (Some(d.DialContext(cctx, "tcp", target)), None)
        } catch (e: Exception) {
            (None, Some(e))
        } }
        var gtls: Option<tls.TLSConfig> = None
        if (option.TLS) {
            let tcfg = tls.TLSConfig()
            tcfg.ServerName = if (option.ServerName != "") { option.ServerName } else { option.Server }
            tcfg.InsecureSkipVerify = option.SkipCertVerify
            tcfg.NameCertVerify = option.NameCertVerify
            tcfg.CertificatePem = option.Certificate
            tcfg.KeyPem = option.PrivateKey
            tcfg.Fingerprint = option.Fingerprint
            tcfg.NextProtos.add("h2")
            gtls = Some(tcfg)
        }
        let gcfg = gun.GunConfig()
        gcfg.Host = if (option.ServerName != "") { option.ServerName } else { opt.Addr }
        gcfg.ServiceName = option.GrpcOpts.GrpcServiceName
        gcfg.UserAgent = option.GrpcOpts.GrpcUserAgent
        gcfg.PingInterval = option.GrpcOpts.PingInterval
        gunC = Some(gun.NewGunClient(dialFn: dialFn, tlsConfig: gtls, cfg: gcfg,
            maxConnections: option.GrpcOpts.MaxConnections,
            minStreams: option.GrpcOpts.MinStreams,
            maxStreams: option.GrpcOpts.MaxStreams,
            realityConfig: realityCfg))
    }
    return (Vless(opt, option, dOpts, client, gunClient: gunC,
        realityConfig: realityCfg), None)
}

func blankClient(): vless.Client {
    let (c, _) = vless.NewClient("00000000-0000-0000-0000-000000000000", None)
    return c
}

// VlessWsOption：ws 传输选项（上游 adapter/outbound.WSOptions 的 6 个键，
// 与 vmess/trojan 同构——上游三个出站共用同一个 WSOptions 结构体）。
public class VlessWsOption {
    @Tag["path,omitempty"]
    public var Path: String = ""
    @Tag["headers,omitempty"]
    public var Headers: HashMap<String, String> = HashMap<String, String>()
    @Tag["max-early-data,omitempty"]
    public var MaxEarlyData: Int64 = 0
    @Tag["early-data-header-name,omitempty"]
    public var EarlyDataHeaderName: String = ""
    @Tag["v2ray-http-upgrade,omitempty"]
    public var V2rayHttpUpgrade: Bool = false
    @Tag["v2ray-http-upgrade-fast-open,omitempty"]
    public var V2rayHttpUpgradeFastOpen: Bool = false

    public init() {
    }
}

public class VlessOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["uuid"]
    public var UUID: String = ""
    @Tag["flow,omitempty"]
    public var Flow: String = ""
    @Tag["tls,omitempty"]
    public var TLS: Bool = false
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["packet-addr,omitempty"]
    public var PacketAddr: Bool = false
    @Tag["xudp,omitempty"]
    public var XUDP: Bool = false
    @Tag["packet-encoding,omitempty"]
    public var PacketEncoding: String = ""
    @Tag["encryption,omitempty"]
    public var Encryption: String = ""
    @Tag["network,omitempty"]
    public var Network: String = ""
    @Tag["ws-opts,omitempty"]
    public var WsOpts: VlessWsOption = VlessWsOption()
    @Tag["h2-opts,omitempty"]
    public var H2Opts: VlessH2Option = VlessH2Option()
    @Tag["grpc-opts,omitempty"]
    public var GrpcOpts: VlessGrpcOption = VlessGrpcOption()
    @Tag["servername,omitempty"]
    public var ServerName: String = ""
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
    @Tag["client-fingerprint,omitempty"]
    public var ClientFingerprint: String = ""
    @Tag["reality-opts,omitempty"]
    public var RealityOpts: RealityOptions = RealityOptions()

    public init() {
    }
}

// VlessH2Option：h2 传输选项（host 列表按上游取随机，本实现取首个）。
public class VlessH2Option {
    @Tag["host,omitempty"]
    public var Host: ArrayList<String> = ArrayList<String>()
    @Tag["path,omitempty"]
    public var Path: String = ""

    public init() {
    }
}

// VlessGrpcOption：gRPC(gun) 传输选项（连接池/ping [-]）。
public class VlessGrpcOption {
    @Tag["grpc-service-name,omitempty"]
    public var GrpcServiceName: String = ""
    @Tag["grpc-user-agent,omitempty"]
    public var GrpcUserAgent: String = ""
    @Tag["ping-interval,omitempty"]
    public var PingInterval: Int64 = 0
    @Tag["max-connections,omitempty"]
    public var MaxConnections: Int64 = 0
    @Tag["min-streams,omitempty"]
    public var MinStreams: Int64 = 0
    @Tag["max-streams,omitempty"]
    public var MaxStreams: Int64 = 0

    public init() {
    }
}

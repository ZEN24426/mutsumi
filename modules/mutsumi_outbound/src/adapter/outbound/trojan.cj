package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/trojan.go。
// 差异：
//   - TLS：default tcp 分支已接 mutsumi_core.component.tls（OpenSSL 后端，
//     批 32）：alpn 兜底 trojan.DefaultALPN、option.ALPN 覆盖、
//     skip-cert-verify/sni 直映射；[-] fingerprint（CA 指纹 pin）、
//     name-cert-verify（证书 pin）、certificate/private-key（mTLS）、
//     client-fingerprint（utls）字段保留不消费；传输 tcp/ws/grpc（批 88，
//     grpc 走 transport/gun + ALPN h2）；[-] ech/shadow-tls/restls/jls/reality
//     opts 字段不解析
//     （yaml 配置将被静默忽略，连接预期失败，features.md 批 32 记录）；
//   - SSOpts（trojan-go tunnel/shadowsocks 二次加密）全实现：
//     transport/shadowsocks core.PickCipher 就绪（批 22），
//     method 空默认 AES-128-GCM、password 空报 "empty password"
//     对齐上游；securityModes 互斥组（ech/restls/jls/reality）随
//     [-] opts 一并省略；
//   - N.SetupContextForConn 省略（与 vmess/vless 一致策略）；
//   - SupportUOT：上游返回 true；Base.SupportUOT 非 open，与
//     vmess/vless 出站一致不覆写；
//   - Close/ProxyInfo：无 gunClient，ProxyInfo 仅透传 DialerProxy。

import std.collection.ArrayList

import std.collection.HashMap

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_proto.transport.gun
import mutsumi_proto.transport.shadowsocks
import mutsumi_proto.transport.trojan
import mutsumi_proto.transport.vmess as vmws

public class Trojan <: Base {
    private let option: TrojanOption
    private let hexPassword: Array<Byte>
    private let dialerV: constant.Dialer
    private let ssCipher: Option<shadowsocks.Cipher>
    private let gunClient: Option<gun.GunClient>
    // 批150-D：reality-opts 解析结果
    private let realityConfig: Option<tls.RealityConfig>

    init(baseOpt: BaseOption, option: TrojanOption, dOpts: Array<dialer.DialOption>,
        hexPassword: Array<Byte>, ssCipher: Option<shadowsocks.Cipher>,
        gunClient!: Option<gun.GunClient> = None,
        realityConfig!: Option<tls.RealityConfig> = None) {
        super(baseOpt)
        this.option = option
        this.hexPassword = hexPassword
        this.dialerV = option.Basic.NewDialer(dOpts)
        this.ssCipher = ssCipher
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

    // wsWrap：network=ws 时的 WebSocket 握手（TLS 之后）。
    private func wsWrap(c: net.Conn): (net.Conn, Option<Exception>) {
        if (option.Network != "ws") {
            return (c, None)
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
        let (wc, we) = vmws.StreamWebsocketConn(c, wcfg)
        if (we.isSome()) {
            return (c, we)
        }
        return (wc, None)
    }

    // StreamConnContext implements C.ProxyAdapter
    public func StreamConnContext(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        // tcp/ws：上游强制 TLS（alpn 兜底 trojan.DefaultALPN，option.ALPN 覆盖）；
        // grpc：ALPN 强制 h2（批 88，对照上游 gun 分支 NextProtos=["h2"]）
        var alpn: Array<String> = trojan.DefaultALPN
        if (option.ALPN.size > 0) {
            alpn = option.ALPN.toArray()
        }
        if (option.Network == "grpc") {
            alpn = ["h2"]
        }
        let cfg = tls.TLSConfig()
        cfg.ServerName = option.SNI
        cfg.InsecureSkipVerify = option.SkipCertVerify
        cfg.NameCertVerify = option.NameCertVerify
        cfg.CertificatePem = option.Certificate
        cfg.KeyPem = option.PrivateKey
        cfg.Fingerprint = option.Fingerprint
        for (p in alpn) {
            cfg.NextProtos.add(p)
        }
        var tconn: net.Conn = c
        match (this.realityConfig) {
            case Some(rc) =>
                // REALITY（批150-D）：上游同样是 StreamTLSConn 分派，命中即跳过
                // std TLS，cfg 里的 skip-cert-verify/fingerprint 等一律不参与。
                let (rOpt, re) = tls.getRealityConn(c, cfg.ServerName, rc)
                if (re.isSome()) {
                    return (c, re)
                }
                tconn = rOpt.getOrThrow()
            case None =>
                let (tcOpt, te) = tls.Client(c, cfg)
                if (te.isSome()) {
                    return (c, te)
                }
                tconn = tcOpt.getOrThrow()
        }
        if (option.Network == "grpc") {
            let gcfg = gun.GunConfig()
            gcfg.Host = option.SNI
            gcfg.ServiceName = option.GrpcOpts.GrpcServiceName
            gcfg.UserAgent = option.GrpcOpts.GrpcUserAgent
            gcfg.PingInterval = option.GrpcOpts.PingInterval
            let (gcOpt, gerr) = gun.StreamGun(tconn, gcfg)
            if (gerr.isSome()) {
                return (c, gerr)
            }
            return streamConnContext(ctx, gcOpt.getOrThrow(), metadata)
        }
        let (wc, we) = wsWrap(tconn)
        if (we.isSome()) {
            return (c, we)
        }
        return streamConnContext(ctx, wc, metadata)
    }

    private func streamConnContext(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        let _ = ctx
        var conn = c
        if (ssCipher.isSome()) {
            conn = ssCipher.getOrThrow().StreamConn(c)
        }

        var command = trojan.CommandTCP
        if (metadata.NetWork == constant.NetWork.UDP) {
            command = trojan.CommandUDP
        }
        let err = trojan.WriteHeader(conn, hexPassword, command, serializesSocksAddr(metadata))
        return (conn, err)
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
        if (option.Network == "grpc") {
            let (connOpt, gerr) = dialGun(ctx)
            if (gerr.isSome()) {
                throw Exception("${addrV} connect error: ${gerr.getOrThrow().message}")
            }
            let gconn = connOpt.getOrThrow()
            let (sc0, err0) = streamConnContext(ctx, gconn, metadata)
            if (err0.isSome()) {
                safeConnClose(gconn, err0)
                throw Exception("${addrV} connect error: ${err0.getOrThrow().message}")
            }
            return NewPacketConn(trojan.NewPacketConn(sc0), this)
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
        let pc = trojan.NewPacketConn(sc)
        return NewPacketConn(pc, this)
    }

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }
}

public func NewTrojan(option: TrojanOption): (Trojan, Option<Exception>) {
    // 传输：tcp（默认）/ws/grpc
    if (option.Network != "" && option.Network != "tcp" && option.Network != "ws" &&
        option.Network != "grpc") {
        return (blankTrojan(option), Some(Exception("trojan outbound network ${option.Network} is not supported [-]")))
    }

    let (realityCfg, rerr) = parseRealityOpts(option.RealityOpts, option.ClientFingerprint)
    if (rerr.isSome()) {
        return (blankTrojan(option), rerr)
    }

    // SNI 兜底 = Server（对齐上游；StreamConnContext 作 ServerName 消费）
    if (option.SNI == "") {
        option.SNI = option.Server
    }

    // SSOpts：trojan-go shadowsocks 二次加密
    var ssCipher: Option<shadowsocks.Cipher> = None
    if (option.SSOpts.Enabled) {
        if (option.SSOpts.Password == "") {
            return (blankTrojan(option), Some(Exception("empty password")))
        }
        var method = option.SSOpts.Method
        if (method == "") {
            method = "AES-128-GCM"
        }
        let (ciph, cerr) = shadowsocks.PickCipher(method, Array<Byte>(0, repeat: 0),
            option.SSOpts.Password)
        if (cerr.isSome()) {
            return (blankTrojan(option), cerr)
        }
        ssCipher = Some(ciph)
    }

    let hexPassword = trojan.Key(option.Password)

    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.Trojan
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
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
        let tcfg = tls.TLSConfig()
        tcfg.ServerName = option.SNI
        tcfg.InsecureSkipVerify = option.SkipCertVerify
        tcfg.NameCertVerify = option.NameCertVerify
        tcfg.CertificatePem = option.Certificate
        tcfg.KeyPem = option.PrivateKey
        tcfg.Fingerprint = option.Fingerprint
        tcfg.NextProtos.add("h2")
        let gcfg = gun.GunConfig()
        gcfg.Host = option.SNI
        gcfg.ServiceName = option.GrpcOpts.GrpcServiceName
        gcfg.UserAgent = option.GrpcOpts.GrpcUserAgent
        gcfg.PingInterval = option.GrpcOpts.PingInterval
        gunC = Some(gun.NewGunClient(dialFn: dialFn, tlsConfig: Some(tcfg), cfg: gcfg,
            maxConnections: option.GrpcOpts.MaxConnections,
            minStreams: option.GrpcOpts.MinStreams,
            maxStreams: option.GrpcOpts.MaxStreams,
            realityConfig: realityCfg))
    }
    return (Trojan(opt, option, dOpts, hexPassword, ssCipher, gunClient: gunC,
        realityConfig: realityCfg), None)
}

// blankTrojan：错误路径的占位实例（对齐 vless blankClient 惯例；
// 随错误一起返回，调用方以 err 为准丢弃）。
func blankTrojan(option: TrojanOption): Trojan {
    return Trojan(BaseOption(), option, Base(BaseOption()).DialOptions(),
        trojan.Key(""), None)
}

// TrojanWsOption：ws 传输选项（上游 adapter/outbound.WSOptions 的 6 个键）。
public class TrojanWsOption {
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

// TrojanGrpcOption：gRPC(gun) 传输选项（连接池/ping [-]）。
public class TrojanGrpcOption {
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

public class TrojanOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["password"]
    public var Password: String = ""
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["sni,omitempty"]
    public var SNI: String = ""
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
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
    @Tag["network,omitempty"]
    public var Network: String = ""
    @Tag["ws-opts,omitempty"]
    public var WsOpts: TrojanWsOption = TrojanWsOption()
    @Tag["grpc-opts,omitempty"]
    public var GrpcOpts: TrojanGrpcOption = TrojanGrpcOption()
    @Tag["ss-opts,omitempty"]
    public var SSOpts: TrojanSSOption = TrojanSSOption()
    @Tag["client-fingerprint,omitempty"]
    public var ClientFingerprint: String = ""
    @Tag["reality-opts,omitempty"]
    public var RealityOpts: RealityOptions = RealityOptions()

    public init() {
    }
}

// TrojanSSOption from https://github.com/p4gefau1t/trojan-go/blob/v0.10.6/tunnel/shadowsocks/config.go#L5
public class TrojanSSOption {
    @Tag["enabled,omitempty"]
    public var Enabled: Bool = false
    @Tag["method,omitempty"]
    public var Method: String = ""
    @Tag["password,omitempty"]
    public var Password: String = ""

    public init() {
    }
}

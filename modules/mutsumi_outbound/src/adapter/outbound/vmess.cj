package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/vmess.go。
// 差异：
//   - 上游出站用 sing-vmess 客户端（恒 AEAD 新头部、XUDP/packetaddr/mux），
//     MiaoMeng 用仓内 transport/vmess 经典客户端（对标准 v2ray/xray vmess 服务端
//     兼容；v2ray vmess AEAD 协议同一套）：outbound 恒 isAead=true（对齐 sing-vmess
//     无 legacy 行为）；XUDP/packetaddr/mux [-]（sing-vmess 特有扩展，
//     UDP 走普通 CommandUDP 模式）；
//   - TLS：default tcp 分支已接 mutsumi_core.component.tls（批 33）：
//     ServerName 空兜底 Server、SkipCertVerify 直映射、ALPN 直映射；
//     [-] fingerprint/name-cert-verify/certificate/private-key/
//     client-fingerprint 字段保留解码不消费；
//   - 传输（批 87）：tcp（默认）/ws/h2（component.http2 单流）/
//     grpc（transport.gun）；h2/grpc 强制 ALPN=h2、host 取
//     h2-opts.host 首个（上游随机，本实现固定首个）与 grpc 连接池 [-]
//     （每次拨号独立 h2 会话）；mekya/mkcp/http 伪装及
//     ech/shadow-tls/restls/jls/reality/TLSMirror 仍构造期拒绝；
//   - vmessPacketConn 保留（UDP over vmess 的 rAddr 校验包装）。

import std.collection.{ArrayList, HashMap}

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_core.component.http2
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_proto.transport.gun
import mutsumi_proto.transport.vmess

public class Vmess <: Base {
    private let option: VmessOption
    private let client: vmess.Client
    private let dialerV: constant.Dialer
    private let gunClient: Option<gun.GunClient>
    // 批150-D：reality-opts 解析结果
    private let realityConfig: Option<tls.RealityConfig>

    init(baseOpt: BaseOption, option: VmessOption, dOpts: Array<dialer.DialOption>,
        client: vmess.Client, gunClient!: Option<gun.GunClient> = None,
        realityConfig!: Option<tls.RealityConfig> = None) {
        super(baseOpt)
        this.option = option
        this.client = client
        this.dialerV = option.Basic.NewDialer(dOpts)
        this.gunClient = gunClient
        this.realityConfig = realityConfig
    }

    // dialGun：grpc 传输从连接池取多流 h2 连接（池内复用）。
    private func dialGun(ctx: context.Context): (Option<net.Conn>, Option<Exception>) {
        match (this.gunClient) {
            case Some(g) =>
                return g.Dial(ctx)
            case None =>
                return (None, Some(Exception("grpc client not initialized")))
        }
    }

    // writeHeader：在传输层连接上写 vmess 请求头（grpc 池化路径复用）。
    private func writeHeader(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        let _ = ctx
        let dst = metadataToDstAddr(metadata)
        return client.StreamConn(c, dst)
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

    // metadata → vmess.DstAddr（Atyp：IPv4=1/Domain=2/IPv6=3，vmess 域值）。
    // 域名 addr 含 [len] 前缀（v2ray wire：[atyp 0x02][len][domain]，批 38 修正：
    // 此前裸域名缺 len 前缀，服务端无法解析）。
    private func metadataToDstAddr(metadata: constant.Metadata): vmess.DstAddr {
        let addrType = metadata.ToAddrType()
        if (addrType == constant.AddrType.AtypDomainName) {
            let host = metadata.Host.toArray()
            let addr = Array<Byte>(1 + host.size, repeat: 0)
            addr[0] = UInt8(host.size)
            for (i in 0..host.size) {
                addr[1 + i] = host[i]
            }
            return vmess.DstAddr(udp: false, addrType: vmess.AtypDomainName,
                addr: addr, port: metadata.DstPort)
        } else if (addrType == constant.AddrType.AtypIPv4) {
            return vmess.DstAddr(udp: false, addrType: vmess.AtypIPv4,
                addr: metadata.DstIP.AsSlice(), port: metadata.DstPort)
        } else {
            return vmess.DstAddr(udp: false, addrType: vmess.AtypIPv6,
                addr: metadata.DstIP.AsSlice(), port: metadata.DstPort)
        }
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
        // REALITY（批150-D，对照 transport/vmess/tls.go:114-132）：命中则整条
        // std-TLS 分支被替换，证书核验换成 HMAC-SHA512 指纹核验。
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
        } else if (option.WsOpts.Headers.get("host").isSome()) {
            host = option.WsOpts.Headers.get("host").getOrThrow()
        }
        let wcfg = vmess.WebsocketConfig()
        wcfg.Host = host
        wcfg.Path = option.WsOpts.Path
        wcfg.Headers = option.WsOpts.Headers
        wcfg.MaxEarlyData = option.WsOpts.MaxEarlyData
        wcfg.EarlyDataHeaderName = option.WsOpts.EarlyDataHeaderName
        wcfg.V2rayHttpUpgrade = option.WsOpts.V2rayHttpUpgrade
        wcfg.V2rayHttpUpgradeFastOpen = option.WsOpts.V2rayHttpUpgradeFastOpen
        let (wc, we) = vmess.StreamWebsocketConn(tconn, wcfg)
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
        let dst = metadataToDstAddr(metadata)
        return client.StreamConn(conn, dst)
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        if (option.Network == "grpc") {
            let (connOpt, gerr) = dialGun(ctx)
            if (gerr.isSome()) {
                throw Exception("${addrV} connect error: ${gerr.getOrThrow().message}")
            }
            let gconn = connOpt.getOrThrow()
            let (sc, err) = writeHeader(ctx, gconn, metadata)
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
            let rAddrOpt0 = metadata.UDPAddr()
            if (rAddrOpt0.isNone()) {
                throw Exception("invalid udp addr")
            }
            let rAddr0 = rAddrOpt0.getOrThrow()
            let dst0 = metadataToDstAddr(metadata)
            let udpDst0 = vmess.DstAddr(udp: true, addrType: dst0.AddrType, addr: dst0.Addr,
                port: dst0.Port)
            let (connOpt0, gerr0) = dialGun(ctx)
            if (gerr0.isSome()) {
                throw Exception("${addrV} connect error: ${gerr0.getOrThrow().message}")
            }
            let gconn0 = connOpt0.getOrThrow()
            let (sc0, err0) = client.StreamConn(gconn0, udpDst0)
            if (err0.isSome()) {
                safeConnClose(gconn0, err0)
                throw Exception("${addrV} connect error: ${err0.getOrThrow().message}")
            }
            return NewPacketConn(vmessPacketConn(sc0, rAddr0), this)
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

        let dst = metadataToDstAddr(metadata)
        let udpDst = vmess.DstAddr(udp: true, addrType: dst.AddrType, addr: dst.Addr, port: dst.Port)
        let (conn, terr) = transportWrap(c)
        if (terr.isSome()) {
            safeConnClose(c, terr)
            throw Exception("${addrV} connect error: ${terr.getOrThrow().message}")
        }
        let (sc, err) = client.StreamConn(conn, udpDst)
        if (err.isSome()) {
            safeConnClose(c, err)
            throw Exception("${addrV} connect error: ${err.getOrThrow().message}")
        }
        return NewPacketConn(vmessPacketConn(sc, rAddr), this)
    }

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }
}

public func NewVmess(option: VmessOption): (Vmess, Option<Exception>) {
    // 传输：tcp（默认）/ws/h2/grpc；其余（mekya/mkcp/http 伪装）[-]
    if (option.Network != "" && option.Network != "tcp" && option.Network != "ws" &&
        option.Network != "h2" && option.Network != "grpc") {
        return (Vmess(BaseOption(), VmessOption(), Base(BaseOption()).DialOptions(), vmess.newBlankClient()),
            Some(Exception("vmess outbound network ${option.Network} is not supported [-]")))
    }

    let (realityCfg, rerr) = parseRealityOpts(option.RealityOpts, option.ClientFingerprint)
    if (rerr.isSome()) {
        return (Vmess(BaseOption(), VmessOption(), Base(BaseOption()).DialOptions(),
            vmess.newBlankClient()), rerr)
    }
    if (realityCfg.isSome() && !option.TLS) {
        return (Vmess(BaseOption(), VmessOption(), Base(BaseOption()).DialOptions(),
            vmess.newBlankClient()), Some(Exception("REALITY requires TLS")))
    }

    let uuid = option.UUID
    let alterID = option.AlterID
    let security = option.Cipher
    // 恒 AEAD（对齐上游 sing-vmess 客户端；legacy 由 transport/vmess 协议库承载）
    let cfg = vmess.VMessConfig(uuid: uuid, alterID: UInt16(alterID), security: security,
        port: "", hostName: "", isAead: true)
    let (client, cerr) = vmess.NewClient(cfg)
    if (cerr.isSome()) {
        return (Vmess(BaseOption(), VmessOption(), Base(BaseOption()).DialOptions(), client),
            cerr)
    }

    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.Vmess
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
    return (Vmess(opt, option, dOpts, client, gunClient: gunC,
        realityConfig: realityCfg), None)
}

public class VmessOption {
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
    @Tag["alterId,omitempty"]
    public var AlterID: Int64 = 0
    @Tag["cipher"]
    public var Cipher: String = ""
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["network,omitempty"]
    public var Network: String = ""
    @Tag["tls,omitempty"]
    public var TLS: Bool = false
    @Tag["servername,omitempty"]
    public var ServerName: String = ""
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
    @Tag["client-fingerprint,omitempty"]
    public var ClientFingerprint: String = ""
    @Tag["reality-opts,omitempty"]
    public var RealityOpts: RealityOptions = RealityOptions()
    @Tag["packet-encoding,omitempty"]
    public var PacketEncoding: String = ""
    @Tag["ws-opts,omitempty"]
    public var WsOpts: VmessWsOption = VmessWsOption()
    @Tag["h2-opts,omitempty"]
    public var H2Opts: VmessH2Option = VmessH2Option()
    @Tag["grpc-opts,omitempty"]
    public var GrpcOpts: VmessGrpcOption = VmessGrpcOption()

    public init() {
    }
}

// VmessH2Option：h2 传输选项（host 列表按上游取随机，本实现取首个）。
public class VmessH2Option {
    @Tag["host,omitempty"]
    public var Host: ArrayList<String> = ArrayList<String>()
    @Tag["path,omitempty"]
    public var Path: String = ""

    public init() {
    }
}

// VmessGrpcOption：gRPC(gun) 传输选项（连接池/ping [-]）。
public class VmessGrpcOption {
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

// VmessWsOption：ws 传输选项（上游 adapter/outbound.WSOptions 的 6 个键）。
public class VmessWsOption {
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

// vmessPacketConn：UDP over vmess 的连接级 PacketConn 包装
//（VMess 不支持 full cone NAT，WriteTo 校验目标与 rAddr 一致，不一致丢包）。
class vmessPacketConn <: net.PacketConn {
    private let conn: net.Conn
    private let rAddr: net.Addr

    init(conn: net.Conn, rAddr: net.Addr) {
        this.conn = conn
        this.rAddr = rAddr
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        let (n, err) = conn.Read(buffer, offset, length)
        return (n, rAddr, err)
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        if (rAddr.toString() != addr.toString()) {
            return (0, Some(Exception("udp packet dropped due to mismatched remote address")))
        }
        return conn.Write(buffer, offset, length)
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }

    public func Close(): Unit {
        conn.Close()
    }
}

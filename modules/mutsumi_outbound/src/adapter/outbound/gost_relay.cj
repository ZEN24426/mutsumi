package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/gost_relay.go + transport/gost/relay.go（上游 c7af25ce
//   "add WebSocket support to GOST relay"）：TCP 动态转发 + UDP 关联 + 可选 WS + 可选 TLS
//   + 可选 mux。
// 差异：上游把 dial→(WS | TLS→smux)→CONNECT 全放在 gost.NewRelayDialer 里，本端等价地放在
//   StreamConnContext / ListenPacketContext（同一次序）；smux 为 transport/smux 的
//   xtaci v1 子集（批 151-C）；WS 复用 transport/gost 的 vmess 传输（批 154-B）。
//   CONNECT 响应不在连接阶段读，改由 RelayConn / RelayPacketConn 首次读时剥离
//   （上游 relayConn 注释：gost nodelay=false 时响应与目标首包同批送达）。forward 模式可用。

import std.collection.ArrayList
import std.collection.HashMap
import std.convert.*

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.dialer
import mutsumi_contract.constant
import mutsumi_proto.transport.gost as gost

public class GostRelayOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["forward,omitempty"]
    public var Forward: Bool = false
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["ws,omitempty"]
    public var WS: Bool = false
    @Tag["ws-opts,omitempty"]
    public var WSOpts: GostRelayWSOption = GostRelayWSOption()
    @Tag["tls,omitempty"]
    public var TLS: Bool = false
    @Tag["mux,omitempty"]
    public var Mux: Bool = false
    @Tag["sni,omitempty"]
    public var SNI: String = ""
    @Tag["username,omitempty"]
    public var Username: String = ""
    @Tag["password,omitempty"]
    public var Password: String = ""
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

    public init() {
    }
}

// GostRelayWSOption：上游 GostRelayWSOptions（ws-opts 的两个键，映射到 RelayOption.WSPath/WSHeaders）。
public class GostRelayWSOption {
    @Tag["path,omitempty"]
    public var Path: String = ""
    @Tag["headers,omitempty"]
    public var Headers: HashMap<String, String> = HashMap<String, String>()

    public init() {
    }
}

public class GostRelay <: Base {
    private let option: GostRelayOption
    private let dialerV: constant.Dialer

    init(baseOpt: BaseOption, option: GostRelayOption, dOpts: Array<dialer.DialOption>) {
        super(baseOpt)
        this.option = option
        this.dialerV = option.Basic.NewDialer(dOpts)
    }

    private func tlsWrap(c: net.Conn): (net.Conn, Option<Exception>) {
        if (!option.TLS) {
            return (c, None)
        }
        // 上游 serverName()：SNI → Server → host(relayAddress)（Server 非空由构造保证）。
        let sni = if (option.SNI != "") { option.SNI } else { option.Server }
        return wrapTLSClient(c, sni, option.SkipCertVerify, emptyAlpn(),
            nameCertVerify: option.NameCertVerify,
            certPem: option.Certificate, keyPem: option.PrivateKey,
            fingerprint: option.Fingerprint)
    }

    // muxWrap：上游 dialRelayServer 的 smux 段——一条连接一个会话、一条流（无跨连接复用）。
    // 非 WS 分支用 smux.DefaultConfig()，keepalive **不关**（对齐 GOST MWS）。
    private func muxWrap(c: net.Conn): (net.Conn, Option<Exception>) {
        if (!option.Mux) {
            return (c, None)
        }
        return gost.OpenGostMux(c)
    }

    // wsWrap：上游 dialRelayServer 的 WS 分支——WS 在 TLS/mux **之前**建立，
    // TLS 与 mux 都由 NewGostWebsocket 内部按 option 完成（本端 TLS 仍在调用方套，
    // 见 transport/gost/websocket.cj 的差异说明）。
    private func wsWrap(c: net.Conn): (net.Conn, Option<Exception>) {
        let relayAddress = addrV
        let hp = try {
            net.SplitHostPort(relayAddress)
        } catch (e: Exception) {
            return (c, Some(Exception(
                "invalid gost relay websocket address \"${relayAddress}\": ${e.message}")))
        }
        // 上游：空路径退回 GOST ws/wss/mws/mwss 监听器的默认 /ws。
        let wsPath = if (option.WSOpts.Path == "") { "/ws" } else { option.WSOpts.Path }
        let gopt = gost.GostWsOption()
        gopt.host = hp.Host
        gopt.path = wsPath
        gopt.headers = option.WSOpts.Headers
        gopt.mux = option.Mux
        gopt.sni = option.SNI
        var conn = c
        if (option.TLS) {
            let alpn = ArrayList<String>()
            alpn.add("http/1.1")
            let (tc, te) = wrapTLSClient(conn, gost.GostWsServerName(gopt),
                option.SkipCertVerify, alpn,
                nameCertVerify: option.NameCertVerify,
                certPem: option.Certificate, keyPem: option.PrivateKey,
                fingerprint: option.Fingerprint)
            if (te.isSome()) {
                return (c, te)
            }
            conn = tc
        }
        return gost.StreamGostWebsocket(conn, gopt)
    }

    // relayTransport：上游 dialRelayServer 的传输段——WS 与 TLS/mux 二选一。
    private func relayTransport(c: net.Conn): (net.Conn, Option<Exception>) {
        if (option.WS) {
            return wsWrap(c)
        }
        let (t0, terr) = tlsWrap(c)
        if (terr.isSome()) {
            return (c, terr)
        }
        return muxWrap(t0)
    }

    // relayRemote：目标 host:port → 关联绑定地址。解析不出来（域名未走 ResolveUDP、
    // 或 forward 模式无目标）时退回 0.0.0.0:0，RelayPacketConn 对这种"未绑定"不加限制。
    private func relayRemote(target: String): net.Addr {
        let any = net.UDPAddr(netip.MustParseAddr("0.0.0.0"), UInt16(0))
        let hp = try {
            net.SplitHostPort(target)
        } catch (_: Exception) {
            return any
        }
        let portOpt = Int64.tryParse(hp.Port)
        if (let Some(ip) <- netip.ParseAddr(hp.Host)) {
            if (let Some(pt) <- portOpt) {
                return net.UDPAddr(ip, UInt16(pt))
            }
        }
        return any
    }

    public func StreamConnContext(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        // 上游顺序：dial → (WS | TLS → smux(v1, keepalive 默认开)) → CONNECT
        let (conn, terr) = relayTransport(c)
        if (terr.isSome()) {
            return (conn, terr)
        }
        let target = metadata.RemoteAddress()
        let err = gost.WriteConnectRequest(conn, target, false, option.Username,
            option.Password, option.Forward)
        if (err.isSome()) {
            return (conn, err)
        }
        // 响应延迟到首读剥离（上游 newRelayConn），并保留内层的 CloseWrite 能力。
        return (gost.NewRelayConn(conn), None)
    }

    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addrV)
        } catch (e: Exception) {
            throw Exception("${addrV} connect error: ${e.message}")
        }
        let (sc, err) = StreamConnContext(ctx, c, metadata)
        if (err.isSome()) {
            safeConnClose(c, err)
            throw err.getOrThrow()
        }
        return NewConn(sc, this)
    }

    public func ListenPacketContext(ctx: context.Context,
        metadata: constant.Metadata): constant.PacketConn {
        if (!option.UDP) {
            throw Exception("gost-relay: udp is not enabled")
        }
        let rerr = ResolveUDP(ctx, metadata)
        if (rerr.isSome()) {
            throw rerr.getOrThrow()
        }
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addrV)
        } catch (e: Exception) {
            throw Exception("${addrV} connect error: ${e.message}")
        }
        let (tc, terr) = relayTransport(c)
        if (terr.isSome()) {
            safeConnClose(c, terr)
            throw Exception("${addrV} connect error: ${terr.getOrThrow().message}")
        }
        let target = metadata.RemoteAddress()
        let werr = gost.WriteConnectRequest(tc, target, true, option.Username,
            option.Password, option.Forward)
        if (werr.isSome()) {
            safeConnClose(tc, werr)
            throw werr.getOrThrow()
        }
        // 上游把 packetConn 绑到 rAddrPort：ReadFrom 回填它、WriteTo 只允许发往它；
        // CONNECT 响应由 RelayPacketConn 首次 ReadFrom 时剥离。
        let remote = this.relayRemote(target)
        let pc = gost.RelayPacketConn(tc, remote)
        return NewPacketConn(pc, this)
    }

    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        info.SMUX = option.Mux
        return info
    }
}

public func NewGostRelay(option: GostRelayOption): (GostRelay, Option<Exception>) {
    if (option.Server == "" || option.Port <= 0 || option.Port > 0xffff) {
        let bad = BaseOption()
        bad.Name = option.Name
        return (GostRelay(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0))),
            Some(Exception("gost-relay ${option.Name} requires a valid server and port")))
    }
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.GostRelay
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    let dOpts = Base(opt).DialOptions()
    let g = GostRelay(opt, option, dOpts)
    return (g, None)
}
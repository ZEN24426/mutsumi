package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/anytls.go。
// 范围：TCP（anytls session/stream，每连接独立 session；[-] 复用池/skiplist、
//   ECH/shadow-tls/restls/jls 链、utls client-fingerprint）。
// UDP：UOT connect 模式 over anytls 流（magic 目标 + 请求 destination）。

import std.collection.ArrayList

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_contract.constant
import mutsumi_base.common.netip
import mutsumi_proto.transport.anytls as anytls
import mutsumi_proto.transport.uot

public class AnyTLS <: Base {
    private let option: AnyTLSOption
    private let client: anytls.Client
    private let dialerV: constant.Dialer

    init(baseOpt: BaseOption, option: AnyTLSOption, dOpts: Array<dialer.DialOption>,
        client: anytls.Client) {
        super(baseOpt)
        this.option = option
        this.client = client
        this.dialerV = option.Basic.NewDialer(dOpts)
    }

    // StreamConnContext implements C.ProxyAdapter
    public func StreamConnContext(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        let _ = ctx
        let sni = if (option.SNI != "") { option.SNI } else { option.Server }
        let (tlsConn, te) = wrapTLSClient(c, sni, option.SkipCertVerify, option.ALPN,
            nameCertVerify: option.NameCertVerify,
            certPem: option.Certificate, keyPem: option.PrivateKey,
            fingerprint: option.Fingerprint)
        if (te.isSome()) {
            return (c, te)
        }
        // anytls 握手：[sha256(password) 32][paddingLen BE16][padding]，随后 Settings
        let (sessOpt, he) = client.Handshake(tlsConn)
        if (he.isSome()) {
            tlsConn.Close()
            return (c, he)
        }
        let sess = sessOpt.getOrThrow()
        let (stOpt, se) = sess.OpenStream()
        if (se.isSome()) {
            sess.Close()
            return (c, se)
        }
        let st = stOpt.getOrThrow()
        let addr = serializesSocksAddr(metadata)
        let (_, we) = st.Write(addr, 0, addr.size)
        if (we.isSome()) {
            st.Close()
            return (c, we)
        }
        st.SetDieHook({ => sess.Close() })
        return (st, None)
    }

    // dialTLS：TCP → TLS 客户端（session 复用池在无 idle 时才调用）。
    private func dialTLS(ctx: context.Context): (Option<net.Conn>, Option<Exception>) {
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addrV)
        } catch (e: Exception) {
            return (None, Some(e))
        }
        let sni = if (option.SNI != "") { option.SNI } else { option.Server }
        let (tc, te) = wrapTLSClient(c, sni, option.SkipCertVerify, option.ALPN,
            nameCertVerify: option.NameCertVerify,
            certPem: option.Certificate, keyPem: option.PrivateKey,
            fingerprint: option.Fingerprint)
        if (te.isSome()) {
            safeConnClose(c, te)
            return (None, te)
        }
        return (Some(tc), None)
    }

    // DialContext implements C.ProxyAdapter（经 Client 复用池）
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let (stOpt, err) = client.CreateStream({ => dialTLS(ctx) })
        if (err.isSome()) {
            throw Exception("${addrV} connect error: ${err.getOrThrow().message}")
        }
        let st = stOpt.getOrThrow()
        let addr = serializesSocksAddr(metadata)
        let (_, we) = st.Write(addr, 0, addr.size)
        if (we.isSome()) {
            st.Close()
            throw Exception("${addrV} connect error: ${we.getOrThrow().message}")
        }
        return NewConn(st, this)
    }

    // ListenPacketContext implements C.ProxyAdapter（UOT connect 模式 over anytls 流）
    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        let (stOpt, err) = client.CreateStream({ => dialTLS(ctx) })
        if (err.isSome()) {
            throw Exception("${addrV} connect error: ${err.getOrThrow().message}")
        }
        let st = stOpt.getOrThrow()
        // 流目标 = UOT magic 地址；真实目标在 UOT 请求里
        let magic = uot.MagicAddrBytes()
        let (_, we) = st.Write(magic, 0, magic.size)
        if (we.isSome()) {
            st.Close()
            throw Exception("${addrV} connect error: ${we.getOrThrow().message}")
        }
        let target = serializesSocksAddr(metadata)
        var retAddr: net.Addr = net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)),
            metadata.DstPort)
        if (let Some(ua) <- metadata.UDPAddr()) {
            retAddr = ua
        }
        return NewPacketConn(uot.UOTPacketConn(st, target, retAddr), this)
    }

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }
}

public func NewAnyTLS(option: AnyTLSOption): (AnyTLS, Option<Exception>) {
    if (option.Password == "") {
        return (AnyTLS(BaseOption(), AnyTLSOption(), Base(BaseOption()).DialOptions(),
            anytls.Client("", "")), Some(Exception("anytls: missing password")))
    }
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.AnyTLS
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    let dOpts = Base(opt).DialOptions()
    let client = anytls.Client(option.Password, option.ClientMetadata,
        disableReuse: option.DisableReuse,
        idleTimeoutSec: option.IdleSessionTimeout,
        minIdle: option.MinIdleSession,
        checkIntervalSec: option.IdleSessionCheckInterval)
    return (AnyTLS(opt, option, dOpts, client), None)
}

// AnyTLSOption：anytls 出站配置。
public class AnyTLSOption {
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
    @Tag["sni,omitempty"]
    public var SNI: String = ""
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
    @Tag["skip-cert-verify,omitempty"]
    public var SkipCertVerify: Bool = false
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["client-metadata,omitempty"]
    public var ClientMetadata: String = ""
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
    @Tag["disable-reuse,omitempty"]
    public var DisableReuse: Bool = false
    @Tag["idle-session-check-interval,omitempty"]
    public var IdleSessionCheckInterval: Int64 = 30
    @Tag["idle-session-timeout,omitempty"]
    public var IdleSessionTimeout: Int64 = 30
    @Tag["min-idle-session,omitempty"]
    public var MinIdleSession: Int64 = 0

    public init() {
    }
}
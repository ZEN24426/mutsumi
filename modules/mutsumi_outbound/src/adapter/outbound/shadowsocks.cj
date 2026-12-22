package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/shadowsocks.go。
// 差异：
//   - 上游出站用 sing-shadowsocks2（CreateMethod/DialConn/DialPacketConn），
//     MiaoMeng 用仓内 transport/shadowsocks 本地库（对标准 shadowsocks
//     服务端兼容；legacy AEAD/stream 两形态同一套）：
//     TCP = cipher.StreamConn + SOCKS5 格式目标地址首载荷；
//     UDP = 每包 Pack(SOCKS5 目标地址 + payload)；
//   - 插件：simple-obfs（plugin=obfs + plugin-opts mode=http/tls）、v2ray-plugin、
//     gost-plugin（批 151-C：WS + smux v1 + ?ed= 早期数据）、shadow-tls v1/v2 已支持；
//     restls/jls/kcptun 构造期显式拒绝 [-]；
//     plugin-opts 的 host/mux 缺省与上游一致（host=bing.com、v2ray/gost mux=true）；
//     插件只作用于 TCP 路径（上游 ListenPacketContext 同样不套插件）；
//   - [-] UDPOverTCP（sing uot 协议）：option.UDPOverTCP 构造期显式拒绝；
//   - 2022-blake3 系：TCP/UDP 已支持（ss2022.cj / ss2022udp.cj；单/多 PSK + EIH）。
//   - ssPacketConn 保留（ss UDP 的 Pack/Unpack 包装；回包来源地址取回包
//     头中的 socksaddr——IP 型解析回 UDPAddr，域型回退服务器地址）。

import std.collection.{ArrayList, HashMap}

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.dialer
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_proto.transport.shadowsocks
import mutsumi_proto.transport.simpleobfs as obfs
import mutsumi_proto.transport.v2rayplugin as v2ws
import mutsumi_proto.transport.shadowtls as stls
import mutsumi_proto.transport.gost as gost

// pluginHost：上游 obfs/v2ray/gost 三个 plugin-opts 结构体的 host 默认值都是
// "bing.com"（simpleObfsOption{Host: "bing.com"} / v2rayObfsOption{..., Host: "bing.com"} /
// gostObfsOption{..., Host: "bing.com"}），而非服务器地址。
func pluginHost(opts: ShadowSocksObfsOption): String {
    return if (opts.Host != "") { opts.Host } else { "bing.com" }
}

public class ShadowSocks <: Base {
    private let option: ShadowSocksOption
    private let cipher: shadowsocks.Cipher
    private let method2022: Option<shadowsocks.Method2022>
    private let dialerV: constant.Dialer

    init(baseOpt: BaseOption, option: ShadowSocksOption, dOpts: Array<dialer.DialOption>,
        cipher: shadowsocks.Cipher, method2022: Option<shadowsocks.Method2022>) {
        super(baseOpt)
        this.option = option
        this.cipher = cipher
        this.method2022 = method2022
        this.dialerV = option.Basic.NewDialer(dOpts)
    }

    // metadata → ss 目标地址三元组（atyp：IPv4=0x01/Domain=0x03/IPv6=0x04，
    // ss SOCKS5 域值——注意与 vmess 1/2/3 不同）。
    private func metadataToTarget(metadata: constant.Metadata): (Byte, Array<Byte>, UInt16) {
        match (metadata.ToAddrType()) {
            case constant.AddrType.AtypDomainName =>
                return (shadowsocks.SocksAtypDomain, metadata.Host.toArray(), metadata.DstPort)
            case constant.AddrType.AtypIPv4 =>
                return (shadowsocks.SocksAtypIPv4, metadata.DstIP.AsSlice(), metadata.DstPort)
            case _ =>
                return (shadowsocks.SocksAtypIPv6, metadata.DstIP.AsSlice(), metadata.DstPort)
        }
    }

    // StreamConnContext implements C.ProxyAdapter
    public func StreamConnContext(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        let _ = ctx
        let (atyp, addr, port) = metadataToTarget(metadata)
        let header = shadowsocks.WriteSocksTarget(atyp, addr, port)
        var raw = c
        if (option.Plugin == "v2ray-plugin") {
            let host = pluginHost(option.PluginOpts)
            let path = if (option.PluginOpts.Path != "") { option.PluginOpts.Path } else { "/" }
            var wsConn = c
            if (option.PluginOpts.TLS) {
                let alpn = ArrayList<String>()
                alpn.add("http/1.1")
                let (tc, te) = wrapTLSClient(wsConn, host, option.PluginOpts.SkipCertVerify, alpn,
                    nameCertVerify: option.PluginOpts.NameCertVerify,
                    certPem: option.PluginOpts.Certificate, keyPem: option.PluginOpts.PrivateKey,
                    fingerprint: option.PluginOpts.Fingerprint)
                if (te.isSome()) {
                    return (c, te)
                }
                wsConn = tc
            }
            let (wc, we) = v2ws.NewV2rayObfs(wsConn, host, path,
                option.PluginOpts.Headers, option.PluginOpts.Mux,
                httpUpgrade: option.PluginOpts.V2rayHttpUpgrade)
            if (we.isSome()) {
                return (c, we)
            }
            raw = wc.getOrThrow()
        }
        // gost-plugin（websocket）：WS 帧 + 可选 smux(v1) + 可选 ?ed= 早期数据
        if (option.Plugin == "gost-plugin") {
            let gopt = gost.GostWsOption()
            gopt.host = pluginHost(option.PluginOpts)
            gopt.path = option.PluginOpts.Path
            gopt.headers = option.PluginOpts.Headers
            gopt.mux = option.PluginOpts.Mux
            // 上游 shadowsocks.go:378 —— gost-plugin 关 smux keepalive。
            gopt.muxKeepAliveDisabled = true
            var wsConn = c
            if (option.PluginOpts.TLS) {
                let alpn = ArrayList<String>()
                alpn.add("http/1.1")
                let (tc, te) = wrapTLSClient(wsConn, gost.GostWsServerName(gopt),
                    option.PluginOpts.SkipCertVerify, alpn,
                    nameCertVerify: option.PluginOpts.NameCertVerify,
                    certPem: option.PluginOpts.Certificate, keyPem: option.PluginOpts.PrivateKey,
                    fingerprint: option.PluginOpts.Fingerprint)
                if (te.isSome()) {
                    return (c, te)
                }
                wsConn = tc
            }
            let (wc, we) = gost.StreamGostWebsocket(wsConn, gopt)
            if (we.isSome()) {
                return (c, we)
            }
            raw = wc
        }
        // shadow-tls：真实 TLS + HMAC（v1 直通 / v2 前缀 / v3 sessionID 内嵌 + 逐记录链）
        if (option.Plugin == "shadow-tls") {
            let host = if (option.PluginOpts.Host != "") { option.PluginOpts.Host } else { option.Server }
            // 上游 client.go:53-62 NewConfig：version==0 才映射成 2，其余走
            // checkVersion（<1 或 >3 直接报 shadow-tls: unknown protocol version: %d）。
            let version = if (option.PluginOpts.Version == 0) { 2 } else { option.PluginOpts.Version }
            if (version < 1 || version > 3) {
                return (c, Some(Exception("shadow-tls: unknown protocol version: ${version}")))
            }
            if (version == 3) {
                // 上游 client.go:104-139 + shadowsocks.go:404-415：v3 的 TLS 握手是
                // uTLS + SessionIDGenerator，握手后数据面回到**裸 conn** 的
                // verifiedConn；client-fingerprint 来自 proxy 级字段而非 plugin-opts。
                // ss 的 shadowTLSOption 没有 strict-mode 键（上游只在入站侧用 strict），
                // 故恒传 false。
                let co = stls.StlsClientOption()
                co.Password = option.PluginOpts.Password
                co.Host = host
                co.ClientFingerprint = option.ClientFingerprint
                co.SkipCertVerify = option.PluginOpts.SkipCertVerify
                // 上游 shadowsocks.go:417-421：alpn 键缺席时补 shadowtls.DefaultALPN。
                // v3 的 CH 走 uTLS 模板，只有恰为 WsALPN 时才改写 ALPN 扩展
                // （见 transport/shadowtls/client.cj 的说明）。
                co.ALPN = if (option.PluginOpts.ALPN.size > 0) {
                    option.PluginOpts.ALPN.toArray()
                } else {
                    stls.stlsDefaultAlpn
                }
                let (vc, ve) = stls.StlsClientV3(c, co)
                if (ve.isSome()) {
                    return (c, ve)
                }
                raw = vc.getOrThrow()
            } else {
                let alpn = ArrayList<String>()
                // 上游 shadowsocks.go:417-421：alpn 键出现过就用用户的值，否则 DefaultALPN。
                if (option.PluginOpts.ALPN.size > 0) {
                    for (p in option.PluginOpts.ALPN) {
                        alpn.add(p)
                    }
                } else {
                    for (p in stls.stlsDefaultAlpn) {
                        alpn.add(p)
                    }
                }
                // 上游 client.go:164-166：v1 只支持 TLS1.2。TLS1.3 的客户端 Finished
                // 混在 application_data 记录里，上游 v1 中继会判成
                // "unexpected TLS record type: 23" 而直接拒绝。
                let maxVer = if (version == 1) { Int64(0x0303) } else { Int64(0) }
                let hashConn = stls.HashReadConn(c, option.PluginOpts.Password)
                let (tlsConn, te) = wrapTLSClient(hashConn, host,
                    option.PluginOpts.SkipCertVerify, alpn,
                    nameCertVerify: option.PluginOpts.NameCertVerify,
                        certPem: option.PluginOpts.Certificate, keyPem: option.PluginOpts.PrivateKey,
                        fingerprint: option.PluginOpts.Fingerprint, maxVersion: maxVer)
                if (te.isSome()) {
                    return (c, te)
                }
                // TLS 只负责握手（顺带让 HashReadConn 统计出 HMAC）；数据面按上游
                // 一样回到**原始 conn** 上的明文假 TLS 记录——若继续走 TLS 会话，
                // 8 字节前缀会被加密，真 shadow-tls 服务端只能判成 fallback。
                // 交接前必须先吃掉 TLS1.3 票证（对齐 Go crypto/tls 在 Handshake() 内
                // 读完 NewSessionTicket 的行为），否则它会以 23 号记录留在裸 conn 上，
                // 被首条假记录解析器当成数据。
                tls.HandoffPlainClient(tlsConn)
                let sum8 = hashConn.Sum8()
                raw = stls.ShadowTLSClientConn(c, sum8, version)
            }
        }
        // simple-obfs：ss 加密前包裹原始 TCP（仅插件 obfs；其余插件构造期已拒绝）
        if (option.Plugin == "obfs") {
            let host = pluginHost(option.PluginOpts)
            match (option.PluginOpts.Mode) {
                case "http" =>
                    raw = obfs.HTTPObfsClient(c, host, option.Port.toString())
                case "tls" =>
                    raw = obfs.TLSObfsClient(c, host)
                case _ =>
                    return (c, Some(Exception("ss obfs: unsupported mode '${option.PluginOpts.Mode}'")))
            }
        }
        if (let Some(m) <- method2022) {
            // 2022-blake3：EIH + 固定/变量块握手内联目标地址
            let (sc, serr) = shadowsocks.SS2022Dial(raw, m, header)
            if (serr.isSome()) {
                return (c, serr)
            }
            return (sc.getOrThrow(), None)
        }
        let cc = cipher.StreamConn(raw)
        // 首载荷 = SOCKS5 格式目标地址（sing-shadowsocks2 DialConn 语义）
        let (_, err) = cc.Write(header, 0, header.size)
        if (err.isSome()) {
            return (c, err)
        }
        return (cc, None)
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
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
        let (serverAddr, serr) = resolveUDPAddr(ctx, "udp", addrV, constant.DNSPrefer.IPv4Prefer)
        if (serr.isSome()) {
            throw serr.getOrThrow()
        }
        let pc: net.PacketConn = try {
            dialerV.ListenPacket(ctx, "udp", "", netip.AddrPortFrom(serverAddr.IP, serverAddr.Port))
        } catch (e: Exception) {
            throw e
        }
        if (let Some(m) <- method2022) {
            return NewPacketConn(shadowsocks.SS2022UDPConn(pc, serverAddr, m), this)
        }
        return NewPacketConn(ssPacketConn(pc, serverAddr, cipher), this)
    }

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }
}

public func NewShadowSocks(option: ShadowSocksOption): (ShadowSocks, Option<Exception>) {
    let addr = net.JoinHostPort(option.Server, option.Port.toString())
    // 插件：simple-obfs（obfs）、v2ray-plugin、gost-plugin、shadow-tls；其余拒绝 [-]
    if (option.Plugin != "" && option.Plugin != "obfs" && option.Plugin != "v2ray-plugin" &&
        option.Plugin != "gost-plugin" && option.Plugin != "shadow-tls") {
        return (ShadowSocks(BaseOption(), ShadowSocksOption(),
            Base(BaseOption()).DialOptions(), shadowsocks.newBlankCipher(), None),
            Some(Exception("ss outbound plugin '${option.Plugin}' is not supported [-]")))
    }
    if (option.Plugin == "obfs" && option.PluginOpts.Mode != "http" &&
        option.PluginOpts.Mode != "tls") {
        return (ShadowSocks(BaseOption(), ShadowSocksOption(),
            Base(BaseOption()).DialOptions(), shadowsocks.newBlankCipher(), None),
            Some(Exception("ss ${addr} obfs mode error: ${option.PluginOpts.Mode} [-]")))
    }
    // 上游：v2ray/gost 两个 plugin-opts 都要求 mode == "websocket"（缺省即报错）
    if ((option.Plugin == "v2ray-plugin" || option.Plugin == "gost-plugin") &&
        option.PluginOpts.Mode != "websocket") {
        return (ShadowSocks(BaseOption(), ShadowSocksOption(),
            Base(BaseOption()).DialOptions(), shadowsocks.newBlankCipher(), None),
            Some(Exception("ss ${addr} obfs mode error: ${option.PluginOpts.Mode} [-]")))
    }
    // [-] UDPOverTCP（sing uot）：构造期拒绝
    if (option.UDPOverTCP) {
        return (ShadowSocks(BaseOption(), ShadowSocksOption(),
            Base(BaseOption()).DialOptions(), shadowsocks.newBlankCipher(), None),
            Some(Exception("ss outbound udp-over-tcp is not supported [-]")))
    }

    var method2022: Option<shadowsocks.Method2022> = None
    var cipher = shadowsocks.newBlankCipher()
    if (option.Cipher.startsWith("2022-blake3-")) {
        let (m, merr) = shadowsocks.NewSS2022WithPassword(option.Cipher, option.Password)
        if (merr.isSome()) {
            return (ShadowSocks(BaseOption(), ShadowSocksOption(),
                Base(BaseOption()).DialOptions(), shadowsocks.newBlankCipher(), None),
                Some(Exception("ss ${addr} cipher: ${option.Cipher} initialize error: ${merr.getOrThrow().message}")))
        }
        method2022 = m
    } else {
        let (c, cerr) = shadowsocks.PickCipher(option.Cipher, Array<Byte>(0, repeat: 0),
            option.Password)
        if (cerr.isSome()) {
            return (ShadowSocks(BaseOption(), ShadowSocksOption(),
                Base(BaseOption()).DialOptions(), shadowsocks.newBlankCipher(), None),
                Some(Exception("ss ${addr} cipher: ${option.Cipher} initialize error: ${cerr.getOrThrow().message}")))
        }
        cipher = c
    }

    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = addr
    opt.Type = constant.AdapterType.Shadowsocks
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    let dOpts = Base(opt).DialOptions()
    return (ShadowSocks(opt, option, dOpts, cipher, method2022), None)
}

public class ShadowSocksOption {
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
    @Tag["cipher"]
    public var Cipher: String = ""
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["plugin,omitempty"]
    public var Plugin: String = ""
    @Tag["plugin-opts,omitempty"]
    public var PluginOpts: ShadowSocksObfsOption = ShadowSocksObfsOption()
    @Tag["udp-over-tcp,omitempty"]
    public var UDPOverTCP: Bool = false
    // 上游 shadowsocks.go:55 —— client-fingerprint 是 **proxy 级**字段，
    // 不在 plugin-opts 里（shadowTLSOption 结构体没有该键）。
    @Tag["client-fingerprint,omitempty"]
    public var ClientFingerprint: String = ""

    public init() {
    }
}

// ShadowSocksObfsOption：simple-obfs 插件选项（plugin-opts）。
public class ShadowSocksObfsOption {
    @Tag["mode,omitempty"]
    public var Mode: String = ""
    @Tag["host,omitempty"]
    public var Host: String = ""
    @Tag["path,omitempty"]
    public var Path: String = ""
    @Tag["tls,omitempty"]
    public var TLS: Bool = false
    @Tag["skip-cert-verify,omitempty"]
    public var SkipCertVerify: Bool = false
    @Tag["name-cert-verify,omitempty"]
    public var NameCertVerify: String = ""
    @Tag["certificate,omitempty"]
    public var Certificate: String = ""
    @Tag["private-key,omitempty"]
    public var PrivateKey: String = ""
    @Tag["fingerprint,omitempty"]
    public var Fingerprint: String = ""
    // 上游 v2rayObfsOption/gostObfsOption 均以 Mux: true 起步（structure 解码只在缺省时保留），
    // 故缺省开启；显式 mux: false 才关。
    @Tag["mux,omitempty"]
    public var Mux: Bool = true
    @Tag["headers,omitempty"]
    public var Headers: HashMap<String, String> = HashMap<String, String>()
    @Tag["v2ray-http-upgrade,omitempty"]
    public var V2rayHttpUpgrade: Bool = false
    @Tag["v2ray-http-upgrade-fast-open,omitempty"]
    public var V2rayHttpUpgradeFastOpen: Bool = false
    @Tag["password,omitempty"]
    public var Password: String = ""
    @Tag["version,omitempty"]
    public var Version: Int64 = 2
    // 上游 shadowsocks.go:105 shadowTLSOption.ALPN。structure 解码的语义是"键出现过
    // 就非 nil"（哪怕值是空数组），所以这里用空列表表示"键缺席"，由调用方补
    // shadowtls.DefaultALPN（上游 shadowsocks.go:417-421）。
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()

    public init() {
    }
}

// ssPacketConn：ss UDP 数据报包装（对照 Go outbound ListenPacketContext 的
// method.DialPacketConn + shadowaead/shadowstream PacketConn 组合语义）。
// 写方向：Pack(SOCKS5 目标地址 + payload) → 发往 ss 服务器；
// 读方向：Unpack 后解析回包头中的来源 socksaddr，payload 拷回调用方缓冲。
class ssPacketConn <: net.PacketConn {
    private let pc: net.PacketConn
    private let rAddr: net.Addr
    private let cipher: shadowsocks.Cipher

    init(pc: net.PacketConn, rAddr: net.Addr, cipher: shadowsocks.Cipher) {
        this.pc = pc
        this.rAddr = rAddr
        this.cipher = cipher
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        let (atyp, addrBytes, port) = udpAddrToTarget(addr)
        if (atyp == 0) {
            return (0, Some(Exception("parse ss udp target error")))
        }
        let header = shadowsocks.WriteSocksTarget(atyp, addrBytes, port)
        let plain = Array<Byte>(header.size + length, repeat: 0)
        for (i in 0..header.size) {
            plain[i] = header[i]
        }
        for (i in 0..length) {
            plain[header.size + i] = buffer[offset + i]
        }
        let (pkt, perr) = cipher.PackPacket(plain)
        if (perr.isSome()) {
            return (0, perr)
        }
        let (_, werr) = pc.WriteTo(pkt, 0, pkt.size, rAddr)
        if (werr.isSome()) {
            return (0, werr)
        }
        return (length, None)
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        let (n, from, e) = pc.ReadFrom(buffer, offset, length)
        if (e.isSome()) {
            return (0, from, e)
        }
        let pkt = Array<Byte>(n, repeat: 0)
        for (i in 0..n) {
            pkt[i] = buffer[offset + i]
        }
        let (plain, uerr) = cipher.UnpackPacket(pkt)
        if (uerr.isSome()) {
            return (0, from, uerr)
        }
        let (target, perr) = shadowsocks.ParseSocksTarget(plain)
        if (perr.isSome()) {
            return (0, from, perr)
        }
        // 回包来源地址：回包头 socksaddr（IP 型）→ UDPAddr；域型回退服务器地址
        var srcAddr = from
        if (target.Atyp == shadowsocks.SocksAtypIPv4 || target.Atyp == shadowsocks.SocksAtypIPv6) {
            let ipOpt = netip.AddrFromSlice(target.Addr)
            if (ipOpt.isSome()) {
                srcAddr = net.UDPAddr(ipOpt.getOrThrow(), target.Port)
            }
        }
        let payload = target.Rest
        for (i in 0..payload.size) {
            buffer[offset + i] = payload[i]
        }
        return (payload.size, srcAddr, None)
    }

    public func LocalAddr(): net.Addr {
        return pc.LocalAddr()
    }

    public func Close(): Unit {
        pc.Close()
    }

    public func SetDeadline(t: Int64): Unit {
        pc.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        pc.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        pc.SetWriteDeadline(t)
    }
}

// udpAddrToTarget：net.Addr → ss 目标三元组（IP 型；atyp=0 表示无法解析）。
func udpAddrToTarget(addr: net.Addr): (Byte, Array<Byte>, UInt16) {
    if (addr is net.UDPAddr) {
        let ua = (addr as net.UDPAddr).getOrThrow()
        if (ua.IP.IsValid() && ua.IP.Is4()) {
            return (shadowsocks.SocksAtypIPv4, ua.IP.AsSlice(), ua.Port)
        }
        if (ua.IP.IsValid()) {
            return (shadowsocks.SocksAtypIPv6, ua.IP.AsSlice(), ua.Port)
        }
    }
    return (0, Array<Byte>(0, repeat: 0), UInt16(0))
}

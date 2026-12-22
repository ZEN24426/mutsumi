package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/socks5.go。
// 差异：
//   - TLS：StreamConnContext/ListenPacketContext 已接
//     mutsumi_core.component.tls（批 33）：ServerName=option.Server
//     （上游无 SNI 覆盖字段）、SkipCertVerify 直映射、无 ALPN；
//     [-] fingerprint/name-cert-verify/certificate/private-key
//     字段保留解码不消费；
//   - clientHandshakeContext 的 N.SetupContextForConn [-]（direct.cj 先例，
//     ctx.Done() 级 deadline 注入不接线）；
//   - Base 无 dialer 字段：NewSocks5 经 BasicOption.NewDialer(DialOptions())
//     构造 constant.Dialer 存入 dialerV（覆盖 DialerForAPI/DialerProxy 优先级）；
//   - UDP 关联终止守护：io.Copy(io.Discard, c) [-]（common/io 无 Copy/Discard），
//     改为裸 Read 循环直到对端关闭再关闭 UDP socket，RFC1928 语义等价。

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.dialer
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

public class Socks5 <: Base {
    private let option: Socks5Option
    private let user: String
    private let pass: String
    private let dialerV: constant.Dialer

    init(baseOpt: BaseOption, option: Socks5Option, dOpts: Array<dialer.DialOption>) {
        super(baseOpt)
        this.option = option
        this.user = option.UserName
        this.pass = option.Password
        this.dialerV = option.Basic.NewDialer(dOpts)
    }

    // clientUser：非空用户名时构造 socks5.User（对照 Go StreamConnContext 内联段）。
    private func clientUser(): Option<socks5.User> {
        if (user != "") {
            return Some(socks5.User(user, pass))
        }
        return None
    }

    // tlsWrap：TLS 出站包裹（对照上游 tls.Client(c, ss.tlsConfig)；
    // ServerName=option.Server——上游无 SNI 覆盖字段）。
    private func tlsWrap(c: net.Conn): (net.Conn, Option<Exception>) {
        if (!option.TLS) {
            return (c, None)
        }
        return wrapTLSClient(c, option.Server, option.SkipCertVerify, emptyAlpn(),
            nameCertVerify: option.NameCertVerify,
            certPem: option.Certificate, keyPem: option.PrivateKey,
            fingerprint: option.Fingerprint)
    }

    // StreamConnContext implements C.ProxyAdapter
    public func StreamConnContext(ctx: context.Context, c: net.Conn, metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        let (conn, terr) = tlsWrap(c)
        if (terr.isSome()) {
            return (c, terr)
        }
        let (_, err) = socks5.ClientHandshake(conn, socks5.Addr(serializesSocksAddr(metadata)), socks5.CmdConnect, clientUser())
        if (err.isSome()) {
            return (conn, err)
        }
        return (conn, None)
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
            throw err.getOrThrow()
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

        // TLS 包裹（对照上游 ListenPacketContext 的 tls.Client 分支）
        let (tc, terr) = tlsWrap(c)
        if (terr.isSome()) {
            safeConnClose(c, terr)
            throw Exception("${addrV} connect error: ${terr.getOrThrow().message}")
        }

        let udpAssociateAddr = socks5.AddrFromStdAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), UInt16(0)))
        let (bindOpt, herr) = socks5.ClientHandshake(tc, udpAssociateAddr, socks5.CmdUDPAssociate, clientUser())
        if (herr.isSome()) {
            safeConnClose(tc, herr)
            throw Exception("client hanshake error: ${herr.getOrThrow().message}")
        }
        let bindAddr = bindOpt.getOrThrow()

        // Support unspecified UDP bind address.
        let udpAOpt = bindAddr.UDPAddr()
        if (udpAOpt.isNone()) {
            safeConnClose(tc, Some(Exception("x")))
            throw Exception("invalid UDP bind address")
        }
        var bindUDPAddr = udpAOpt.getOrThrow()
        if (bindUDPAddr.IP.IsUnspecified()) {
            let (serverAddr, serr) = resolveUDPAddr(ctx, "udp", addrV, constant.DNSPrefer.IPv4Prefer)
            if (serr.isSome()) {
                safeConnClose(tc, serr)
                throw serr.getOrThrow()
            }
            bindUDPAddr = net.UDPAddr(serverAddr.IP, bindUDPAddr.Port)
        }

        let pc: net.PacketConn = try {
            dialerV.ListenPacket(ctx, "udp", "", netip.AddrPortFrom(bindUDPAddr.IP, bindUDPAddr.Port))
        } catch (e: Exception) {
            safeConnClose(tc, Some(e))
            throw e
        }

        // UDP 关联终止守护：TCP 断开 → 关闭 UDP socket（RFC1928）。
        let tcpConn = tc
        let udpPc = pc
        spawn {
            let buf = Array<Byte>(4096, repeat: 0)
            while (true) {
                let (n, e) = tcpConn.Read(buf, 0, 4096)
                if (e.isSome() || n <= 0) {
                    break
                }
            }
            try {
                tcpConn.Close()
            } catch (e: Exception) {
                // 已关闭（socksPacketConn.Close 竞态）——幂等
            }
            try {
                udpPc.Close()
            } catch (e: Exception) {
                // 同上
            }
        }

        return NewPacketConn(socksPacketConn(pc, bindUDPAddr, tc), this)
    }

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }
}

public func NewSocks5(option: Socks5Option): (Socks5, Option<Exception>) {
    // TLS 已接（批 33，StreamConnContext/ListenPacketContext 运行时分支）
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.Socks5
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    // DialOptions 依赖 Base 字段：临时 Base 复用同一推导逻辑（避免在 init
    // 完成前访问 this；dialer options 与正式实例等价——仅读 BaseOption 值）
    let dOpts = Base(opt).DialOptions()
    return (Socks5(opt, option, dOpts), None)
}

public class Socks5Option {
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
    @Tag["tls,omitempty"]
    public var TLS: Bool = false
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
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

    public init() {
    }
}

// socksPacketConn：UDP ASSOCIATE 数据报包装（对照 Go socksPacketConn）。
// 写方向：EncodeUDPPacket(ParseAddrToSocksAddr(addr), b) → 发往 rAddr；
// 读方向：DecodeUDPPacket 拆出 (来源, payload)，payload 拷回调用方缓冲。
class socksPacketConn <: net.PacketConn {
    private let pc: net.PacketConn
    private let rAddr: net.Addr
    private let tcpConn: net.Conn

    init(pc: net.PacketConn, rAddr: net.Addr, tcpConn: net.Conn) {
        this.pc = pc
        this.rAddr = rAddr
        this.tcpConn = tcpConn
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        let addrOpt = socks5.ParseAddrToSocksAddr(addr)
        if (addrOpt.isNone()) {
            return (0, Some(Exception("parse socks addr error")))
        }
        let (packet, eerr) = socks5.EncodeUDPPacket(addrOpt.getOrThrow(), buffer[offset..offset + length])
        if (eerr.isSome()) {
            return (0, eerr)
        }
        let (_, werr) = pc.WriteTo(packet, 0, packet.size, rAddr)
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
        let (addrOpt, payload, derr) = socks5.DecodeUDPPacket(buffer[offset..offset + n])
        if (derr.isSome()) {
            return (0, from, derr)
        }
        let udpAddr = addrOpt.getOrThrow().UDPAddr()
        if (udpAddr.isNone()) {
            return (0, from, Some(Exception("parse udp addr error")))
        }
        var i: Int64 = 0
        while (i < payload.size) {
            buffer[offset + i] = payload[i]
            i += 1
        }
        return (payload.size, udpAddr.getOrThrow(), None)
    }

    public func LocalAddr(): net.Addr {
        return pc.LocalAddr()
    }

    public func Close(): Unit {
        tcpConn.Close()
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

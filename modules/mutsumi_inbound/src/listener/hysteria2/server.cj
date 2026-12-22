package mutsumi_inbound.listener.hysteria2

// 对齐 mihomo listener/sing_hysteria2（服务端）：
// 纯仓颉 QUIC 服务端 + Hysteria2 H3 会话（认证/TCP/UDP），经 onTcp/onUdp
// 接入 tunnel.HandleTCPConn / HandleUDPPacket。

import std.collection.HashMap
import std.convert.*
import std.net.{IPAddress, IPSocketAddress}

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.utils.StringToBps
import mutsumi_core.component.quic
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_log.log
import mutsumi_proto.transport.hysteria2

class HyUdpPacket <: constant.UDPPacket {
    private let payload: Array<Byte>
    private let reply: (Array<Byte>) -> Unit
    private let src: net.Addr

    init(payload: Array<Byte>, reply: (Array<Byte>) -> Unit, src: net.Addr) {
        this.payload = payload
        this.reply = reply
        this.src = src
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        this.reply(b)
        return (b.size, None)
    }

    public func Drop(): Unit {
    }

    public func LocalAddr(): net.Addr {
        return this.src
    }
}

class Hy2QuicHandler <: quic.QuicServerHandler {
    private let options: hysteria2.Hysteria2ServerOptions
    private let tunnel: constant.Tunnel
    private let additions: Array<inbound.Addition>
    private let info: LC.Hysteria2Server
    private var udpEnabled: Bool = true

    init(options: hysteria2.Hysteria2ServerOptions, tunnel: constant.Tunnel,
        additions: Array<inbound.Addition>, info: LC.Hysteria2Server) {
        this.options = options
        this.tunnel = tunnel
        this.additions = additions
        this.info = info
    }

    public func OnConnection(conn: quic.QuicServerConn): Unit {
        let peer = conn.RemoteAddress()
        let tunnel = this.tunnel
        let additions = this.additions
        let udpEnabled = this.udpEnabled
        let tcHandler = { tc: net.Conn, addr: String, user: String =>
            let md = buildMetadata(addr, peer, user, additions)
            md.NetWork = constant.NetWork.TCP
            tunnel.HandleTCPConn(tc, md)
        }
        let udpHandler = { sid: UInt32, pid: UInt16, addr: String, data: Array<Byte>,
            reply: (Array<Byte>) -> Unit =>
            if (udpEnabled) {
                let _ = pid
                // NAT 键必须按 hy2 会话分开：同一条 QUIC 连接上的所有会话共享同一个对端地址，
                // 只拿对端地址当键会把并发会话并成一条出站连接，回包全写回最后处理的那个会话
                // （对齐 Go listener/sing/sing.go 的 N.NewCustomAddr(Type, handlerId:key, src)）。
                let snat = net.NewCustomAddr(constant.Type.HYSTERIA2.toString(), "${peer}:${sid}",
                    hysteria2.Hy2ServerAddrV(peer))
                let pkt = HyUdpPacket(data, reply, snat)
                let md = buildMetadata(addr, peer, "", additions)
                md.NetWork = constant.NetWork.UDP
                tunnel.HandleUDPPacket(pkt, md)
            }
        }
        let sess = hysteria2.Hysteria2ServerSession(conn, this.options, tcHandler, udpHandler)
        sess.Run()
    }

    func buildMetadata(addr: String, peer: String, user: String,
        additions: Array<inbound.Addition>): constant.Metadata {
        let md = constant.Metadata()
        md.Type = constant.Type.HYSTERIA2
        md.SetRemoteAddress(addr)
        md.InUser = user
        inbound.ApplyAdditions(md, additions)
        inbound.ApplyAdditions(md, [inbound.WithSrcAddr(hysteria2.Hy2ServerAddrV(peer))])
        return md
    }
}

public class Listener <: constant.Listener {
    private let l: quic.QuicServerListener
    private let addr: String

    init(l: quic.QuicServerListener, addr: String) {
        this.l = l
        this.addr = addr
    }

    public func RawAddress(): String {
        return this.addr
    }

    public func Address(): String {
        return this.addr
    }

    public func Close(): Unit {
        this.l.Close()
    }
}

public func New(config: LC.Hysteria2Server, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    let _ = lc
    let hostPort = net.SplitHostPort(config.Listen)
    var host = hostPort.Host
    if (host == "") {
        host = "0.0.0.0"
    }
    let portOpt = Int64.tryParse(hostPort.Port)
    if (portOpt.isNone()) {
        return (None, Some(Exception("invalid hysteria2 listen port: ${config.Listen}")))
    }
    let port = UInt16(portOpt.getOrThrow())

    let opts = quic.QuicServerOptions()
    opts.certPem = config.Certificate
    opts.keyPem = config.PrivateKey
    if (config.ALPN.size > 0) {
        opts.alpn = config.ALPN[0]
    }
    if (config.Obfs == "salamander" || config.Obfs == "gecko") {
        opts.obfsType = config.Obfs
        opts.obfsPassword = config.ObfsPassword.toArray()
        if (config.ObfsMinPacketSize > 0) {
            opts.geckoMinPacket = config.ObfsMinPacketSize
        }
        if (config.ObfsMaxPacketSize > 0) {
            opts.geckoMaxPacket = config.ObfsMaxPacketSize
        }
    }
    if (config.MaxIdleTime > 0) {
        opts.maxIdleTimeoutMs = config.MaxIdleTime * 1000
    }
    if (config.ClientAuthType != "" && config.ClientAuthType != "no-client-cert" &&
        config.ClientAuthCert != "") {
        opts.clientCaPem = config.ClientAuthCert
        opts.requireClientCert = config.ClientAuthType == "require"
    }

    let ho = hysteria2.Hysteria2ServerOptions()
    for ((u, p) in config.Users) {
        ho.users.add(u, p)
    }
    ho.udp = true
    ho.masquerade = config.Masquerade
    ho.upBps = StringToBps(config.Up)
    ho.downBps = StringToBps(config.Down)
    ho.ignoreClientBandwidth = config.IgnoreClientBandwidth

    let handler = Hy2QuicHandler(ho, tunnel, additions, config)
    let addr = IPSocketAddress(IPAddress.parse(host), port)
    let l = quic.QuicServerListener(addr, opts, handler)
    if (let Some(e) <- l.Start()) {
        return (None, Some(e))
    }
    log.Infoln("Hysteria2 server listening at: ${config.Listen}")
    return (Some(Listener(l, config.Listen)), None)
}
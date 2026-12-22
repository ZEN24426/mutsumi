package mutsumi_inbound.listener.tuic

// TUIC v5 服务端入站（对齐 mihomo listener/tuic/server.go）。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.net.{IPAddress, IPSocketAddress}

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.net
import mutsumi_core.component.quic
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_log.log
import mutsumi_proto.transport.tuic

class TuicQuicHandler <: quic.QuicServerHandler {
    private let options: tuic.TuicServerOptions
    private let tunnel: constant.Tunnel
    private let additions: Array<inbound.Addition>

    init(options: tuic.TuicServerOptions, tunnel: constant.Tunnel,
        additions: Array<inbound.Addition>) {
        this.options = options
        this.tunnel = tunnel
        this.additions = additions
    }

    public func OnConnection(conn: quic.QuicServerConn): Unit {
        let peer = conn.RemoteAddress()
        let tunnel = this.tunnel
        let additions = this.additions
        let tcpHandler = { tc: net.Conn, addr: String, user: String =>
            let md = buildMetadata(addr, peer, user, additions, constant.NetWork.TCP)
            tunnel.HandleTCPConn(tc, md)
        }
        let udpHandler = { assocId: UInt16, addr: String, data: Array<Byte>,
            reply: (String, Array<Byte>) -> Unit =>
            let _ = assocId
            let pkt = tuic.TuicUdpPacket(data, reply, tuic.TuicAddrV(peer))
            let md = buildMetadata(addr, peer, "", additions, constant.NetWork.UDP)
            tunnel.HandleUDPPacket(pkt, md)
        }
        let sess = tuic.TuicServerSession(conn, this.options, tcpHandler, udpHandler)
        sess.Run()
    }

    func buildMetadata(addr: String, peer: String, user: String,
        additions: Array<inbound.Addition>, network: constant.NetWork): constant.Metadata {
        let md = constant.Metadata()
        md.NetWork = network
        md.Type = constant.Type.TUIC
        md.SetRemoteAddress(addr)
        md.InUser = user
        inbound.ApplyAdditions(md, additions)
        inbound.ApplyAdditions(md, [inbound.WithSrcAddr(tuic.TuicAddrV(peer))])
        return md
    }
}

public class Listener <: constant.Listener {
    private let listeners: ArrayList<quic.QuicServerListener>
    private let addr: String

    init(listeners: ArrayList<quic.QuicServerListener>, addr: String) {
        this.listeners = listeners
        this.addr = addr
    }

    public func RawAddress(): String {
        return this.addr
    }

    public func Address(): String {
        return this.addr
    }

    public func Close(): Unit {
        for (l in this.listeners) {
            l.Close()
        }
    }
}

func parseUuidKey(text: String): Option<String> {
    return tuic.NormalizeUuid(text)
}

public func New(config: LC.TuicServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    let _ = lc
    let opts = quic.QuicServerOptions()
    opts.certPem = config.Certificate
    opts.keyPem = config.PrivateKey
    if (config.ALPN.size > 0) {
        opts.alpn = config.ALPN[0]
    } else {
        opts.alpn = "h3"
    }
    if (config.MaxIdleTime > 0) {
        opts.maxIdleTimeoutMs = config.MaxIdleTime
    } else {
        opts.maxIdleTimeoutMs = 15000
    }
    if (config.ClientAuthType != "" && config.ClientAuthType != "no-client-cert" &&
        config.ClientAuthCert != "") {
        opts.clientCaPem = config.ClientAuthCert
        opts.requireClientCert = config.ClientAuthType == "require"
    }

    let topts = tuic.TuicServerOptions()
    topts.udp = true
    if (config.AuthenticationTimeout > 0) {
        topts.authTimeoutMs = config.AuthenticationTimeout
    }
    topts.maxDatagramPayload = 1000
    if (config.MaxUdpRelayPacketSize > 0 && config.MaxUdpRelayPacketSize < 1000) {
        topts.maxDatagramPayload = config.MaxUdpRelayPacketSize
    }
    for ((k, v) in config.Users) {
        match (parseUuidKey(k)) {
            case Some(hex) => topts.users.add(hex, v)
            case None => ()
        }
    }
    let handler = TuicQuicHandler(topts, tunnel, additions)
    let created = ArrayList<quic.QuicServerListener>()
    for (part in config.Listen.split(",")) {
        let item = part.trimAscii()
        if (item.isEmpty()) {
            continue
        }
        let hp = try { net.SplitHostPort(item) } catch (e: Exception) {
            return (None, Some(e))
        }
        var host = hp.Host
        if (host == "") { host = "0.0.0.0" }
        let portOpt = Int64.tryParse(hp.Port)
        if (portOpt.isNone()) {
            return (None, Some(Exception("invalid tuic listen port: ${item}")))
        }
        let port = UInt16(portOpt.getOrThrow())
        let l = quic.QuicServerListener(IPSocketAddress(IPAddress.parse(host), port), opts, handler)
        if (let Some(e) <- l.Start()) {
            return (None, Some(e))
        }
        created.add(l)
    }
    if (created.size == 0) {
        return (None, Some(Exception("tuic: empty listen address")))
    }
    log.Infoln("TUIC server listening at: ${config.Listen}")
    return (Some(Listener(created, config.Listen)), None)
}
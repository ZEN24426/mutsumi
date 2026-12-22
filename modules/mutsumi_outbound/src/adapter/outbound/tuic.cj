package mutsumi_outbound.adapter.outbound

// TUIC v5 出站（QUIC + TLS exporter 认证 + Connect 流 + DATAGRAM）。

import std.collection.ArrayList
import std.convert.*
import std.sync.Mutex

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_log.log.Warnln
import mutsumi_proto.transport.tuic as tuic

class TuicOutAddr <: net.ProxyAddr {
    private let text: String

    init(text: String) {
        this.text = text
    }

    public func Network(): String {
        return "tuic"
    }

    public func ProxyKind(): String {
        return "tuic"
    }

    public override func toString(): String {
        return text
    }
}

class TuicPacketConn <: net.PacketConn {
    private let inner: tuic.TuicUDPConn
    private let remote: String
    private let local: net.Addr

    init(inner: tuic.TuicUDPConn, remote: String) {
        this.inner = inner
        this.remote = remote
        this.local = TuicOutAddr("")
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        var tries = 0
        while (tries < 500) {
            if (let Some(data) <- inner.Receive()) {
                let n = min(Int64(data.size), length)
                for (i in 0..n) { buffer[offset + i] = data[i] }
                return (n, TuicOutAddr(remote), None)
            }
            tries += 1
            sleep(Duration.millisecond * 10)
        }
        return (0, local, Some(net.NetTimeoutException("tuic udp timeout")))
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        let data = Array<Byte>(length, repeat: 0)
        for (i in 0..length) { data[i] = buffer[offset + i] }
        if (inner.Send(data)) {
            return (length, None)
        }
        return (0, Some(Exception("tuic udp write failed")))
    }

    public func LocalAddr(): net.Addr {
        return local
    }

    public func SetDeadline(t: Int64): Unit {
    }

    public func SetReadDeadline(t: Int64): Unit {
    }

    public func SetWriteDeadline(t: Int64): Unit {
    }

    public func Close(): Unit {
        inner.Close()
    }
}

public class TuicOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 443
    @Tag["uuid,omitempty"]
    public var UUID: String = ""
    @Tag["password,omitempty"]
    public var Password: String = ""
    @Tag["sni,omitempty"]
    public var SNI: String = ""
    @Tag["skip-cert-verify,omitempty"]
    public var SkipCertVerify: Bool = false
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
    @Tag["udp-relay-mode,omitempty"]
    public var UDPRelayMode: String = ""
    @Tag["heartbeat-interval,omitempty"]
    public var HeartbeatInterval: Int64 = 0
    @Tag["request-timeout,omitempty"]
    public var RequestTimeout: Int64 = 0
    @Tag["max-udp-relay-packet-size,omitempty"]
    public var MaxUdpRelayPacketSize: Int64 = 0
    @Tag["udp,omitempty"]
    public var UDP: Bool = true

    public init() {
    }
}

public class Tuic <: Base {
    private let option: TuicOption
    private let mu: Mutex = Mutex()
    private var client: Option<tuic.TuicClient> = None

    init(baseOpt: BaseOption, option: TuicOption) {
        super(baseOpt)
        this.option = option
    }

    private func ensureClient(): tuic.TuicClient {
        mu.lock()
        if (let Some(c) <- client) {
            if (c.IsAlive()) {
                mu.unlock()
                return c
            }
            client = None
        }
        try {
            let opts = tuic.TuicClientOptions()
            opts.server = option.Server
            opts.port = UInt16(option.Port)
            opts.uuid = option.UUID
            opts.password = option.Password
            opts.sni = option.SNI
            opts.skipVerify = option.SkipCertVerify
            if (option.ALPN.size > 0) {
                opts.alpn = option.ALPN[0]
            }
            if (option.UDPRelayMode != "") {
                opts.udpRelayMode = option.UDPRelayMode
            }
            if (option.HeartbeatInterval > 0) {
                opts.heartbeatMs = option.HeartbeatInterval * 1000
            }
            if (option.RequestTimeout > 0) {
                opts.requestTimeoutMs = option.RequestTimeout
            }
            if (option.MaxUdpRelayPacketSize > 0 && option.MaxUdpRelayPacketSize < 1000) {
                opts.maxDatagramPayload = option.MaxUdpRelayPacketSize
            }
            let c = tuic.TuicClient(opts)
            let err = c.Connect()
            if (err.isSome()) {
                throw Exception("tuic connect: ${err.getOrThrow().message}")
            }
            client = Some(c)
            return c
        } finally {
            mu.unlock()
        }
    }

    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let c = ensureClient()
        let hp = net.SplitHostPort(metadata.RemoteAddress())
        let portOpt = Int64.tryParse(hp.Port)
        if (portOpt.isNone()) {
            throw Exception("tuic: invalid port in ${metadata.RemoteAddress()}")
        }
        match (c.DialTCP(hp.Host, UInt16(portOpt.getOrThrow()))) {
            case Some(conn) => return NewConn(conn, this)
            case None =>
                throw Exception("tuic dial ${metadata.RemoteAddress()} failed")
        }
    }

    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        let c = ensureClient()
        let target = metadata.RemoteAddress()
        match (c.OpenUDP(target)) {
            case Some(uc) => return NewPacketConn(TuicPacketConn(uc, target), this)
            case None => throw Exception("tuic udp unavailable")
        }
    }

    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }
}

public func NewTuic(option: TuicOption): (Tuic, Option<Exception>) {
    if (option.Server == "") {
        return (Tuic(BaseOption(), option), Some(Exception("tuic: missing server")))
    }
    let base = BaseOption()
    base.Name = option.Name
    base.Addr = "${option.Server}:${option.Port}"
    base.Type = constant.AdapterType.Tuic
    base.ProviderName = option.Basic.ProviderName
    base.UDP = option.UDP
    base.Interface = option.Basic.Interface
    base.RoutingMark = option.Basic.RoutingMark
    return (Tuic(base, option), None)
}
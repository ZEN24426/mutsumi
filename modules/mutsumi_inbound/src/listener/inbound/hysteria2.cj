package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/hysteria2.go（服务端入站）。

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.hysteria2
import mutsumi_log.log

// Hysteria2Option：hysteria2 入站配置。
public class Hysteria2Option <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["users,omitempty"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["obfs,omitempty"]
    public var Obfs: String = ""
    @Tag["obfs-password,omitempty"]
    public var ObfsPassword: String = ""
    @Tag["obfs-min-packet-size,omitempty"]
    public var ObfsMinPacketSize: Int64 = 0
    @Tag["obfs-max-packet-size,omitempty"]
    public var ObfsMaxPacketSize: Int64 = 0
    @Tag["certificate"]
    public var Certificate: String = ""
    @Tag["private-key"]
    public var PrivateKey: String = ""
    @Tag["client-auth-type,omitempty"]
    public var ClientAuthType: String = ""
    @Tag["client-auth-cert,omitempty"]
    public var ClientAuthCert: String = ""
    @Tag["max-idle-time,omitempty"]
    public var MaxIdleTime: Int64 = 0
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
    @Tag["up,omitempty"]
    public var Up: String = ""
    @Tag["down,omitempty"]
    public var Down: String = ""
    @Tag["ignore-client-bandwidth,omitempty"]
    public var IgnoreClientBandwidth: Bool = false
    @Tag["masquerade,omitempty"]
    public var Masquerade: String = ""
    @Tag["cwnd,omitempty"]
    public var CWND: Int64 = 0
    @Tag["bbr-profile,omitempty"]
    public var BBRProfile: String = ""
    @Tag["udp-mtu,omitempty"]
    public var UdpMTU: Int64 = 0

    public init() {
    }

    public func Name(): String {
        return this.Base.NameStr
    }

    public func Equal(config: constant.InboundConfig): Bool {
        match (config as ConfigStringer) {
            case Some(cs) =>
                return this.ConfigString() == cs.ConfigString()
            case None =>
                return false
        }
    }

    public func ConfigString(): String {
        return "hysteria2{${this.Base.ConfigString()},users=${this.Users.size}," +
            "obfs=${this.Obfs}:${this.ObfsPassword},cert=${this.Certificate}," +
            "key=${this.PrivateKey},up=${this.Up},down=${this.Down}}"
    }
}

// Hysteria2：hysteria2 入站监听器包装。
public class Hysteria2 <: constant.InboundListener {
    private let base: Base
    private let config: Hysteria2Option
    private var l: Option<hysteria2.Listener> = None

    init(options: Hysteria2Option) {
        this.base = Base(options.Base)
        this.config = options
    }

    public func Config(): constant.InboundConfig {
        return this.config
    }

    public func Close(): Unit {
        match (this.l) {
            case Some(li) =>
                li.Close()
            case None =>
                ()
        }
    }

    public func Address(): String {
        match (this.l) {
            case Some(li) =>
                return li.Address()
            case None =>
                return ""
        }
    }

    public func Listen(tunnel: constant.Tunnel): Unit {
        let vs = LC.Hysteria2Server()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        for ((u, p) in this.config.Users) {
            vs.Users.add(u, p)
        }
        vs.Obfs = this.config.Obfs
        vs.ObfsPassword = this.config.ObfsPassword
        vs.ObfsMinPacketSize = this.config.ObfsMinPacketSize
        vs.ObfsMaxPacketSize = this.config.ObfsMaxPacketSize
        vs.Certificate = this.config.Certificate
        vs.PrivateKey = this.config.PrivateKey
        vs.ClientAuthType = this.config.ClientAuthType
        vs.ClientAuthCert = this.config.ClientAuthCert
        vs.MaxIdleTime = this.config.MaxIdleTime
        for (a in this.config.ALPN) {
            vs.ALPN.add(a)
        }
        vs.Up = this.config.Up
        vs.Down = this.config.Down
        vs.IgnoreClientBandwidth = this.config.IgnoreClientBandwidth
        vs.Masquerade = this.config.Masquerade
        vs.CWND = this.config.CWND
        vs.BBRProfile = this.config.BBRProfile
        vs.UdpMTU = this.config.UdpMTU

        let (li, err) = hysteria2.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("Hysteria2[${this.base.Name()}] proxy listening at: ${this.Address()}")
    }

    public func Name(): String {
        return this.base.Name()
    }

    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

public func NewHysteria2(options: Hysteria2Option): Hysteria2 {
    return Hysteria2(options)
}
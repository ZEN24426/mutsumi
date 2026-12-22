package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/tuic.go（服务端入站）。

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.tuic
import mutsumi_log.log

public class TuicOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["token,omitempty"]
    public var Token: ArrayList<String> = ArrayList<String>()
    @Tag["users,omitempty"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["certificate"]
    public var Certificate: String = ""
    @Tag["private-key"]
    public var PrivateKey: String = ""
    @Tag["client-auth-type,omitempty"]
    public var ClientAuthType: String = ""
    @Tag["client-auth-cert,omitempty"]
    public var ClientAuthCert: String = ""
    @Tag["congestion-controller,omitempty"]
    public var CongestionController: String = ""
    @Tag["max-idle-time,omitempty"]
    public var MaxIdleTime: Int64 = 0
    @Tag["authentication-timeout,omitempty"]
    public var AuthenticationTimeout: Int64 = 0
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
    @Tag["max-udp-relay-packet-size,omitempty"]
    public var MaxUdpRelayPacketSize: Int64 = 0
    @Tag["cwnd,omitempty"]
    public var CWND: Int64 = 0
    @Tag["bbr-profile,omitempty"]
    public var BBRProfile: String = ""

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
        return "tuic{${this.Base.ConfigString()},users=${this.Users.size}," +
            "cert=${this.Certificate},key=${this.PrivateKey}," +
            "alpn=${this.ALPN.size},max-idle=${this.MaxIdleTime}}"
    }
}

public class Tuic <: constant.InboundListener {
    private let base: Base
    private let config: TuicOption
    private var l: Option<tuic.Listener> = None

    init(options: TuicOption) {
        this.base = Base(options.Base)
        this.config = options
    }

    public func Config(): constant.InboundConfig {
        return this.config
    }

    public func Close(): Unit {
        match (this.l) {
            case Some(li) => li.Close()
            case None => ()
        }
    }

    public func Address(): String {
        match (this.l) {
            case Some(li) => return li.Address()
            case None => return ""
        }
    }

    public func Listen(tunnel: constant.Tunnel): Unit {
        let vs = LC.TuicServer()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        for (t in this.config.Token) {
            vs.Token.add(t)
        }
        for ((u, p) in this.config.Users) {
            vs.Users.add(u, p)
        }
        vs.Certificate = this.config.Certificate
        vs.PrivateKey = this.config.PrivateKey
        vs.ClientAuthType = this.config.ClientAuthType
        vs.ClientAuthCert = this.config.ClientAuthCert
        vs.CongestionController = this.config.CongestionController
        vs.MaxIdleTime = this.config.MaxIdleTime
        vs.AuthenticationTimeout = this.config.AuthenticationTimeout
        for (a in this.config.ALPN) {
            vs.ALPN.add(a)
        }
        vs.MaxUdpRelayPacketSize = this.config.MaxUdpRelayPacketSize
        vs.CWND = this.config.CWND
        vs.BBRProfile = this.config.BBRProfile

        if (vs.Token.size > 0 && vs.Users.size == 0) {
            log.Warnln("TUIC token-only auth is not supported yet; configure users instead")
        }
        let (li, err) = tuic.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("TUIC[${this.base.Name()}] proxy listening at: ${this.Address()}")
    }

    public func Name(): String {
        return this.base.Name()
    }

    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

public func NewTuic(options: TuicOption): Tuic {
    return Tuic(options)
}
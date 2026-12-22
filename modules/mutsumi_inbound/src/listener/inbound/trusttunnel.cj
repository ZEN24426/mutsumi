package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/trusttunnel.go（HTTP/2 CONNECT over TLS 服务端）。

import std.collection.ArrayList

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.trusttunnel
import mutsumi_log.log

public class TrustTunnelUser {
    @Tag["username"]
    public var Username: String = ""
    @Tag["password"]
    public var Password: String = ""

    public init() {
    }
}

public class TrustTunnelOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["users,omitempty"]
    public var Users: ArrayList<TrustTunnelUser> = ArrayList<TrustTunnelUser>()
    @Tag["certificate"]
    public var Certificate: String = ""
    @Tag["private-key"]
    public var PrivateKey: String = ""
    @Tag["client-auth-type,omitempty"]
    public var ClientAuthType: String = ""
    @Tag["client-auth-cert,omitempty"]
    public var ClientAuthCert: String = ""
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()

    public init() {
    }

    public func Name(): String {
        return this.Base.NameStr
    }

    public func Equal(config: constant.InboundConfig): Bool {
        match (config as ConfigStringer) {
            case Some(cs) => return this.ConfigString() == cs.ConfigString()
            case None => return false
        }
    }

    public func ConfigString(): String {
        return "trusttunnel{${this.Base.ConfigString()},users=${this.Users.size}," +
            "cert=${this.Certificate}}"
    }
}

public class TrustTunnel <: constant.InboundListener {
    private let base: Base
    private let config: TrustTunnelOption
    private var l: Option<trusttunnel.Listener> = None

    init(options: TrustTunnelOption) {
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
        let vs = LC.TrustTunnelServer()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        for (u in this.config.Users) {
            vs.Users.add(u.Username, u.Password)
        }
        vs.Certificate = this.config.Certificate
        vs.PrivateKey = this.config.PrivateKey
        vs.ClientAuthType = this.config.ClientAuthType
        vs.ClientAuthCert = this.config.ClientAuthCert
        for (a in this.config.ALPN) {
            vs.ALPN.add(a)
        }
        let (li, err) = trusttunnel.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("TrustTunnel[${this.base.Name()}] proxy listening at: ${this.Address()}")
    }

    public func Name(): String {
        return this.base.Name()
    }

    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

public func NewTrustTunnel(options: TrustTunnelOption): TrustTunnel {
    return TrustTunnel(options)
}
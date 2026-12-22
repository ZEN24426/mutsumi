package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/http.go。
// 差异：证书 TLS/ECH 字段 [-]；reality-config 字段自批 150-E4 起保留并被 listener/http 消费；
// Close errors.Join → 日志。

import std.collection.ArrayList

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.http
import mutsumi_log.log

public class HTTPOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["users,omitempty"]
    public var Users: ArrayList<AuthUser> = ArrayList<AuthUser>()
    @Tag["reality-config,omitempty"]
    public var RealityConfig: RealityConfigOption = RealityConfigOption()
    // TLS 相关字段（certificate/private-key/client-auth-*）[-]

    public init() {
    }

    // Name implements C.InboundConfig
    public func Name(): String {
        return this.Base.NameStr
    }

    // Equal implements C.InboundConfig
    public func Equal(config: constant.InboundConfig): Bool {
        match (config as ConfigStringer) {
            case Some(cs) =>
                return this.ConfigString() == cs.ConfigString()
            case None =>
                return false
        }
    }

    public func ConfigString(): String {
        let users = ArrayList<String>()
        for (u in this.Users) {
            users.add("${u.Username}:${u.Password}")
        }
        return "http{${this.Base.ConfigString()},reality=${this.RealityConfig.ConfigString()},users=[${String.join(users.toArray(), delimiter: ",")}]}"
    }
}

public class HTTP <: constant.InboundListener {
    private let base: Base
    private let config: HTTPOption
    private let l = ArrayList<http.Listener>()

    init(options: HTTPOption) {
        this.base = Base(options.Base)
        this.config = options
    }

    // Config implements constant.InboundListener
    public func Config(): constant.InboundConfig {
        return this.config
    }

    // Close implements constant.InboundListener
    public func Close(): Unit {
        for (li in this.l) {
            li.Close()
        }
    }

    // Address implements constant.InboundListener
    public func Address(): String {
        let addrList = ArrayList<String>()
        for (li in this.l) {
            addrList.add(li.Address())
        }
        return String.join(addrList.toArray(), delimiter: ",")
    }

    // Listen implements constant.InboundListener
    public func Listen(tunnel: constant.Tunnel): Unit {
        let lc = this.base.ListenConfig()
        for (addr in this.base.RawAddress().split(",")) {
            let config = LC.AuthServer()
            config.Enable = true
            config.Listen = addr
            config.AuthStore = Some(GetAuthStore(this.config.Users))
            config.Reality = this.config.RealityConfig.Build()
            let (l, err) = http.NewWithConfig(config, lc, tunnel, this.base.Additions())
            if (err.isSome()) {
                throw err.getOrThrow()
            }
            this.l.add(l.getOrThrow())
        }
        log.Infoln("HTTP[${this.base.Name()}] proxy listening at: ${this.Address()}")
    }

    // Name implements constant.InboundListener
    public func Name(): String {
        return this.base.Name()
    }

    // RawAddress implements constant.InboundListener
    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

public func NewHTTP(options: HTTPOption): HTTP {
    return HTTP(options)
}

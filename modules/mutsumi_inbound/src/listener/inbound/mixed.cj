package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/mixed.go。
// 差异：证书 TLS/ECH 字段 [-]；reality-config 字段自批 150-E4 起保留并被 listener/mixed 消费；
// Close errors.Join → 日志。

import std.collection.ArrayList

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.mixed
import mutsumi_inbound.listener.socks
import mutsumi_log.log

public class MixedOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["users,omitempty"]
    public var Users: ArrayList<AuthUser> = ArrayList<AuthUser>()
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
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
        return "mixed{${this.Base.ConfigString()},udp=${this.UDP},reality=${this.RealityConfig.ConfigString()},users=[${String.join(users.toArray(), delimiter: ",")}]}"
    }
}

public class Mixed <: constant.InboundListener {
    private let base: Base
    private let config: MixedOption
    private let l = ArrayList<mixed.Listener>()
    private let lUDP = ArrayList<socks.UDPListener>()
    private let udp: Bool

    init(options: MixedOption) {
        this.base = Base(options.Base)
        this.config = options
        this.udp = options.UDP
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
        for (li in this.lUDP) {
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
            let (l, err) = mixed.NewWithConfig(config, lc, tunnel, this.base.Additions())
            if (err.isSome()) {
                throw err.getOrThrow()
            }
            this.l.add(l.getOrThrow())
            if (this.udp) {
                let (lUDP, uerr) = socks.NewUDPWithConfig(config, lc, tunnel, this.base.Additions())
                if (uerr.isSome()) {
                    throw uerr.getOrThrow()
                }
                this.lUDP.add(lUDP.getOrThrow())
            }
        }
        log.Infoln("Mixed(http+socks)[${this.base.Name()}] proxy listening at: ${this.Address()}")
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

public func NewMixed(options: MixedOption): Mixed {
    return Mixed(options)
}

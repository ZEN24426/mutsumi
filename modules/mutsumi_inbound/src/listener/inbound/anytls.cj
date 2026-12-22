package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/anytls.go（子集）。
// 差异：client-auth/ech/res-tls/jls [-]；shadow-tls 自批 154-G 起接线。

import std.collection.{ArrayList, HashMap}
import std.sort.sort

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.anytls
import mutsumi_log.log

public class AnyTLSOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["users,omitempty"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["certificate,omitempty"]
    public var Certificate: String = ""
    @Tag["private-key,omitempty"]
    public var PrivateKey: String = ""
    @Tag["allow-insecure,omitempty"]
    public var AllowInsecure: Bool = false
    @Tag["padding-scheme,omitempty"]
    public var PaddingScheme: String = ""
    @Tag["shadow-tls,omitempty"]
    public var ShadowTLS: LC.ShadowTLS = LC.ShadowTLS()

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
        let userKeys = ArrayList<String>()
        for (k in this.Users.keys()) {
            userKeys.add(k)
        }
        // shadow-tls 整段参与比较（对照 inbound/shadowsocks.cj 的 stls= 段）
        let hsKeys = ArrayList<String>()
        for (k in this.ShadowTLS.HandshakeForServerName.keys()) {
            hsKeys.add(k)
        }
        let hsKeyArr = hsKeys.toArray()
        sort(hsKeyArr)
        return "anytls{${this.Base.ConfigString()},users=[${String.join(userKeys.toArray(), delimiter: ",")}]," +
            "insecure=${this.AllowInsecure}," +
            "stls=${this.ShadowTLS.Enable}:${this.ShadowTLS.Version}:${this.ShadowTLS.Password}" +
            ":${this.ShadowTLS.Handshake.Dest}:${this.ShadowTLS.Handshake.Proxy}" +
            ":${this.ShadowTLS.StrictMode}:${this.ShadowTLS.WildcardSNI}" +
            ":${this.ShadowTLS.Users.size}:${String.join(hsKeyArr, delimiter: ",")}}"
    }
}

public class AnyTLS <: constant.InboundListener {
    private let base: Base
    private let config: AnyTLSOption
    private var l: Option<anytls.Listener> = None

    init(options: AnyTLSOption) {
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
        let addrList = ArrayList<String>()
        match (this.l) {
            case Some(li) =>
                for (addr in li.AddressList()) {
                    addrList.add(addr.toString())
                }
            case None => ()
        }
        return String.join(addrList.toArray(), delimiter: ",")
    }

    public func Listen(tunnel: constant.Tunnel): Unit {
        let vs = LC.AnyTLSServer()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        vs.Users = this.config.Users
        vs.Certificate = this.config.Certificate
        vs.PrivateKey = this.config.PrivateKey
        vs.AllowInsecure = this.config.AllowInsecure
        vs.PaddingScheme = this.config.PaddingScheme
        vs.ShadowTLS = this.config.ShadowTLS
        let (li, err) = anytls.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("AnyTLS[${this.base.Name()}] proxy listening at: ${this.Address()}")
    }

    public func Name(): String {
        return this.base.Name()
    }

    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

public func NewAnyTLS(options: AnyTLSOption): AnyTLS {
    return AnyTLS(options)
}

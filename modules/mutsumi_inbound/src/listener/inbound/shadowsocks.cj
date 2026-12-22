package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/shadowsocks.go（v1.19.34：Users 多用户）。
// 差异：mux-option/res-tls/jls-config/kcp-tun [-]。shadow-tls 直接用
// LC.ShadowTLS（上游 inbound.ShadowTLS.Build() 只是逐字段搬运，本仓合二为一）。

import std.collection.{ArrayList, HashMap}
import std.sort.sort

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.shadowsocks
import mutsumi_log.log

// ShadowsocksOption：shadowsocks 入站配置。
public class ShadowsocksOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["password,omitempty"]
    public var Password: String = ""
    @Tag["users,omitempty"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["cipher"]
    public var Cipher: String = ""
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["simple-obfs,omitempty"]
    public var SimpleObfs: LC.ShadowsocksSimpleObfs = LC.ShadowsocksSimpleObfs()
    @Tag["shadow-tls,omitempty"]
    public var ShadowTLS: LC.ShadowTLS = LC.ShadowTLS()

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
        let userKeys = ArrayList<String>()
        for (k in this.Users.keys()) {
            userKeys.add(k)
        }
        // shadow-tls 整段都要参与比较：换 handshake.dest / 加一个 SNI 映射
        // 都必须让 Equal() 判成"配置变了"，否则热更新不会重建监听器。
        let hsKeys = ArrayList<String>()
        for (k in this.ShadowTLS.HandshakeForServerName.keys()) {
            hsKeys.add(k)
        }
        let hsKeyArr = hsKeys.toArray()
        sort(hsKeyArr)
        return "shadowsocks{${this.Base.ConfigString()},password=${this.Password}," +
            "users=[${String.join(userKeys.toArray(), delimiter: ",")}],cipher=${this.Cipher}," +
            "udp=${this.UDP},obfs=${this.SimpleObfs.Enable}:${this.SimpleObfs.Mode}," +
            "stls=${this.ShadowTLS.Enable}:${this.ShadowTLS.Version}:${this.ShadowTLS.Password}" +
            ":${this.ShadowTLS.Handshake.Dest}:${this.ShadowTLS.Handshake.Proxy}" +
            ":${this.ShadowTLS.StrictMode}:${this.ShadowTLS.WildcardSNI}" +
            ":${this.ShadowTLS.Users.size}:${String.join(hsKeyArr, delimiter: ",")}}"
    }
}

// Shadowsocks：shadowsocks 入站监听器包装。
public class Shadowsocks <: constant.InboundListener {
    private let base: Base
    private let config: ShadowsocksOption
    private var l: Option<shadowsocks.Listener> = None

    init(options: ShadowsocksOption) {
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
        let addrList = ArrayList<String>()
        match (this.l) {
            case Some(li) =>
                for (addr in li.AddressList()) {
                    addrList.add(addr.toString())
                }
            case None =>
                ()
        }
        return String.join(addrList.toArray(), delimiter: ",")
    }

    public func Listen(tunnel: constant.Tunnel): Unit {
        let vs = LC.ShadowsocksServer()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        vs.Password = this.config.Password
        vs.Users = this.config.Users
        vs.Cipher = this.config.Cipher
        vs.Udp = this.config.UDP
        vs.SimpleObfs = this.config.SimpleObfs
        vs.ShadowTLS = this.config.ShadowTLS

        let (li, err) = shadowsocks.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("ShadowSocks[${this.base.Name()}] proxy listening at: ${this.Address()}")
    }

    public func Name(): String {
        return this.base.Name()
    }

    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

public func NewShadowsocks(options: ShadowsocksOption): Shadowsocks {
    return Shadowsocks(options)
}
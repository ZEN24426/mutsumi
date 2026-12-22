package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/trojan.go（批 36：trojan 入站 + TLS 网关）。
// 差异：GrpcServiceName/EchKey/ResTLS/JLSConfig/
// MuxOption/SSOption [-] 字段不保留；ClientAuthType/ClientAuthCert（mTLS）[-]；
// RealityConfig 自批 150-E4 起接线；ShadowTLS 自批 154-G 起接线。

import std.collection.ArrayList
import std.sort.sort

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.trojan
import mutsumi_log.log

// TrojanUserOption：入站用户（inbound tag）。
public class TrojanUserOption {
    @Tag["username,omitempty"]
    public var Username: String = ""
    @Tag["password"]
    public var Password: String = ""

    public init() {
    }
}

// TrojanSSOption：trojan-go 二次加密配置（inbound tag "ss-option"）。
public class TrojanSSOption {
    @Tag["enabled,omitempty"]
    public var Enabled: Bool = false
    @Tag["method,omitempty"]
    public var Method: String = ""
    @Tag["password,omitempty"]
    public var Password: String = ""

    public init() {
    }
}

// TrojanOption：trojan 入站配置。
public class TrojanOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["users"]
    public var Users: ArrayList<TrojanUserOption> = ArrayList<TrojanUserOption>()
    @Tag["ws-path,omitempty"]
    public var WsPath: String = ""
    @Tag["grpc-service-name,omitempty"]
    public var GrpcServiceName: String = ""
    @Tag["ss-option,omitempty"]
    public var SSOption: TrojanSSOption = TrojanSSOption()
    @Tag["certificate,omitempty"]
    public var Certificate: String = ""
    @Tag["private-key,omitempty"]
    public var PrivateKey: String = ""
    @Tag["allow-insecure,omitempty"]
    public var AllowInsecure: Bool = false
    @Tag["reality-config,omitempty"]
    public var RealityConfig: RealityConfigOption = RealityConfigOption()
    @Tag["shadow-tls,omitempty"]
    public var ShadowTLS: LC.ShadowTLS = LC.ShadowTLS()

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
        // shadow-tls 整段参与比较（对照 inbound/shadowsocks.cj 的 stls= 段），
        // 否则热更新不会重建监听器。
        let hsKeys = ArrayList<String>()
        for (k in this.ShadowTLS.HandshakeForServerName.keys()) {
            hsKeys.add(k)
        }
        let hsKeyArr = hsKeys.toArray()
        sort(hsKeyArr)
        return "trojan{${this.Base.ConfigString()},users=[${String.join(users.toArray(), delimiter: ",")}]," +
            "cert=${this.Certificate},key=${this.PrivateKey},allow-insecure=${this.AllowInsecure}," +
            "ws=${this.WsPath},grpc=${this.GrpcServiceName}," +
            "reality=${this.RealityConfig.ConfigString()}," +
            "ss=${this.SSOption.Enabled}:${this.SSOption.Method}," +
            "stls=${this.ShadowTLS.Enable}:${this.ShadowTLS.Version}:${this.ShadowTLS.Password}" +
            ":${this.ShadowTLS.Handshake.Dest}:${this.ShadowTLS.Handshake.Proxy}" +
            ":${this.ShadowTLS.StrictMode}:${this.ShadowTLS.WildcardSNI}" +
            ":${this.ShadowTLS.Users.size}:${String.join(hsKeyArr, delimiter: ",")}}"
    }
}

// Trojan：trojan 入站监听器包装。
public class Trojan <: constant.InboundListener {
    private let base: Base
    private let config: TrojanOption
    private var l: Option<trojan.Listener> = None

    init(options: TrojanOption) {
        this.base = Base(options.Base)
        this.config = options
    }

    // Config implements constant.InboundListener
    public func Config(): constant.InboundConfig {
        return this.config
    }

    // Close implements constant.InboundListener
    public func Close(): Unit {
        match (this.l) {
            case Some(li) =>
                li.Close()
            case None =>
                ()
        }
    }

    // Address implements constant.InboundListener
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

    // Listen implements constant.InboundListener
    public func Listen(tunnel: constant.Tunnel): Unit {
        let vs = LC.TrojanServer()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        for (v in this.config.Users) {
            vs.Users.add(LC.TrojanUser(username: v.Username, password: v.Password))
        }
        vs.Certificate = this.config.Certificate
        vs.WsPath = this.config.WsPath
        vs.GrpcServiceName = this.config.GrpcServiceName
        vs.SSOption.Enabled = this.config.SSOption.Enabled
        vs.SSOption.Method = this.config.SSOption.Method
        vs.SSOption.Password = this.config.SSOption.Password
        vs.PrivateKey = this.config.PrivateKey
        vs.AllowInsecure = this.config.AllowInsecure
        vs.Reality = this.config.RealityConfig.Build()
        vs.ShadowTLS = this.config.ShadowTLS

        let (li, err) = trojan.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("Trojan[${this.base.Name()}] proxy listening at: ${this.Address()}")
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

public func NewTrojan(options: TrojanOption): Trojan {
    return Trojan(options)
}

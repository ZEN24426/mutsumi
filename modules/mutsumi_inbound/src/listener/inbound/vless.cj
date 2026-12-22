package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/vless.go（批 37：vless 入站）。
// 差异：Decryption/XHTTPConfig/ClientAuthType/ClientAuthCert/EchKey/
// ResTLS/JLSConfig/MuxOption [-] 字段不保留；RealityConfig 自批 150-E4 起接线；
// ShadowTLS 自批 154-G 起接线；
// WsPath/GrpcServiceName 已接线。

import std.collection.ArrayList
import std.sort.sort

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.vless
import mutsumi_log.log

// VlessUserOption：入站用户（inbound tag）。
public class VlessUserOption {
    @Tag["username,omitempty"]
    public var Username: String = ""
    @Tag["uuid"]
    public var UUID: String = ""
    @Tag["flow,omitempty"]
    public var Flow: String = ""

    public init() {
    }
}

// VlessOption：vless 入站配置。
public class VlessOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["users"]
    public var Users: ArrayList<VlessUserOption> = ArrayList<VlessUserOption>()
    @Tag["ws-path,omitempty"]
    public var WsPath: String = ""
    @Tag["grpc-service-name,omitempty"]
    public var GrpcServiceName: String = ""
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
            users.add("${u.Username}:${u.UUID}")
        }
        // shadow-tls 整段参与比较（对照 inbound/shadowsocks.cj 的 stls= 段）
        let hsKeys = ArrayList<String>()
        for (k in this.ShadowTLS.HandshakeForServerName.keys()) {
            hsKeys.add(k)
        }
        let hsKeyArr = hsKeys.toArray()
        sort(hsKeyArr)
        return "vless{${this.Base.ConfigString()},users=[${String.join(users.toArray(), delimiter: ",")}]," +
            "cert=${this.Certificate},key=${this.PrivateKey},allow-insecure=${this.AllowInsecure}," +
            "reality=${this.RealityConfig.ConfigString()}," +
            "ws=${this.WsPath},grpc=${this.GrpcServiceName}," +
            "stls=${this.ShadowTLS.Enable}:${this.ShadowTLS.Version}:${this.ShadowTLS.Password}" +
            ":${this.ShadowTLS.Handshake.Dest}:${this.ShadowTLS.Handshake.Proxy}" +
            ":${this.ShadowTLS.StrictMode}:${this.ShadowTLS.WildcardSNI}" +
            ":${this.ShadowTLS.Users.size}:${String.join(hsKeyArr, delimiter: ",")}}"
    }
}

// Vless：vless 入站监听器包装。
public class Vless <: constant.InboundListener {
    private let base: Base
    private let config: VlessOption
    private var l: Option<vless.Listener> = None

    init(options: VlessOption) {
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
        let vs = LC.VlessServer()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        for (v in this.config.Users) {
            vs.Users.add(LC.VlessUser(username: v.Username, uuid: v.UUID, flow: v.Flow))
        }
        vs.Certificate = this.config.Certificate
        vs.WsPath = this.config.WsPath
        vs.GrpcServiceName = this.config.GrpcServiceName
        vs.PrivateKey = this.config.PrivateKey
        vs.AllowInsecure = this.config.AllowInsecure
        vs.Reality = this.config.RealityConfig.Build()
        vs.ShadowTLS = this.config.ShadowTLS

        let (li, err) = vless.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("Vless[${this.base.Name()}] proxy listening at: ${this.Address()}")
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

public func NewVless(options: VlessOption): Vless {
    return Vless(options)
}

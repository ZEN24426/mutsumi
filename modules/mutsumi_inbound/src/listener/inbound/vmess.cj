package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/vmess.go（批 38：vmess 入站）。
// 差异：GrpcServiceName/ClientAuthType/ClientAuthCert/EchKey/
// ResTLS/JLSConfig/TLSMirrorConfig/MekyaConfig/MKCPConfig/MuxOption
// [-] 字段不保留；RealityConfig 自批 150-E4 起接线；ShadowTLS 自批 154-G 起接线。

import std.collection.ArrayList
import std.sort.sort

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.vmess
import mutsumi_log.log

// VmessUserOption：入站用户（inbound tag）。
public class VmessUserOption {
    @Tag["username,omitempty"]
    public var Username: String = ""
    @Tag["uuid"]
    public var UUID: String = ""
    @Tag["alterId,omitempty"]
    public var AlterID: Int64 = 0

    public init() {
    }
}

// VmessOption：vmess 入站配置。
public class VmessOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["users"]
    public var Users: ArrayList<VmessUserOption> = ArrayList<VmessUserOption>()
    @Tag["ws-path,omitempty"]
    public var WsPath: String = ""
    @Tag["grpc-service-name,omitempty"]
    public var GrpcServiceName: String = ""
    @Tag["certificate,omitempty"]
    public var Certificate: String = ""
    @Tag["private-key,omitempty"]
    public var PrivateKey: String = ""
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
        return "vmess{${this.Base.ConfigString()},users=[${String.join(users.toArray(), delimiter: ",")}]," +
            "cert=${this.Certificate},key=${this.PrivateKey}," +
            "reality=${this.RealityConfig.ConfigString()}," +
            "ws=${this.WsPath},grpc=${this.GrpcServiceName}," +
            "stls=${this.ShadowTLS.Enable}:${this.ShadowTLS.Version}:${this.ShadowTLS.Password}" +
            ":${this.ShadowTLS.Handshake.Dest}:${this.ShadowTLS.Handshake.Proxy}" +
            ":${this.ShadowTLS.StrictMode}:${this.ShadowTLS.WildcardSNI}" +
            ":${this.ShadowTLS.Users.size}:${String.join(hsKeyArr, delimiter: ",")}}"
    }
}

// Vmess：vmess 入站监听器包装。
public class Vmess <: constant.InboundListener {
    private let base: Base
    private let config: VmessOption
    private var l: Option<vmess.Listener> = None

    init(options: VmessOption) {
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
        let vs = LC.VmessServer()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        for (v in this.config.Users) {
            vs.Users.add(LC.VmessUser(username: v.Username, uuid: v.UUID, alterID: v.AlterID))
        }
        vs.Certificate = this.config.Certificate
        vs.PrivateKey = this.config.PrivateKey
        vs.WsPath = this.config.WsPath
        vs.GrpcServiceName = this.config.GrpcServiceName
        vs.Reality = this.config.RealityConfig.Build()
        vs.ShadowTLS = this.config.ShadowTLS

        let (li, err) = vmess.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("Vmess[${this.base.Name()}] proxy listening at: ${this.Address()}")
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

public func NewVmess(options: VmessOption): Vmess {
    return Vmess(options)
}

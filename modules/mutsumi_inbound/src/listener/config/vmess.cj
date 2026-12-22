package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/vmess.go。
// 差异：ClientAuthType/ClientAuthCert/EchKey/ResTLS/JLSConfig/
// TLSMirrorConfig/MekyaConfig/MKCPConfig/MuxOption [-]
// （mTLS/伪装层/smux 未移植）；WsPath 自批 38、GrpcServiceName 自批 90 由
// listener/vmess 消费；Certificate/PrivateKey 自批 38 起消费（TLS 网关）；
// RealityConfig 自批 150-E4 起由 listener/vmess 消费（REALITY 网关）；
// ShadowTLS 自批 154-G 起由 listener/vmess 消费（shadow-tls 监听器包装）。

import std.collection.ArrayList

// VmessUser：vmess 入站用户。
public class VmessUser {
    public var Username: String = ""
    public var UUID: String = ""
    public var AlterID: Int64 = 0

    public init() {
    }

    public init(username!: String, uuid!: String, alterID!: Int64) {
        this.Username = username
        this.UUID = uuid
        this.AlterID = alterID
    }
}

// VmessServer：vmess 入站服务配置（listener/vmess.New 消费）。
public class VmessServer {
    public var Enable: Bool = false
    public var Listen: String = ""
    public var Users: ArrayList<VmessUser> = ArrayList<VmessUser>()
    public var Certificate: String = ""
    public var PrivateKey: String = ""
    public var WsPath: String = ""
    public var GrpcServiceName: String = ""
    /// REALITY 服务端配置（批 150-E4 起由 listener/vmess 消费）
    public var Reality = RealityConfig()
    /// shadow-tls 配置（批 154-G 起由 listener/vmess 消费，监听器层包装；
    /// 上游 "ShadowTLS only supports TCP transports" 校验对应的 MKCP [-] 未移植）
    public var ShadowTLS = ShadowTLS()

    public init() {
    }
}

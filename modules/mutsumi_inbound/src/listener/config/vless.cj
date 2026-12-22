package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/vless.go。
// 差异：Decryption/XHTTPConfig/ClientAuthType/ClientAuthCert/EchKey/
// ResTLS/JLSConfig/MuxOption [-]（xhttp/伪装层/smux/encryption 未移植）；
// WsPath 自批 37、GrpcServiceName 自批 89 由
// listener/vless 消费；Certificate/PrivateKey 自批 37 起由 listener/vless
// 消费（TLS 网关）；RealityConfig 自批 150-E4 起由 listener/vless 消费（REALITY 网关）；
// ShadowTLS 自批 154-G 起由 listener/vless 消费（shadow-tls 监听器包装）。

import std.collection.ArrayList

// VlessUser：vless 入站用户。
public class VlessUser {
    public var Username: String = ""
    public var UUID: String = ""
    public var Flow: String = ""

    public init() {
    }

    public init(username!: String, uuid!: String, flow!: String) {
        this.Username = username
        this.UUID = uuid
        this.Flow = flow
    }
}

// VlessServer：vless 入站服务配置（listener/vless.New 消费）。
public class VlessServer {
    public var Enable: Bool = false
    public var Listen: String = ""
    public var Users: ArrayList<VlessUser> = ArrayList<VlessUser>()
    public var WsPath: String = ""
    public var GrpcServiceName: String = ""
    public var Certificate: String = ""
    public var PrivateKey: String = ""
    public var AllowInsecure: Bool = false
    /// REALITY 服务端配置（批 150-E4 起由 listener/vless 消费）
    public var Reality = RealityConfig()
    /// shadow-tls 配置（批 154-G 起由 listener/vless 消费，监听器层包装）
    public var ShadowTLS = ShadowTLS()

    public init() {
    }
}

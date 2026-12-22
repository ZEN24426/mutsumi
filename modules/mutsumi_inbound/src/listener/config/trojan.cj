package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/trojan.go。
// 差异：EchKey/ResTLS/JLSConfig/MuxOption [-]
// （ech/伪装层/smux 未移植）；WsPath 自批 36、GrpcServiceName 自批 89、
// SSOption（trojan-go 二次加密）自批 91 由 listener/trojan 消费；
// Certificate/PrivateKey 自批 36 起消费（TLS 网关）；
// RealityConfig 自批 150-E4 起由 listener/trojan 消费（REALITY 网关）；
// ShadowTLS 自批 154-G 起由 listener/trojan 消费（shadow-tls 监听器包装）。

import std.collection.ArrayList

// TrojanUser：trojan 入站用户。
public class TrojanUser {
    public var Username: String = ""
    public var Password: String = ""

    public init() {
    }

    public init(username!: String, password!: String) {
        this.Username = username
        this.Password = password
    }
}

// TrojanSSOption：trojan-go tunnel/shadowsocks 二次加密（入站对偶）。
public class TrojanSSOption {
    public var Enabled: Bool = false
    public var Method: String = ""
    public var Password: String = ""

    public init() {
    }
}

// TrojanServer：trojan 入站服务配置（listener/trojan.New 消费）。
public class TrojanServer {
    public var Enable: Bool = false
    public var Listen: String = ""
    public var Users: ArrayList<TrojanUser> = ArrayList<TrojanUser>()
    public var WsPath: String = ""
    public var GrpcServiceName: String = ""
    public var SSOption: TrojanSSOption = TrojanSSOption()
    public var Certificate: String = ""
    public var PrivateKey: String = ""
    public var AllowInsecure: Bool = false
    /// REALITY 服务端配置（批 150-E4 起由 listener/trojan 消费）
    public var Reality = RealityConfig()
    /// shadow-tls 配置（批 154-G 起由 listener/trojan 消费，监听器层包装）
    public var ShadowTLS = ShadowTLS()

    public init() {
    }
}

package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/auth.go。
// 差异：EchKey（ech [-]）TLS 相关字段保留声明但 MiaoMeng 侧无消费方，
// 按上游字段集保留以待后续批次接线；RealityConfig 自批 150-E4 起由
// listener/{socks,mixed,http} 消费（listener/reality.Build → realityServer）；
// AuthStore 可空 → Option<constant.AuthStore>。

import mutsumi_contract.constant

// AuthServer：http/socks/mixed 服务共用认证配置。
public class AuthServer {
    public var Enable: Bool = false
    public var Listen: String = ""
    public var AuthStore: Option<constant.AuthStore> = None
    public var Certificate: String = ""
    public var PrivateKey: String = ""
    public var ClientAuthType: String = ""
    public var ClientAuthCert: String = ""
    public var EchKey: String = ""
    public var Reality: RealityConfig = RealityConfig()

    public init() {
    }
}

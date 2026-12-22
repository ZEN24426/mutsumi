package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/snell.go（v1–v5）。
// 差异：ResTLS/JLSConfig [-]（伪装层未移植）；ShadowTLS 自批 154-G 起由
// listener/snell 消费（shadow-tls 监听器包装）。


public class SnellServer {
    public var Enable: Bool = false
    public var Listen: String = ""
    public var Psk: String = ""
    public var Version: Int64 = 0
    public var Mode: String = ""
    public var ObfsMode: String = ""
    public var ObfsHost: String = ""
    public var Udp: Bool = false
    /// shadow-tls 配置（批 154-G 起由 listener/snell 消费，监听器层包装）
    public var ShadowTLS = ShadowTLS()

    public init() {
    }
}
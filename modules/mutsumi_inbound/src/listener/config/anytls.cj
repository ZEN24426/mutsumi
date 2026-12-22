package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/anytls.go（子集）。
// 差异：client-auth/ech/res-tls/jls 未移植 [-]；shadow-tls 自批 154-G 起由
// listener/anytls 消费（监听器层包装）。

import std.collection.HashMap

import mutsumi_schema.common.json.Tag

public class AnyTLSServer {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["listen"]
    public var Listen: String = ""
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
    public var ShadowTLS: ShadowTLS = ShadowTLS()

    public init() {
    }
}
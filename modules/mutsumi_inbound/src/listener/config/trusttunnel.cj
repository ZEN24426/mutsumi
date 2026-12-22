package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/trusttunnel.go 的 TrustTunnelServer 结构。

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_schema.common.json.Tag

public class TrustTunnelServer {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["listen"]
    public var Listen: String = ""
    @Tag["users"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["certificate"]
    public var Certificate: String = ""
    @Tag["private-key"]
    public var PrivateKey: String = ""
    @Tag["client-auth-type,omitempty"]
    public var ClientAuthType: String = ""
    @Tag["client-auth-cert,omitempty"]
    public var ClientAuthCert: String = ""
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()

    public init() {
    }
}
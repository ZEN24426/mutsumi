package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/shadowtls.go + listener/inbound/shadowtls.go
// （v1.19.34）。上游这两层的字段完全同构（inbound.ShadowTLS.Build() 只是逐字段
// 搬运），本仓按既有惯例只保留一份：入站 @Tag 直接标在 LC 类型上。
//
// 注意 Version 默认 **0**（Go int 零值）：上游服务端 NewServerConfig **不做**
// 0→2 映射（那是客户端 NewConfig 的行为），version=0 会直接报
// "shadow-tls: unknown protocol version: 0"。本仓早期把它默认成 2 是偏差。

import std.collection.{ArrayList, HashMap}

import mutsumi_schema.common.json.Tag

// ShadowTLS：入站 shadow-tls 配置块（可嵌进 shadowsocks/trojan/… 的
// shadow-tls 键，也可被 listener/shadowtls.Builder 消费）。
public class ShadowTLS {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["version,omitempty"]
    public var Version: Int64 = 0
    @Tag["password,omitempty"]
    public var Password: String = ""
    @Tag["users,omitempty"]
    public var Users: ArrayList<ShadowTLSUser> = ArrayList<ShadowTLSUser>()
    @Tag["handshake,omitempty"]
    public var Handshake: ShadowTLSHandshakeOptions = ShadowTLSHandshakeOptions()
    @Tag["handshake-for-server-name,omitempty"]
    public var HandshakeForServerName: HashMap<String, ShadowTLSHandshakeOptions> =
        HashMap<String, ShadowTLSHandshakeOptions>()
    @Tag["strict-mode,omitempty"]
    public var StrictMode: Bool = false
    @Tag["wildcard-sni,omitempty"]
    public var WildcardSNI: String = ""

    public init() {
    }
}

// ShadowTLSUser：v3 的 name/password 用户（config/shadowtls.go:14-17）。
public class ShadowTLSUser {
    @Tag["name,omitempty"]
    public var Name: String = ""
    @Tag["password,omitempty"]
    public var Password: String = ""

    public init() {
    }
}

// ShadowTLSHandshakeOptions：伪装站点地址 + 用于拨它的出站代理名。
public class ShadowTLSHandshakeOptions {
    @Tag["dest"]
    public var Dest: String = ""
    @Tag["proxy,omitempty"]
    public var Proxy: String = ""

    public init() {
    }
}

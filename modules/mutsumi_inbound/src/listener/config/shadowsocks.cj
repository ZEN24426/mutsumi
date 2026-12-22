package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/shadowsocks.go（v1.19.34：Users 多用户模型）。
// 范围：Enable/Listen/Password/Users/Cipher/Udp/SimpleObfs/ShadowTLS（共享
// config/shadowtls.cj 的 LC.ShadowTLS，批 154-F 起按上游中继模型消费）；
// mux-option/res-tls/jls-config/kcp-tun 属未移植协议栈 [-]（字段不保留）。
// 差异：上游另有 Certificate/PrivateKey 两个 TLS 直连键，本仓 shadowsocks 入站
// 不做本地 TLS（伪装站点的证书属于 handshake.dest 那一侧），故不保留。

import std.collection.HashMap

import mutsumi_schema.common.json.Tag

// ShadowsocksServer：shadowsocks 入站服务配置（listener/shadowsocks 消费）。
// Users：username → password；与单 Password 互斥（遗留 AEAD 语义，上游一致）。
public class ShadowsocksServer {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["listen"]
    public var Listen: String = ""
    @Tag["password"]
    public var Password: String = ""
    @Tag["users"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["cipher"]
    public var Cipher: String = ""
    @Tag["udp"]
    public var Udp: Bool = false
    @Tag["simple-obfs,omitempty"]
    public var SimpleObfs: ShadowsocksSimpleObfs = ShadowsocksSimpleObfs()
    @Tag["shadow-tls,omitempty"]
    public var ShadowTLS: ShadowTLS = ShadowTLS()

    public init() {
    }
}

// ShadowsocksSimpleObfs：入站 simple-obfs 混淆（http/tls）。
public class ShadowsocksSimpleObfs {
    @Tag["enable,omitempty"]
    public var Enable: Bool = false
    @Tag["mode,omitempty"]
    public var Mode: String = ""

    public init() {
    }
}

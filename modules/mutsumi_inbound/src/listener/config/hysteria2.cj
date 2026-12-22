package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/hysteria2.go 的 Hysteria2Server 结构。
// 差异：EchKey/RealmOpts/窗口调优字段 [-] 未移植。

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_schema.common.json.Tag

public class Hysteria2Server {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["listen"]
    public var Listen: String = ""
    @Tag["users"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["obfs,omitempty"]
    public var Obfs: String = ""
    @Tag["obfs-password,omitempty"]
    public var ObfsPassword: String = ""
    @Tag["obfs-min-packet-size,omitempty"]
    public var ObfsMinPacketSize: Int64 = 0
    @Tag["obfs-max-packet-size,omitempty"]
    public var ObfsMaxPacketSize: Int64 = 0
    @Tag["certificate"]
    public var Certificate: String = ""
    @Tag["private-key"]
    public var PrivateKey: String = ""
    @Tag["client-auth-type,omitempty"]
    public var ClientAuthType: String = ""
    @Tag["client-auth-cert,omitempty"]
    public var ClientAuthCert: String = ""
    @Tag["max-idle-time,omitempty"]
    public var MaxIdleTime: Int64 = 0
    @Tag["alpn,omitempty"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
    @Tag["up,omitempty"]
    public var Up: String = ""
    @Tag["down,omitempty"]
    public var Down: String = ""
    @Tag["ignore-client-bandwidth,omitempty"]
    public var IgnoreClientBandwidth: Bool = false
    @Tag["masquerade,omitempty"]
    public var Masquerade: String = ""
    @Tag["cwnd,omitempty"]
    public var CWND: Int64 = 0
    @Tag["bbr-profile,omitempty"]
    public var BBRProfile: String = ""
    @Tag["udp-mtu,omitempty"]
    public var UdpMTU: Int64 = 0

    public init() {
    }
}
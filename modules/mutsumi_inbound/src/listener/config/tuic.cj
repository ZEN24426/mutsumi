package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/tuic.go 的 TuicServer 结构。
// 差异：MuxOption（sing.MuxOption）字段未移植 [-]（sing 库未移植）；
// String()（JSON 序列化）未移植（无调用方）。

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_schema.common.json.Tag

public class TuicServer {
    @Tag["enable"]
    public var Enable: Bool = false
    @Tag["listen"]
    public var Listen: String = ""
    @Tag["token"]
    public var Token: ArrayList<String> = ArrayList<String>()
    @Tag["users"]
    public var Users: HashMap<String, String> = HashMap<String, String>()
    @Tag["certificate"]
    public var Certificate: String = ""
    @Tag["private-key"]
    public var PrivateKey: String = ""
    @Tag["client-auth-type"]
    public var ClientAuthType: String = ""
    @Tag["client-auth-cert"]
    public var ClientAuthCert: String = ""
    @Tag["ech-key"]
    public var EchKey: String = ""
    @Tag["congestion-controller"]
    public var CongestionController: String = ""
    @Tag["max-idle-time"]
    public var MaxIdleTime: Int64 = 0
    @Tag["authentication-timeout"]
    public var AuthenticationTimeout: Int64 = 0
    @Tag["alpn"]
    public var ALPN: ArrayList<String> = ArrayList<String>()
    @Tag["max-udp-relay-packet-size"]
    public var MaxUdpRelayPacketSize: Int64 = 0
    @Tag["max-datagram-frame-size"]
    public var MaxDatagramFrameSize: Int64 = 0
    @Tag["cwnd"]
    public var CWND: Int64 = 0
    @Tag["bbr-profile"]
    public var BBRProfile: String = ""

    public init() {
    }
}

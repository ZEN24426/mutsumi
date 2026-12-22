package mutsumi_proto.transport.vless

// 对照 mihomo transport/vless/vless.go。
// 差异：
//   - uuid 用 mutsumi_base.common.utils.UUIDMap（同上游 common/utils）；
//   - Addons 用本包 struct（上游 protobuf 生成类，wire 编解码在 addons.cj 手写）。

import mutsumi_base.common.net
import mutsumi_base.common.utils.UUIDMap
import mutsumi_base.common.utils.UUID

// xtls flow 常量（对照上游）。
public let XRO: String = "xtls-rprx-origin"
public let XRD: String = "xtls-rprx-direct"
public let XRS: String = "xtls-rprx-splice"
public let XRV: String = "xtls-rprx-vision"

// protocol version. preview version is 0
public const VERSION: Byte = 0

// Command types
public const COMMAND_TCP: Byte = 1
public const COMMAND_UDP: Byte = 2
public const COMMAND_MUX: Byte = 3

// Addr types（vless 域值：IPv4=1/Domain=2/IPv6=3，同 vmess、异 socks5）
public const ATYP_IPV4: Byte = 1
public const ATYP_DOMAIN_NAME: Byte = 2
public const ATYP_IPV6: Byte = 3

// DstAddr store destination address
public struct DstAddr {
    public let UDP: Bool
    public let AddrType: Byte
    public let Addr: Array<Byte>
    public let Port: UInt16
    public let Mux: Bool // currently used for XUDP only

    public init(UDP!: Bool, AddrType!: Byte, Addr!: Array<Byte>, Port!: UInt16, Mux!: Bool) {
        this.UDP = UDP
        this.AddrType = AddrType
        this.Addr = Addr
        this.Port = Port
        this.Mux = Mux
    }
}

// Client is vless connection generator
public class Client {
    // internal（默认）：同包 newConn 访问（Cangjie private 是类级私有）
    let uuid: UUID
    // 字段名小写 addons：Addons 字段名会遮蔽同包类型 Addons（Cangjie 成员作用域）
    public let addons: Option<Addons>

    public init(uuid: UUID, addons: Option<Addons>) {
        this.uuid = uuid
        this.addons = addons
    }

    // StreamConn return a Conn with net.Conn and DstAddr
    public func StreamConn(conn: net.Conn, dst: DstAddr): (net.Conn, Option<Exception>) {
        return newConn(conn, this, dst)
    }

    // PacketConn wrap a Conn as length-prefixed PacketConn（对照 packet.go）
    public func PacketConn(conn: net.Conn, rAddr: net.Addr): vlessPacketConn {
        return vlessPacketConn(conn, rAddr)
    }
}

// NewClient return Client instance
public func NewClient(uuidStr: String, addons: Option<Addons>): (Client, Option<Exception>) {
    let uid = UUIDMap(uuidStr)
    return (Client(uid, addons), None)
}

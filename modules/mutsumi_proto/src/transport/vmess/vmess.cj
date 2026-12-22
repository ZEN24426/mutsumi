package mutsumi_proto.transport.vmess

// 对照 mihomo transport/vmess/vmess.go。
// 差异：
//   - Go type Security = byte → 直接用 Byte；
//   - CipherMapping 映射表 → cipherToSecurity 函数（"auto" 按 Go amd64/arm64
//     分支固定为 SecurityAES128GCM——MiaoMeng 目标平台 x86_64/arm64 同族）；
//   - StreamConn 随机选 user 用 cryptoRand（Go randv2.IntN）。

import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.net
import mutsumi_base.common.utils.NilUUID
import mutsumi_base.common.utils.UUID
import mutsumi_base.common.utils.UUIDMap

public let Version: Byte = 1

// Request Options
public let OptionChunkStream: Byte = 1
public let OptionChunkMasking: Byte = 4
public let CommandMux: Byte = 3

// Cipher types
public let SecurityAES128GCM: Byte = 3
public let SecurityCHACHA20POLY1305: Byte = 4
public let SecurityNone: Byte = 5

// Command types
public let CommandTCP: Byte = 1
public let CommandUDP: Byte = 2

// Addr types（注意与 socks5 的 Atyp 值不同：vmess IPv6=3）
public let AtypIPv4: Byte = 1
public let AtypDomainName: Byte = 2
public let AtypIPv6: Byte = 3

// cipherToSecurity：CipherMapping + NewClient 的 switch 合并。
// "auto" 在 amd64/s390x/arm64 上为 AES128GCM（Go 分支），其余平台 CHACHA20POLY1305；
// MiaoMeng 目标平台（x86_64/arm64）固定取 AES128GCM。
public func cipherToSecurity(cipher: String): Option<Byte> {
    match (cipher) {
        case "none" =>
            return Some(SecurityNone)
        case "aes-128-gcm" =>
            return Some(SecurityAES128GCM)
        case "chacha20-poly1305" =>
            return Some(SecurityCHACHA20POLY1305)
        case "auto" =>
            return Some(SecurityAES128GCM)
        case _ =>
            return None
    }
}

// DstAddr store destination address
public struct DstAddr {
    public let UDP: Bool
    public let AddrType: Byte
    public let Addr: Array<Byte>
    public let Port: UInt16

    public init(udp!: Bool, addrType!: Byte, addr!: Array<Byte>, port!: UInt16) {
        this.UDP = udp
        this.AddrType = addrType
        this.Addr = addr
        this.Port = port
    }
}

// Config of vmess
public struct VMessConfig {
    public let UUID: String
    public let AlterID: UInt16
    public let Security: String
    public let Port: String
    public let HostName: String
    public let IsAead: Bool

    public init(uuid!: String, alterID!: UInt16, security!: String, port!: String,
        hostName!: String, isAead!: Bool) {
        this.UUID = uuid
        this.AlterID = alterID
        this.Security = security
        this.Port = port
        this.HostName = hostName
        this.IsAead = isAead
    }
}

// Client is vmess connection generator
public class Client {
    private let users: Array<ID>
    private let uuid: UUID
    private let security: Byte
    private let isAead: Bool

    init(users: Array<ID>, uuid: UUID, security: Byte, isAead: Bool) {
        this.users = users
        this.uuid = uuid
        this.security = security
        this.isAead = isAead
    }

    // StreamConn return a Conn with net.Conn and DstAddr
    public func StreamConn(conn: net.Conn, dst: DstAddr): (net.Conn, Option<Exception>) {
        let rb = cryptoRand(1)
        let r = Int64(rb[0]) % Int64(users.size)
        return newConn(conn, users[r], dst, security, isAead)
    }
}

// newBlankClient：adapter/outbound 构造期失败分支的占位实例（StreamConn 会因
// users 为空而下标越界——错误分支不使用其连接能力）。
public func newBlankClient(): Client {
    return Client(Array<ID>(0, {_ => ID(uuid: NilUUID, cmdKey: NilUUID.bytes)}), NilUUID, SecurityNone, true)
}

// NewClient return Client instance
public func NewClient(config: VMessConfig): (Client, Option<Exception>) {
    let securityOpt = cipherToSecurity(config.Security)
    if (securityOpt.isNone()) {
        return (newBlankClient(),
            Some(Exception("unknown security type: ${config.Security}")))
    }
    let uid = UUIDMap(config.UUID)
    let primary = newID(uid)
    let users = newAlterIDs(primary, config.AlterID)
    return (Client(users, uid, securityOpt.getOrThrow(), config.IsAead), None)
}

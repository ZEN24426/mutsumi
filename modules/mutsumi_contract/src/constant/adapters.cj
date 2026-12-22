package mutsumi_contract.constant

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.utils

public enum AdapterType {
    Direct | Reject | RejectDrop | Compatible | Pass | PassRule | Rematch | Dns |
    Relay | Selector | Fallback | URLTest | LoadBalance |
    Shadowsocks | ShadowsocksR | Snell | Socks5 | Http | Vmess | Vless | Trojan |
    Hysteria | Hysteria2 | WireGuard | Tuic | Ssh | Mieru | AnyTLS | Sudoku |
    Masque | TrustTunnel | ShadowQuic | OpenVPN | Tailscale | ZeroTier | EasyTier | GostRelay

    public func toString(): String {
        match (this) {
            case AdapterType.Direct =>
                return "Direct"
            case AdapterType.Reject =>
                return "Reject"
            case AdapterType.RejectDrop =>
                return "RejectDrop"
            case AdapterType.Compatible =>
                return "Compatible"
            case AdapterType.Pass =>
                return "Pass"
            case AdapterType.PassRule =>
                return "PassRule"
            case AdapterType.Rematch =>
                return "Rematch"
            case AdapterType.Dns =>
                return "Dns"
            case AdapterType.Relay =>
                return "Relay"
            case AdapterType.Selector =>
                return "Selector"
            case AdapterType.Fallback =>
                return "Fallback"
            case AdapterType.URLTest =>
                return "URLTest"
            case AdapterType.LoadBalance =>
                return "LoadBalance"
            case AdapterType.Shadowsocks =>
                return "Shadowsocks"
            case AdapterType.ShadowsocksR =>
                return "ShadowsocksR"
            case AdapterType.Snell =>
                return "Snell"
            case AdapterType.Socks5 =>
                return "Socks5"
            case AdapterType.Http =>
                return "Http"
            case AdapterType.Vmess =>
                return "Vmess"
            case AdapterType.Vless =>
                return "Vless"
            case AdapterType.Trojan =>
                return "Trojan"
            case AdapterType.Hysteria =>
                return "Hysteria"
            case AdapterType.Hysteria2 =>
                return "Hysteria2"
            case AdapterType.WireGuard =>
                return "WireGuard"
            case AdapterType.Tuic =>
                return "Tuic"
            case AdapterType.Ssh =>
                return "Ssh"
            case AdapterType.Mieru =>
                return "Mieru"
            case AdapterType.AnyTLS =>
                return "AnyTLS"
            case AdapterType.Sudoku =>
                return "Sudoku"
            case AdapterType.Masque =>
                return "Masque"
            case AdapterType.TrustTunnel =>
                return "TrustTunnel"
            case AdapterType.ShadowQuic =>
                return "ShadowQuic"
            case AdapterType.OpenVPN =>
                return "OpenVPN"
            case AdapterType.Tailscale =>
                return "Tailscale"
            case AdapterType.ZeroTier =>
                return "ZeroTier"
            case AdapterType.EasyTier =>
                return "EasyTier"
            case AdapterType.GostRelay =>
                return "GostRelay"
        }
    }

    public operator func ==(other: AdapterType): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: AdapterType): Bool {
        return toString() != other.toString()
    }
}

// 定义在此、不在 component.dialer：这两个超时是契约层的缺省节律（DefaultDropTime /
// DefaultTLSTimeout 都从它推），拨号层只是消费者之一。原先 constant → dialer 这条 import
// 是 11 个模块的图里唯一一处契约反向引数据面（#123 接缝边 4，割 4 条之一）。
public let DefaultTCPTimeout: Duration = Duration.second * 5
public let DefaultUDPTimeout: Duration = DefaultTCPTimeout
public let DefaultDropTime: Duration = DefaultTCPTimeout * 12
public let DefaultTLSTimeout: Duration = DefaultTCPTimeout
public let DefaultTestURL: String = "https://www.gstatic.com/generate_204"

public class ErrNotSupport <: Exception {
    public init() {
        super("no support")
    }
}

public interface Connection {
    func Chains(): Chain
    func ProviderChains(): Chain
    func AppendToChains(adapter: ProxyAdapter): Unit
    func RemoteDestination(): String
}

private func getChainItem(items: ArrayList<String>, index: Int64): String {
    match (items.get(index)) {
        case Some(s) =>
            return s
        case None =>
            return ""
    }
}

public class Chain <: ToString {
    private let items: ArrayList<String>

    public init() {
        items = ArrayList<String>()
    }

    public init(items: ArrayList<String>) {
        this.items = items
    }

    public func Append(name: String): Unit {
        items.add(name)
    }

    public func Items(): Array<String> {
        return items.toArray()
    }

    public func Size(): Int64 {
        return items.size
    }

    public func toString(): String {
        if (items.size == 0) {
            return ""
        }
        if (items.size == 1) {
            return getChainItem(items, 0)
        }
        return "${getChainItem(items, items.size - 1)}[${getChainItem(items, 0)}]"
    }

    public func Last(): String {
        if (items.size == 0) {
            return ""
        }
        return getChainItem(items, 0)
    }
}

public interface Conn <: net.ExtendedConn & Connection {
}

public interface PacketConn <: net.EnhancePacketConn & Connection {
    func ResolveUDP(ctx: context.Context, metadata: Metadata): Unit
}

public interface Dialer {
    func DialContext(ctx: context.Context, network: String, address: String): net.Conn
    func ListenPacket(ctx: context.Context, network: String, address: String, rAddrPort: netip.AddrPort): net.PacketConn
}

public class ProxyInfo {
    public var XUDP: Bool = false
    public var TFO: Bool = false
    public var MPTCP: Bool = false
    public var SMUX: Bool = false
    public var Interface: String = ""
    public var RoutingMark: Int64 = 0
    public var ProviderName: String = ""
    public var DialerProxy: String = ""

    public init() {
    }
}

type ProxyInfoT = ProxyInfo

public interface ProxyAdapter {
    func Name(): String
    func Type(): AdapterType
    func Addr(): String
    func SupportUDP(): Bool
    func ProxyInfo(): ProxyInfoT
    func MarshalJSON(): Array<Byte>
    func DialContext(ctx: context.Context, metadata: Metadata): Conn
    func ListenPacketContext(ctx: context.Context, metadata: Metadata): PacketConn
    func SupportUOT(): Bool
    func IsL3Protocol(metadata: Metadata): Bool
    func Unwrap(metadata: Metadata, touch: Bool): Option<Proxy>
    func Close(): Unit
}

public struct DelayHistory {
    public let Time: Int64
    public let Delay: UInt16

    public init(time: Int64, delay: UInt16) {
        this.Time = time
        this.Delay = delay
    }
}

public struct ProxyState {
    public let Alive: Bool
    public let History: Array<DelayHistory>

    public init(alive: Bool, history: Array<DelayHistory>) {
        this.Alive = alive
        this.History = history
    }
}

type DelayHistoryT = DelayHistory

public interface Proxy <: ProxyAdapter {
    func Adapter(): ProxyAdapter
    func AliveForTestUrl(url: String): Bool
    func DelayHistory(): Array<DelayHistoryT>
    func ExtraDelayHistories(): HashMap<String, ProxyState>
    func LastDelayForTestUrl(url: String): UInt16
    func URLTest(ctx: context.Context, url: String, expectedStatus: utils.IntRanges<UInt16>): UInt16
}

public type DelayHistoryStoreType = Int64

// WriteBack 返回 (n, err) 元组契约（对齐 Go constant/adapters.go
// WriteBack(b []byte, addr net.Addr) (n int, err err)，十九批修正：
// 原签名丢失 err 使 handleUDPToLocal 无法在读端关闭时退出）。
public interface WriteBack {
    func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>)
}

public interface UDPPacket <: WriteBack {
    func Data(): Array<Byte>
    func Drop(): Unit
    func LocalAddr(): net.Addr
}

public interface UDPPacketInAddr {
    func InAddr(): net.Addr
}

type MetadataT = Metadata

public interface PacketAdapter <: UDPPacket {
    func Metadata(): MetadataT
    func Key(): String
}

class PacketAdapterImpl <: PacketAdapter {
    private let packet: UDPPacket
    private let metadata: MetadataT
    private let key: String

    init(packet: UDPPacket, metadata: MetadataT, key: String) {
        this.packet = packet
        this.metadata = metadata
        this.key = key
    }

    public func Data(): Array<Byte> {
        return packet.Data()
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        return packet.WriteBack(b, addr)
    }

    public func Drop(): Unit {
        packet.Drop()
    }

    public func LocalAddr(): net.Addr {
        return packet.LocalAddr()
    }

    public func Metadata(): MetadataT {
        return metadata
    }

    public func Key(): String {
        return key
    }
}

public func NewPacketAdapter(packet: UDPPacket, metadata: Metadata): PacketAdapter {
    return PacketAdapterImpl(packet, metadata, packet.LocalAddr().toString())
}

type WriteBackT = WriteBack

public interface WriteBackProxy <: WriteBack {
    func UpdateWriteBack(wb: WriteBackT): Unit
}

public interface PacketSender {
    func Send(packet: PacketAdapter): Unit
    func Process(conn: PacketConn, wb: WriteBackProxy): Unit
    func Close(): Unit
    func DoSniff(metadata: Metadata): Unit
    func AddMapping(originMetadata: Metadata, metadata: Metadata): Unit
    func RestoreReadFrom(addr: netip.Addr): netip.Addr
}

public struct GetOrCreateResult {
    public let Sender: PacketSender
    public let Existed: Bool

    public init(sender: PacketSender, existed: Bool) {
        this.Sender = sender
        this.Existed = existed
    }
}

public interface NatTable {
    func GetOrCreate(key: String, maker: () -> PacketSender): GetOrCreateResult
    func Delete(key: String): Unit
    func GetForLocalConn(lAddr: String, rAddr: String): Option<net.PacketConn>
    func AddForLocalConn(lAddr: String, rAddr: String, conn: net.PacketConn): Bool
    func RangeForLocalConn(lAddr: String, f: (String, net.PacketConn) -> Bool): Unit
    func GetOrCreateLockForLocalConn(lAddr: String, key: String): utils.CondEntry
    func DeleteForLocalConn(lAddr: String, key: String): Unit
    func DeleteLockForLocalConn(lAddr: String, key: String): Unit
}

package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/reject.go。
// 差异：
//   - nopConn.LocalAddr/RemoteAddr Go 返回 nil → Cangjie 非 Optional，
//     返回 emptyAddr（Network/toString 均空串）；SetRemoteAddr 解析失败后
//     RemoteDestination 走 adapterAddr 兜底分支，行为等价；
//   - NewPacketConn 包装会以 EnhancePacketConnImpl 遮蔽 nopPacketConn/
//     dnsPacketConn 的 WaitReadFrom（Cangjie 包装器不透传该方法），
//     ReadFrom 路径等价（[-] Go 的方法提升）。

import mutsumi_base.common.buf
import mutsumi_base.common.context
import mutsumi_base.common.io.EOFException
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant

public class Reject <: Base {
    private let drop: Bool

    init(opt: BaseOption, drop!: Bool = false) {
        super(opt)
        this.drop = drop
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        if (drop) {
            return NewConn(dropConn(), this)
        }
        return NewConn(nopConn(), this)
    }

    // ListenPacketContext implements C.ProxyAdapter
    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        let rerr = ResolveUDP(ctx, metadata)
        if (rerr.isSome()) {
            throw rerr.getOrThrow()
        }
        return NewPacketConn(nopPacketConn(), this)
    }

    public func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Option<Exception> {
        if (!metadata.Resolved()) {
            metadata.DstIP = netip.IPv4Unspecified()
        }
        return None
    }
}

public class RejectOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""

    public init() {
    }
}

public func NewRejectWithOption(option: RejectOption): Reject {
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Type = constant.AdapterType.Reject
    opt.UDP = true
    return Reject(opt)
}

public func NewReject(): Reject {
    let opt = BaseOption()
    opt.Name = "REJECT"
    opt.Type = constant.AdapterType.Reject
    opt.UDP = true
    opt.Prefer = constant.DNSPrefer.DualStack
    return Reject(opt)
}

public func NewRejectDrop(): Reject {
    let opt = BaseOption()
    opt.Name = "REJECT-DROP"
    opt.Type = constant.AdapterType.RejectDrop
    opt.UDP = true
    opt.Prefer = constant.DNSPrefer.DualStack
    return Reject(opt, drop: true)
}

public func NewPass(): Reject {
    let opt = BaseOption()
    opt.Name = "PASS"
    opt.Type = constant.AdapterType.Pass
    opt.UDP = true
    opt.Prefer = constant.DNSPrefer.DualStack
    return Reject(opt)
}

public func NewPassRule(): Reject {
    let opt = BaseOption()
    opt.Name = "PASS-RULE"
    opt.Type = constant.AdapterType.PassRule
    opt.UDP = true
    opt.Prefer = constant.DNSPrefer.DualStack
    return Reject(opt)
}

// emptyAddr：Go nopConn LocalAddr/RemoteAddr 的 nil 替身。
class emptyAddr <: net.Addr {
    public func Network(): String {
        return ""
    }

    public func toString(): String {
        return ""
    }
}

class nopConn <: net.Conn {
    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return (0, Some(EOFException()))
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        return Some(EOFException())
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return (0, Some(EOFException()))
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        return Some(EOFException())
    }

    public func Close(): Unit {
    }

    public func LocalAddr(): net.Addr {
        return emptyAddr()
    }

    public func RemoteAddr(): net.Addr {
        return emptyAddr()
    }

    public func SetDeadline(t: Int64): Unit {
    }

    public func SetReadDeadline(t: Int64): Unit {
    }

    public func SetWriteDeadline(t: Int64): Unit {
    }
}

let udpAddrIPv4Unspecified: net.UDPAddr = net.UDPAddr(netip.MustParseAddr("0.0.0.0"), 0)

class nopPacketConn <: net.PacketConn {
    public func WriteTo(b: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        return (length, None)
    }

    public func ReadFrom(b: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        return (0, udpAddrIPv4Unspecified, Some(EOFException()))
    }

    public func Close(): Unit {
    }

    public func LocalAddr(): net.Addr {
        return udpAddrIPv4Unspecified
    }

    public func SetDeadline(t: Int64): Unit {
    }

    public func SetReadDeadline(t: Int64): Unit {
    }

    public func SetWriteDeadline(t: Int64): Unit {
    }
}

class dropConn <: net.Conn {
    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return (0, Some(EOFException()))
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        sleep(constant.DefaultDropTime)
        return Some(EOFException())
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return (0, Some(EOFException()))
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        return Some(EOFException())
    }

    public func Close(): Unit {
    }

    public func LocalAddr(): net.Addr {
        return emptyAddr()
    }

    public func RemoteAddr(): net.Addr {
        return emptyAddr()
    }

    public func SetDeadline(t: Int64): Unit {
    }

    public func SetReadDeadline(t: Int64): Unit {
    }

    public func SetWriteDeadline(t: Int64): Unit {
    }
}

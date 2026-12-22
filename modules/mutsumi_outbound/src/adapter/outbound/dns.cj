package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/dns.go。
// 差异：
//   - Go chan dnsPacket → dnsPacketChan（MultiConditionMonitor 容量 1 队列，
//     阻塞发送/接收，ctx cancel → ErrClosed）；
//   - dnsPacketConn 的 WaitReadFrom 被 NewPacketConn→NewEnhancePacketConn
//     包装遮蔽（Cangjie 包装器不透传，ReadFrom 路径等价）；
//   - DstIP 缺省 127.0.0.2（对照 netip.AddrFrom4([4]byte{127,0,0,2})）。

import std.sync.{MultiConditionMonitor, ConditionID}

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.pool
import mutsumi_core.component.resolver
import mutsumi_contract.constant
import mutsumi_log.log.Debugln

public class Dns <: Base {
    init(opt: BaseOption) {
        super(opt)
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let (left, right) = net.Pipe()
        spawn {
            let _ = resolver.RelayDnsConn(context.Background(), right, 0)
        }
        return NewConn(left, this)
    }

    // ListenPacketContext implements C.ProxyAdapter
    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        Debugln("[DNS] hijack udp:${metadata.RemoteAddress()} from ${metadata.SourceAddrPort().toString()}")
        let rerr = ResolveUDP(ctx, metadata)
        if (rerr.isSome()) {
            throw rerr.getOrThrow()
        }
        let (ictx, cancel) = context.WithCancel(context.Background())
        return NewPacketConn(dnsPacketConn(ictx, cancel), this)
    }

    public func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Option<Exception> {
        if (!metadata.Resolved()) {
            metadata.DstIP = netip.MustParseAddr("127.0.0.2")
        }
        return None
    }
}

// dnsPacket：中继响应包（对照 Go dnsPacket；addr 为请求来源地址）。
struct dnsPacket {
    let data: Array<Byte>
    let put: () -> Unit
    let addr: net.Addr

    init(data: Array<Byte>, put: () -> Unit, addr: net.Addr) {
        this.data = data
        this.put = put
        this.addr = addr
    }
}

// dnsPacketChan：容量 1 的 dnsPacket 队列（对照 Go chan dnsPacket）。
// 发送阻塞直至被接收或 ctx 取消；接收阻塞直至有包或 ctx 取消。
class dnsPacketChan {
    private let mon = MultiConditionMonitor()
    private let cid: ConditionID
    private let ctx: context.Context
    private var item: Option<dnsPacket> = None

    init(ctx: context.Context) {
        this.ctx = ctx
        mon.lock()
        cid = mon.newCondition()
        mon.unlock()
    }

    // send：阻塞发送；ctx 取消时返回 false（调用方负责 put 回收）。
    func send(p: dnsPacket): Bool {
        mon.lock()
        while (true) {
            if (ctx.Done()) {
                mon.unlock()
                return false
            }
            if (item.isNone()) {
                item = Some(p)
                mon.notifyAll(cid)
                mon.unlock()
                return true
            }
            mon.wait(cid, timeout: Duration.millisecond * 200)
        }
        return false // 不可达
    }

    // recv：阻塞接收；ctx 取消返回 None（ErrClosed 语义）。
    func recv(): Option<dnsPacket> {
        mon.lock()
        while (true) {
            if (item.isSome()) {
                let p = item.getOrThrow()
                item = None
                mon.notifyAll(cid)
                mon.unlock()
                return Some(p)
            }
            if (ctx.Done()) {
                mon.unlock()
                return None
            }
            mon.wait(cid, timeout: Duration.millisecond * 200)
        }
        return None // 不可达
    }
}

// udpAddrLocalhost：对照 Go LocalAddr 127.0.0.1:53（须先于使用处声明，
// Cangjie 顶层 let 按声明序初始化）。
let udpAddrLocalhost: net.UDPAddr = net.UDPAddr(netip.MustParseAddr("127.0.0.1"), 53)

// dnsPacketConn implements net.PacketConn（对照 Go dnsPacketConn）。
class dnsPacketConn <: net.PacketConn {
    private let response: dnsPacketChan
    private let ctx: context.Context
    private let cancel: () -> Unit

    init(ctx: context.Context, cancel: () -> Unit) {
        this.ctx = ctx
        this.cancel = cancel
        this.response = dnsPacketChan(ctx)
    }

    public func ReadFrom(p: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        match (response.recv()) {
            case Some(packet) =>
                let n = if (length < packet.data.size) {
                    length
                } else {
                    packet.data.size
                }
                var i: Int64 = 0
                while (i < n) {
                    p[offset + i] = packet.data[i]
                    i += 1
                }
                packet.put()
                return (n, packet.addr, None)
            case None =>
                return (0, udpAddrLocalhost, Some(net.ErrClosedException()))
        }
    }

    public func WriteTo(p: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        if (ctx.Done()) {
            return (0, Some(net.ErrClosedException()))
        }
        if (length > resolver.SafeDnsPacketSize) {
            // wtf???
            return (length, None)
        }
        let buf = pool.Get(resolver.SafeDnsPacketSize)
        let put: () -> Unit = { => let _ = pool.Put(buf) }
        // 拷贝避免 WriteTo 返回后 p 被修改
        var i: Int64 = 0
        while (i < length) {
            buf[i] = p[offset + i]
            i += 1
        }
        spawn { // 不阻塞 WriteTo
            let (ictx, icancel) = context.WithTimeout(ctx, Duration.millisecond * resolver.DefaultDnsRelayTimeout)
            let (data, rerr) = resolver.RelayDnsPacket(ictx, buf[0..length], buf)
            icancel()
            if (rerr.isNone()) {
                let packet = dnsPacket(data, put, addr)
                if (!response.send(packet)) {
                    put()
                }
            } else {
                put()
            }
        }
        return (length, None)
    }

    public func Close(): Unit {
        cancel()
    }

    public func LocalAddr(): net.Addr {
        return udpAddrLocalhost
    }

    public func SetDeadline(t: Int64): Unit {
    }

    public func SetReadDeadline(t: Int64): Unit {
    }

    public func SetWriteDeadline(t: Int64): Unit {
    }
}

public class DnsOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""

    public init() {
    }
}

public func NewDnsWithOption(option: DnsOption): Dns {
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Type = constant.AdapterType.Dns
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = true
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    return Dns(opt)
}

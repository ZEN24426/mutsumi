package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/base.go。
// 差异：
//   - Go Base 内嵌式组合 + 返回 (conn, err) → Cangjie 类继承 Base + 失败 throw
//     （constant.ProxyAdapter.DialContext 契约，tunnel.cj 实证）；
//   - [-] autoCloseProxyAdapter / runtime.SetFinalizer（Cangjie 无 finalizer，
//     ParseProxy 不再包一层自动关闭包装）；
//   - [-] AddRef/NewRefConn 包装（仅 autoClose 路径使用）；
//   - NewConn/NewPacketConn 的 syscall.Conn / ipstackConn 类型分支无法探测，
//     统一不包 DeadlineConn（本批出站产物为真实 net conn/nop conn/pipe，
//     均能正确处理 deadline 或忽略之；transport 出站批次再评估）；
//   - conn/packetConn 的 Upstream 返回内层包装对象；Reader/WriterReplaceable true。

import std.collection.ArrayList

import mutsumi_base.common.pool.RawSlab
import mutsumi_base.common.buf
import mutsumi_base.common.context
import mutsumi_schema.common.json
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.utils
import mutsumi_core.component.dialer
import mutsumi_core.component.proxydialer
import mutsumi_core.component.resolver
import mutsumi_contract.constant

// ProxyAdapter：出站适配器公共接口（对照 Go outbound.ProxyAdapter）。
// WriteMapping：控制面 JSON 快路径，交出「本层键值」而不是序列化后的文本，
// 让 adapter.Proxy 拼外层字段时无需把内层对象先 marshal 成文本再 parse 回来。
public interface ProxyAdapter <: constant.ProxyAdapter {
    func DialOptions(): Array<dialer.DialOption>
    func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Option<Exception>
    func WriteMapping(m: json.JsonMapping): Unit
}

public class BaseOption {
    public var Name: String = ""
    public var Addr: String = ""
    public var Type: constant.AdapterType = constant.AdapterType.Direct
    public var ProviderName: String = ""
    public var UDP: Bool = false
    public var XUDP: Bool = false
    public var TFO: Bool = false
    public var MPTCP: Bool = false
    public var Interface: String = ""
    public var RoutingMark: Int64 = 0
    public var Prefer: constant.DNSPrefer = constant.DNSPrefer.DualStack

    public init() {
    }
}

// NewBase：Base 工厂（对照 Go NewBase）。
public func NewBase(opt: BaseOption): Base {
    return Base(opt)
}

// open：Direct/Dns/Reject/Rematch 等出站子类继承并 redef 拨号方法
// （Cangjie class/func 默认 final）。
open public class Base <: ProxyAdapter {
    protected let nameV: String
    protected let addrV: String
    protected let tpV: constant.AdapterType
    protected let pdNameV: String
    protected let udpV: Bool
    protected let xudpV: Bool
    protected let tfoV: Bool
    protected let mpTcpV: Bool
    protected let ifaceV: String
    protected let rmarkV: Int64
    protected let preferV: constant.DNSPrefer
    protected let idV: utils.UUID

    public init(opt: BaseOption) {
        this.nameV = opt.Name
        this.addrV = opt.Addr
        this.tpV = opt.Type
        this.pdNameV = opt.ProviderName
        this.udpV = opt.UDP
        this.xudpV = opt.XUDP
        this.tfoV = opt.TFO
        this.mpTcpV = opt.MPTCP
        this.ifaceV = opt.Interface
        this.rmarkV = opt.RoutingMark
        this.preferV = opt.Prefer
        this.idV = utils.NewUUIDV4()
    }

    // Name implements C.ProxyAdapter
    public func Name(): String {
        return nameV
    }

    // Id implements C.ProxyAdapter
    public func Id(): String {
        return idV.toString()
    }

    // Type implements C.ProxyAdapter
    public func Type(): constant.AdapterType {
        return tpV
    }

    open public func DialContext(_: context.Context, _: constant.Metadata): constant.Conn {
        throw constant.ErrNotSupport()
    }

    // ListenPacketContext implements C.ProxyAdapter
    open public func ListenPacketContext(_: context.Context, _: constant.Metadata): constant.PacketConn {
        throw constant.ErrNotSupport()
    }

    // SupportUOT implements C.ProxyAdapter（open：trusttunnel 等覆写）
    open public func SupportUOT(): Bool {
        return false
    }

    // SupportUDP implements C.ProxyAdapter（open：outboundgroup 分组覆写）
    open public func SupportUDP(): Bool {
        return udpV
    }

    // ProxyInfo implements C.ProxyAdapter（open：socks5/http 等出站覆写补 DialerProxy）
    open public func ProxyInfo(): constant.ProxyInfo {
        let info = constant.ProxyInfo()
        info.XUDP = xudpV
        info.TFO = tfoV
        info.MPTCP = mpTcpV
        info.SMUX = false
        info.Interface = ifaceV
        info.RoutingMark = rmarkV
        info.ProviderName = pdNameV
        return info
    }

    // IsL3Protocol implements C.ProxyAdapter
    open public func IsL3Protocol(_: constant.Metadata): Bool {
        return false
    }

    // WriteMapping implements 控制面 JSON 快路径（open：outboundgroup 分组覆写）。
    // 只负责「本层的键」，由 adapter.Proxy 统一并入 history/alive/name 等外层键，
    // 这样一次 GET /proxies 不必把内层对象先序列化成文本再解析回来。
    open public func WriteMapping(m: json.JsonMapping): Unit {
        m.Put("type", Type().toString())
        m.Put("id", Id())
    }

    // MarshalJSON implements C.ProxyAdapter（open：outboundgroup 分组覆写）
    open public func MarshalJSON(): Array<Byte> {
        let m = json.JsonMapping()
        WriteMapping(m)
        return m.Bytes()
    }

    // Addr implements C.ProxyAdapter
    public func Addr(): String {
        return addrV
    }

    // Unwrap implements C.ProxyAdapter（open：outboundgroup 分组覆写）
    open public func Unwrap(_: constant.Metadata, _: Bool): Option<constant.Proxy> {
        return None
    }

    open public func Close(): Unit {
    }

    // DialOptions return []dialer.Option from struct
    public func DialOptions(): Array<dialer.DialOption> {
        let opts = ArrayList<dialer.DialOption>()
        if (ifaceV != "") {
            opts.add(dialer.WithInterface(ifaceV))
        }
        if (rmarkV != 0) {
            opts.add(dialer.WithRoutingMark(Int32(rmarkV)))
        }
        match (preferV) {
            case constant.DNSPrefer.IPv4Only =>
                opts.add(dialer.WithOnlySingleStack(true))
            case constant.DNSPrefer.IPv6Only =>
                opts.add(dialer.WithOnlySingleStack(false))
            case constant.DNSPrefer.IPv4Prefer =>
                opts.add(dialer.WithPreferIPv4())
            case constant.DNSPrefer.IPv6Prefer =>
                opts.add(dialer.WithPreferIPv6())
            case constant.DNSPrefer.DualStack =>
                ()
        }
        if (tfoV) {
            opts.add(dialer.WithTFO(true))
        }
        if (mpTcpV) {
            opts.add(dialer.WithMPTCP(true))
        }
        return opts.toArray()
    }

    open public func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Option<Exception> {
        if (!metadata.Resolved()) {
            let (ip, err) = resolveIPWithResolver(ctx, metadata.Host, preferV, resolver.DefaultResolver)
            if (err.isSome()) {
                return Some(Exception("can't resolve ip: ${err.getOrThrow().message}"))
            }
            metadata.DstIP = ip
        }
        return None
    }
}

// dialerAsConstant：component.dialer.Dialer（元组返回）→ constant.Dialer
// （throw 契约）适配器。
class dialerAsConstant <: constant.Dialer {
    private let d: dialer.Dialer

    init(d: dialer.Dialer) {
        this.d = d
    }

    public func DialContext(ctx: context.Context, network: String, address: String): net.Conn {
        let (c, err) = d.DialContext(ctx, network, address)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        return c.getOrThrow()
    }

    public func ListenPacket(ctx: context.Context, network: String, address: String, rAddrPort: netip.AddrPort): net.PacketConn {
        let (pc, err) = d.ListenPacket(ctx, network, address, rAddrPort)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        return pc.getOrThrow()
    }
}

// BasicOption：proxy 映射解码的公共基础选项（对照 Go BasicOption，
// proxy tag 经 @Tag 注解由 structure.Decoder(TagName:"proxy") 解析）。
public class BasicOption {
    @Tag["tfo,omitempty"]
    public var TFO: Bool = false
    @Tag["mptcp,omitempty"]
    public var MPTCP: Bool = false
    @Tag["interface-name,omitempty"]
    public var Interface: String = ""
    @Tag["routing-mark,omitempty"]
    public var RoutingMark: Int64 = 0
    // ip-version：枚举字段以 String 承载（rawconfig 先例：std.reflect 无法为
    // enum 字段生成 TypeInfo，解析延迟到 New* 构造期经 constant.ParseDNSPrefer）。
    @Tag["ip-version,omitempty"]
    public var IPVersion: String = ""
    @Tag["dialer-proxy,omitempty"]
    public var DialerProxy: String = ""
    //
    // 以下参数仅供内部使用，禁止由结构解码器赋值（Go proxy:"-"）
    //
    @Tag["-"]
    public var DialerForAPI: Option<constant.Dialer> = None // API 使用的 dialer，优先级高于上述所有配置
    @Tag["-"]
    public var TunnelForAPI: Option<constant.Tunnel> = None
    @Tag["-"]
    public var ProviderName: String = ""

    public init() {
    }

    public func NewDialer(opts: Array<dialer.DialOption>): constant.Dialer {
        var cDialer = DialerForAPI
        if (cDialer.isNone()) {
            if (DialerProxy != "") {
                // proxydialer 要求 tunnel 暴露代理表（proxydialer.Tunnel）；
                // 不支持时对照 Go 断言失败路径报错
                let t = NewTunnel()
                let ptOpt = t as proxydialer.Tunnel
                if (ptOpt.isNone()) {
                    throw IllegalArgumentException("dialer proxy: tunnel ${DialerProxy} not support proxies")
                }
                cDialer = Some(proxydialer.NewByName(DialerProxy, ptOpt.getOrThrow()))
            } else {
                cDialer = Some(dialerAsConstant(dialer.NewDialer(opts)))
            }
        }
        return cDialer.getOrThrow()
    }

    public func NewTunnel(): constant.Tunnel {
        return TunnelForAPI.getOrThrow()
    }
}

// ==== conn / packetConn 包装（对照 base.go 末段）====

class conn <: constant.Conn & net.SlabConn & net.WriteCloser {
    private let ext: net.ExtendedConn
    // 本层只做目的地址/链路归属的记录，字节纯透传，故可直通堆外快路径。
    private let slabInner: Option<net.SlabConn>
    private let chainV: constant.Chain
    private let pdChainV: constant.Chain
    private let adapterAddr: String

    init(c: net.Conn, a: constant.ProxyAdapter) {
        this.ext = net.NewExtendedConn(c)
        this.slabInner = net.SlabChain(c)
        this.chainV = constant.Chain()
        this.pdChainV = constant.Chain()
        this.adapterAddr = a.Addr()
        this.AppendToChains(a)
    }

    public func RemoteDestination(): String {
        let remoteAddr = RemoteAddr()
        let m = constant.Metadata()
        m.SetRemoteAddr(remoteAddr)
        if (m.Valid()) {
            return m.toString()
        }
        let hp = net.SplitHostPort(adapterAddr)
        return hp.Host
    }

    // Chains implements C.Connection
    public func Chains(): constant.Chain {
        return chainV
    }

    // ProviderChains implements C.Connection
    public func ProviderChains(): constant.Chain {
        return pdChainV
    }

    // AppendToChains implements C.Connection
    public func AppendToChains(a: constant.ProxyAdapter): Unit {
        chainV.Append(a.Name())
        pdChainV.Append(a.ProxyInfo().ProviderName)
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return ext.Read(buffer, offset, length)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return ext.Write(buffer, offset, length)
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        return ext.ReadBuffer(buffer)
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        return ext.WriteBuffer(buffer)
    }

    public func Close(): Unit {
        ext.Close()
    }

    public func LocalAddr(): net.Addr {
        return ext.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return ext.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        ext.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        ext.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        ext.SetWriteDeadline(t)
    }

    public func CloseWrite(): Unit {
        match (ext as net.WriteCloser) {
            case Some(w) =>
                w.CloseWrite()
            case None =>
                Close()
        }
    }

    public func Upstream(): Any {
        return ext
    }

    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        match (slabInner) {
            case Some(s) =>
                return s.ReadSlab(slab)
            case None =>
                return (0, Some(Exception("outbound: conn is not slab capable")))
        }
    }

    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        match (slabInner) {
            case Some(s) =>
                return s.WriteSlab(slab, length)
            case None =>
                return Some(Exception("outbound: conn is not slab capable"))
        }
    }

    public func PendingSlab(slab: RawSlab): (Int64, Option<Exception>) {
        match (slabInner) {
            case Some(s) =>
                return s.PendingSlab(slab)
            case None =>
                return (0, None)
        }
    }

    public func OnSpliced(n: Int64, asRead: Bool): Unit {
        match (slabInner) {
            case Some(s) =>
                s.OnSpliced(n, asRead)
            case None =>
                let _ = 1
        }
    }

    public func NativePeer(): Option<net.NativeTcpConn> {
        match (slabInner) {
            case Some(s) =>
                return s.NativePeer()
            case None =>
                return None
        }
    }

    public func ReaderReplaceable(): Bool {
        return true
    }

    public func WriterReplaceable(): Bool {
        return true
    }
}

// NewConn：包装出站连接并记录 chain（对照 Go NewConn，[-] DeadlineConn 分支）。
public func NewConn(c: net.Conn, a: constant.ProxyAdapter): constant.Conn {
    return conn(c, a)
}

class packetConn <: constant.PacketConn {
    private let epc: net.EnhancePacketConn
    private let chainV: constant.Chain
    private let pdChainV: constant.Chain
    private let adapterName: String
    private let connID: String
    private let adapterAddr: String
    private let resolveUDPFn: (context.Context, constant.Metadata) -> Option<Exception>

    init(pc: net.PacketConn, a: ProxyAdapter) {
        this.epc = net.NewEnhancePacketConn(pc)
        this.chainV = constant.Chain()
        this.pdChainV = constant.Chain()
        this.adapterName = a.Name()
        this.connID = utils.NewUUIDV4().toString()
        this.adapterAddr = a.Addr()
        this.resolveUDPFn = { ctx, m => a.ResolveUDP(ctx, m) }
        this.AppendToChains(a)
    }

    public func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Unit {
        let _ = resolveUDPFn(ctx, metadata)
    }

    public func RemoteDestination(): String {
        // 对照上游 packetConn.RemoteDestination：直接返回 adapter.Addr()。
        // 注意 DIRECT 的 Addr() 为空串，且 host:port 需保留端口（旧实现
        // SplitHostPort().Host 会丢端口并对空串抛异常）。
        return adapterAddr
    }

    // Chains implements C.Connection
    public func Chains(): constant.Chain {
        return chainV
    }

    // ProviderChains implements C.Connection
    public func ProviderChains(): constant.Chain {
        return pdChainV
    }

    // AppendToChains implements C.Connection
    public func AppendToChains(a: constant.ProxyAdapter): Unit {
        chainV.Append(a.Name())
        pdChainV.Append(a.ProxyInfo().ProviderName)
    }

    public func WaitReadFrom(): net.WaitReadFromResult {
        return epc.WaitReadFrom()
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        return epc.ReadFrom(buffer, offset, length)
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        return epc.WriteTo(buffer, offset, length, addr)
    }

    public func LocalAddr(): net.Addr {
        // CustomAddr 让 quic-go 的 connMultiplexer 满意（对照 Go 注释）
        return net.NewCustomAddr(adapterName, connID, epc.LocalAddr())
    }

    public func Close(): Unit {
        epc.Close()
    }

    public func SetDeadline(t: Int64): Unit {
        epc.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        epc.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        epc.SetWriteDeadline(t)
    }
}

// NewPacketConn：包装出站 UDP 连接并记录 chain（对照 Go NewPacketConn）。
public func NewPacketConn(pc: net.PacketConn, a: ProxyAdapter): constant.PacketConn {
    return packetConn(pc, a)
}

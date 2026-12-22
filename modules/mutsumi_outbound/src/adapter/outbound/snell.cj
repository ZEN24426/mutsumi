package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/snell.go（v1–v6；shadow-tls/restls/jls/reuse 池 [-]）。
// TCP：dialer → snell.StreamConn → WriteHeader(WithReuse)；UDP：StreamConn →
// WriteUDPHeader（v4+ 读 CommandTunnel reply）→ snell.PacketConn。
// userkey（批 151-B，上游 d569d9eb）：v6 出站把 ClientID 写进请求头，入站侧已解析并落 InUser。

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_core.component.dialer
import mutsumi_contract.constant
import mutsumi_proto.transport.simpleobfs as obfs
import mutsumi_proto.transport.snell

// SnellObfsOption：simple-obfs 选项。
public class SnellObfsOption {
    @Tag["mode,omitempty"]
    public var Mode: String = ""
    @Tag["host,omitempty"]
    public var Host: String = ""

    public init() {
    }
}

public class SnellOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["psk"]
    public var Psk: String = ""
    @Tag["userkey,omitempty"]
    public var UserKey: String = ""
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["version,omitempty"]
    public var Version: Int64 = 0
    @Tag["reuse,omitempty"]
    public var Reuse: Bool = false
    @Tag["mode,omitempty"]
    public var Mode: String = ""
    @Tag["obfs-opts,omitempty"]
    public var ObfsOpts: SnellObfsOption = SnellObfsOption()

    public init() {
    }
}

public class Snell <: Base {
    private let option: SnellOption
    private let psk: Array<Byte>
    private let userKey: Array<Byte>
    private let version: Int64
    private let v6mode: Int64
    private let reuse: Bool
    private let dialerV: constant.Dialer
    private let addr: String

    init(baseOpt: BaseOption, option: SnellOption, dOpts: Array<dialer.DialOption>) {
        super(baseOpt)
        this.option = option
        this.psk = option.Psk.toArray()
        this.userKey = option.UserKey.toArray()
        // v5 服务器向后兼容 v4 客户端（上游 NewSnell 的 backward compatible 段）。
        let v = if (option.Version == 0) {
            snell.DefaultSnellVersion
        } else if (option.Version == snell.Version5) {
            snell.Version4
        } else {
            option.Version
        }
        this.version = v
        let (v6m, _) = snell.ParseV6Mode(option.Mode)
        this.v6mode = v6m
        // reuse 只在 v2（恒）与 v4/v6（按配置）生效，v3 写了也不改变线上命令字。
        this.reuse = v == snell.Version2 ||
            ((v == snell.Version4 || v == snell.Version6) && option.Reuse)
        this.dialerV = option.Basic.NewDialer(dOpts)
        this.addr = net.JoinHostPort(option.Server, option.Port.toString())
    }

    // obfsWrap：simple-obfs（http/tls）包裹原始 TCP（v1–v5；v6 构造期拒绝）。
    private func obfsWrap(c: net.Conn): net.Conn {
        match (option.ObfsOpts.Mode) {
            case "tls" =>
                let host = if (option.ObfsOpts.Host != "") { option.ObfsOpts.Host } else { "bing.com" }
                return obfs.TLSObfsClient(c, host)
            case "http" =>
                let host = if (option.ObfsOpts.Host != "") { option.ObfsOpts.Host } else { "bing.com" }
                return obfs.HTTPObfsClient(c, host, option.Port.toString())
            case _ =>
                return c
        }
    }

    private func writeHeader(c: snell.Snell, metadata: constant.Metadata): Option<Exception> {
        try {
            if (metadata.NetWork == constant.NetWork.UDP) {
                snell.WriteUDPHeader(c, version, userKey)
                if (version >= snell.Version4) {
                    c.ReadReply()
                }
            } else {
                var host = metadata.Host
                if (host == "") {
                    host = metadata.DstIP.toString()
                }
                snell.WriteHeaderWithReuse(c, host, metadata.DstPort, version, reuse, userKey)
            }
            return None
        } catch (e: Exception) {
            return Some(e)
        }
    }

    public func StreamConnContext(ctx: context.Context, c: net.Conn,
        metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        let obfConn = obfsWrap(c)
        let sc = try {
            if (version >= snell.Version6) {
                snell.StreamConnV6(obfConn, psk, v6mode)
            } else {
                snell.StreamConn(obfConn, psk, version)
            }
        } catch (e: Exception) {
            return (c, Some(e))
        }
        let herr = writeHeader(sc, metadata)
        if (herr.isSome()) {
            return (c, herr)
        }
        return (sc, None)
    }

    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addr)
        } catch (e: Exception) {
            throw Exception("${addr} connect error: ${e.message}")
        }
        let (sc, err) = StreamConnContext(ctx, c, metadata)
        if (err.isSome()) {
            safeConnClose(c, err)
            throw err.getOrThrow()
        }
        return NewConn(sc, this)
    }

    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        let rerr = ResolveUDP(ctx, metadata)
        if (rerr.isSome()) {
            throw rerr.getOrThrow()
        }
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addr)
        } catch (e: Exception) {
            throw e
        }
        let (sc, err) = StreamConnContext(ctx, c, metadata)
        if (err.isSome()) {
            safeConnClose(c, err)
            throw err.getOrThrow()
        }
        return NewPacketConn(snell.NewPacketConn(sc), this)
    }

    public func SupportUDP(): Bool {
        return option.UDP
    }
}

// blankSnell：构造失败占位（错误分支返回，能力不被使用）。
func blankSnell(option: SnellOption): Snell {
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.Snell
    return Snell(opt, option, Array<dialer.DialOption>())
}

// NewSnell：校验次序与文案对齐上游 NewSnell（backward compatible → userkey → 版本分派 →
// mode）。上游对 psk 不存在"必填"检查（v1–v4 允许空 psk，只按 Argon2id 派生），故此处也不拦。
public func NewSnell(option: SnellOption): (Snell, Option<Exception>) {
    let addr = net.JoinHostPort(option.Server, option.Port.toString())
    let obfsMode = option.ObfsOpts.Mode
    // 上游 switch obfsOption.Mode：未知 mode 直接报错；shadow-tls/restls/jls 本端未接线，
    // 宁可显式拒绝也不能静默降级成裸 snell（那会连上插件服务器并卡死）。
    if (obfsMode != "" && obfsMode != "tls" && obfsMode != "http") {
        return (blankSnell(option), Some(Exception("snell ${addr} obfs mode error: ${obfsMode}")))
    }
    // backward compatible：0 → 默认 1，5 → 4（上游改的是值拷贝，这里也不回写 option，
    // 归一化只影响本函数的校验与 Snell.init 里的同一套推导）。
    let version = if (option.Version == 0) {
        snell.DefaultSnellVersion
    } else if (option.Version == snell.Version5) {
        snell.Version4
    } else {
        option.Version
    }
    let userKey = option.UserKey.toArray()
    if (userKey.size > snell.MaxClientIDLength) {
        return (blankSnell(option), Some(Exception("snell ${addr} userkey must be at most 255 bytes")))
    }
    if (userKey.size > 0 && version != snell.Version6) {
        return (blankSnell(option), Some(Exception("snell ${addr} userkey is only supported on version 6")))
    }
    if (version == snell.Version1 || version == snell.Version2) {
        if (option.UDP) {
            return (blankSnell(option), Some(Exception("snell version ${version} not support UDP")))
        }
    } else if (version == snell.Version3 || version == snell.Version4) {
        ()
    } else if (version == snell.Version6) {
        let pe = snell.ValidateV6PSK(option.Psk.toArray())
        if (pe.isSome()) {
            return (blankSnell(option), Some(Exception("snell ${addr} ${pe.getOrThrow().message}")))
        }
        if (obfsMode == "tls" || obfsMode == "http") {
            // v6 用 psk 派生的流量塑形取代 simple-obfs。
            return (blankSnell(option), Some(Exception("snell ${addr} version 6 does not support obfs mode ${obfsMode}")))
        }
        let (_, me) = snell.ParseV6Mode(option.Mode)
        if (me.isSome()) {
            return (blankSnell(option), Some(Exception("snell ${addr} ${me.getOrThrow().message}")))
        }
    } else {
        return (blankSnell(option), Some(Exception("snell version error: ${version}")))
    }
    if (option.Mode != "" && version != snell.Version6) {
        return (blankSnell(option), Some(Exception("snell ${addr} mode is only supported on version 6")))
    }
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.Snell
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    let dOpts = Base(opt).DialOptions()
    return (Snell(opt, option, dOpts), None)
}
package mutsumi_outbound.adapter

// 对照 mihomo adapter/parser.go。
// 差异：
//   - Go functional options（ProxyOption func）→ ProxyOption 类 +
//     WithDialerForAPI/WithTunnelForAPI/WithProviderName 工厂（Cangjie 闭包
//     不能捕获 var，函数式选项无法改写共享状态）；
//   - [-] smux（SingMuxOption → NewSingMux 分支，transport 批次）；
//   - [-] NewAutoCloseProxyAdapter / runtime.SetFinalizer（Cangjie 无 finalizer）；
//   - 仅支持已移植类型：direct/dns/reject/rematch/socks5/http/vmess/ss/vless/trojan；其余类型报
//     "unsupport proxy type"（后续批次逐步放开）。

import std.collection.HashMap

import mutsumi_outbound.adapter.outbound
import mutsumi_schema.common.structure
import mutsumi_base.common.utils
import mutsumi_contract.constant

// ProxyOption：ParseProxy 的可选参数（对照 Go proxyOption）。
public class ProxyOption {
    public var DialerForAPI: Option<constant.Dialer> = None
    public var TunnelForAPI: Option<constant.Tunnel> = None
    public var ProviderName: String = ""

    public init() {
    }
}

public func WithDialerForAPI(dialer: constant.Dialer): ProxyOption {
    let o = ProxyOption()
    o.DialerForAPI = Some(dialer)
    return o
}

public func WithTunnelForAPI(tunnel: constant.Tunnel): ProxyOption {
    let o = ProxyOption()
    o.TunnelForAPI = Some(tunnel)
    return o
}

public func WithProviderName(name: String): ProxyOption {
    let o = ProxyOption()
    o.ProviderName = name
    return o
}

func applyProxyOptions(options: Array<ProxyOption>): ProxyOption {
    let merged = ProxyOption()
    for (o in options) {
        if (o.DialerForAPI.isSome()) {
            merged.DialerForAPI = o.DialerForAPI
        }
        if (o.TunnelForAPI.isSome()) {
            merged.TunnelForAPI = o.TunnelForAPI
        }
        if (o.ProviderName != "") {
            merged.ProviderName = o.ProviderName
        }
    }
    return merged
}

// closeQuietly：解析失败时释放已在构造期注册的进程级状态（上游 dd74780d）。
func closeQuietly(adapter: outbound.ProxyAdapter): Unit {
    try {
        adapter.Close()
    } catch (_: Exception) {
        ()
    }
}

// ParseProxy 解析代理映射为 C.Proxy（对照 Go ParseProxy）。
// 返回 (proxy, err)；type 缺失/非字符串 → "missing type"，
// 未知类型 → "unsupport proxy type: xxx"。
public func ParseProxy(mapping: HashMap<String, Any>, options: Array<ProxyOption>): (Option<constant.Proxy>, Option<Exception>) {
    let opt = applyProxyOptions(options)
    let decoder = structure.NewDecoder(structure.Option(TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer))
    let typeRaw = mapping.get("type")
    if (typeRaw.isNone() || !(typeRaw.getOrThrow() is String)) {
        return (None, Some(Exception("missing type")))
    }
    let proxyType = (typeRaw.getOrThrow() as String).getOrThrow()

    // 解码 + 回填 BasicOption 内部字段（Go 在 Decode 前预置，语义等价：
    // 这些字段无 proxy tag，decoder 不会覆盖）。
    func setBasic(basic: outbound.BasicOption): Unit {
        basic.DialerForAPI = opt.DialerForAPI
        basic.TunnelForAPI = opt.TunnelForAPI
        basic.ProviderName = opt.ProviderName
    }

    var proxy: Option<outbound.ProxyAdapter> = None
    match (proxyType) {
        case "direct" =>
            let directOption = outbound.DirectOption()
            try {
                decoder.Decode(mapping, directOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(directOption.Basic)
            proxy = Some(outbound.NewDirectWithOption(directOption))
        case "dns" =>
            let dnsOption = outbound.DnsOption()
            try {
                decoder.Decode(mapping, dnsOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(dnsOption.Basic)
            proxy = Some(outbound.NewDnsWithOption(dnsOption))
        case "reject" =>
            let rejectOption = outbound.RejectOption()
            try {
                decoder.Decode(mapping, rejectOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(rejectOption.Basic)
            proxy = Some(outbound.NewRejectWithOption(rejectOption))
        case "rematch" =>
            let rematchOption = outbound.RematchOption()
            try {
                decoder.Decode(mapping, rematchOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(rematchOption.Basic)
            let (rematch, rerr) = outbound.NewRematch(rematchOption)
            if (rerr.isSome()) {
                return (None, rerr)
            }
            proxy = Some(rematch)
        case "socks5" =>
            let socksOption = outbound.Socks5Option()
            try {
                decoder.Decode(mapping, socksOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(socksOption.Basic)
            let (socks5, serr) = outbound.NewSocks5(socksOption)
            if (serr.isSome()) {
                return (None, serr)
            }
            proxy = Some(socks5)
        case "vmess" =>
            let vmessOption = outbound.VmessOption()
            try {
                decoder.Decode(mapping, vmessOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(vmessOption.Basic)
            let (vm, verr) = outbound.NewVmess(vmessOption)
            if (verr.isSome()) {
                return (None, verr)
            }
            proxy = Some(vm)
        case "ss" =>
            let ssOption = outbound.ShadowSocksOption()
            try {
                decoder.Decode(mapping, ssOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(ssOption.Basic)
            let (ss, sserr) = outbound.NewShadowSocks(ssOption)
            if (sserr.isSome()) {
                return (None, sserr)
            }
            proxy = Some(ss)
        case "vless" =>
            let vlessOption = outbound.VlessOption()
            try {
                decoder.Decode(mapping, vlessOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(vlessOption.Basic)
            let (vl, vlerr) = outbound.NewVless(vlessOption)
            if (vlerr.isSome()) {
                return (None, vlerr)
            }
            proxy = Some(vl)
        case "http" =>
            let httpOption = outbound.HttpOption()
            try {
                decoder.Decode(mapping, httpOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(httpOption.Basic)
            let (http, herr) = outbound.NewHttp(httpOption)
            if (herr.isSome()) {
                return (None, herr)
            }
            proxy = Some(http)
        case "trojan" =>
            let trojanOption = outbound.TrojanOption()
            try {
                decoder.Decode(mapping, trojanOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(trojanOption.Basic)
            let (tj, tjerr) = outbound.NewTrojan(trojanOption)
            if (tjerr.isSome()) {
                return (None, tjerr)
            }
            proxy = Some(tj)
        case "trusttunnel" =>
            let ttOption = outbound.TrustTunnelOption()
            try {
                decoder.Decode(mapping, ttOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(ttOption.Basic)
            let (ttc, tterr) = outbound.NewTrustTunnel(ttOption)
            if (tterr.isSome()) {
                return (None, tterr)
            }
            proxy = Some(ttc)
        case "anytls" =>
            let anytlsOption = outbound.AnyTLSOption()
            try {
                decoder.Decode(mapping, anytlsOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(anytlsOption.Basic)
            let (at, aterr) = outbound.NewAnyTLS(anytlsOption)
            if (aterr.isSome()) {
                return (None, aterr)
            }
            proxy = Some(at)
        case "snell" =>
            let snellOption = outbound.SnellOption()
            try {
                decoder.Decode(mapping, snellOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(snellOption.Basic)
            let (sn, snerr) = outbound.NewSnell(snellOption)
            if (snerr.isSome()) {
                return (None, snerr)
            }
            proxy = Some(sn)
        case "tuic" =>
            let tuicOption = outbound.TuicOption()
            try {
                decoder.Decode(mapping, tuicOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(tuicOption.Basic)
            let (tu, tuerr) = outbound.NewTuic(tuicOption)
            if (tuerr.isSome()) {
                return (None, tuerr)
            }
            proxy = Some(tu)
        case "hysteria2" | "hy2" =>
            let hy2Option = outbound.Hysteria2Option()
            try {
                decoder.Decode(mapping, hy2Option)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(hy2Option.Basic)
            let (hy2, hy2err) = outbound.NewHysteria2(hy2Option)
            if (hy2err.isSome()) {
                return (None, hy2err)
            }
            proxy = Some(hy2)
        case "shadowsocksr" | "ssr" =>
            let ssrOption = outbound.ShadowSocksROption()
            try {
                decoder.Decode(mapping, ssrOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(ssrOption.Basic)
            let (ssrP, ssrErr) = outbound.NewShadowSocksR(ssrOption)
            if (ssrErr.isSome()) {
                return (None, ssrErr)
            }
            proxy = Some(ssrP)
        case "ssh" =>
            let sshOption = outbound.SshOption()
            try {
                decoder.Decode(mapping, sshOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(sshOption.Basic)
            let (sh, sherr) = outbound.NewSsh(sshOption)
            if (sherr.isSome()) {
                return (None, sherr)
            }
            proxy = Some(sh)
        case "gost-relay" | "gostrelay" =>
            let grOption = outbound.GostRelayOption()
            try {
                decoder.Decode(mapping, grOption)
            } catch (e: Exception) {
                return (None, Some(e))
            }
            setBasic(grOption.Basic)
            let (gr, grerr) = outbound.NewGostRelay(grOption)
            if (grerr.isSome()) {
                return (None, grerr)
            }
            proxy = Some(gr)
        case _ =>
            return (None, Some(Exception("unsupport proxy type: ${proxyType}")))
    }

    var adapter = proxy.getOrThrow()
    // proxy 级 smux 包装（对照上游 SingMuxOption 分支）。
    // 真 YAML 路径下嵌套块的运行时类型是 OrderedMap（UnmarshalOrderedWithPos 保序产物），
    // 硬 `as HashMap` 恒 None 会静默跳过包装（#36）；判定走 IsAnyMap，解码交给 Decoder
    // （其内部 toHashMap 两种形态都吃）。
    let smuxRaw = mapping.get("smux")
    if (smuxRaw.isSome() && utils.IsAnyMap(smuxRaw.getOrThrow())) {
        let sopt = outbound.SingMuxOption()
        try {
            decoder.Decode(smuxRaw.getOrThrow(), sopt)
        } catch (e: Exception) {
            // 构造期可能已注册进程级状态，失败必须关闭（上游 dd74780d）
            closeQuietly(adapter)
            return (None, Some(e))
        }
        if (sopt.Enabled) {
            let (wrapped, werr) = outbound.NewSingMux(sopt, adapter)
            if (werr.isSome()) {
                closeQuietly(adapter)
                return (None, werr)
            }
            adapter = wrapped.getOrThrow()
        }
    }
    return (Some(NewProxy(adapter)), None)
}

package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/parse.go。
// 差异：上游 parse.go 位于 listener 包；Cangjie 侧为避免 listener 根包与
// 本包（组合各协议 listener）形成环依赖，ParseListener 移入本包，语义不变。
// 协议监听器（tproxy/redir/tun/shadowsocks/snell/hysteria2/
// tuic/shadowquic/anytls/mieru/sudoku/trusttunnel）[-]；trojan 自批 36、
// vless 自批 37、vmess 自批 38 起支持。

import std.collection.HashMap

import mutsumi_schema.common.structure
import mutsumi_contract.constant

// ParseListener：listener 映射 → InboundListener。
public func ParseListener(mapping: HashMap<String, Any>): constant.InboundListener {
    let decoder = structure.NewDecoder(structure.Option(TagName: "inbound", WeaklyTypedInput: true,
        KeyReplacer: structure.DefaultKeyReplacer))
    let proxyTypeOpt: Option<String> = match (mapping.get("type")) {
        case Some(t) =>
            t as String
        case None =>
            None
    }
    if (proxyTypeOpt.isNone()) {
        throw Exception("missing type")
    }
    let proxyType = proxyTypeOpt.getOrThrow()

    match (proxyType) {
        case "socks" =>
            let socksOption = SocksOption()
            socksOption.UDP = true
            decoder.Decode(mapping, socksOption)
            return NewSocks(socksOption)
        case "http" =>
            let httpOption = HTTPOption()
            decoder.Decode(mapping, httpOption)
            return NewHTTP(httpOption)
        case "mixed" =>
            let mixedOption = MixedOption()
            mixedOption.UDP = true
            decoder.Decode(mapping, mixedOption)
            return NewMixed(mixedOption)
        case "tunnel" =>
            let tunnelOption = TunnelOption()
            decoder.Decode(mapping, tunnelOption)
            return NewTunnel(tunnelOption)
        case "trojan" =>
            let trojanOption = TrojanOption()
            decoder.Decode(mapping, trojanOption)
            return NewTrojan(trojanOption)
        case "vless" =>
            let vlessOption = VlessOption()
            decoder.Decode(mapping, vlessOption)
            return NewVless(vlessOption)
        case "vmess" =>
            let vmessOption = VmessOption()
            decoder.Decode(mapping, vmessOption)
            return NewVmess(vmessOption)
        case "shadowsocks" =>
            let ssOption = ShadowsocksOption()
            decoder.Decode(mapping, ssOption)
            return NewShadowsocks(ssOption)
        case "anytls" =>
            let anytlsOption = AnyTLSOption()
            decoder.Decode(mapping, anytlsOption)
            return NewAnyTLS(anytlsOption)
        case "snell" =>
            let snellOption = SnellOption()
            decoder.Decode(mapping, snellOption)
            return NewSnell(snellOption)
        case "hysteria2" =>
            let hy2Option = Hysteria2Option()
            decoder.Decode(mapping, hy2Option)
            return NewHysteria2(hy2Option)
        case "tuic" =>
            let tuicOption = TuicOption()
            decoder.Decode(mapping, tuicOption)
            return NewTuic(tuicOption)
        case "trusttunnel" =>
            let ttOption = TrustTunnelOption()
            decoder.Decode(mapping, ttOption)
            return NewTrustTunnel(ttOption)
        case "redir" =>
            let redirOption = RedirOption()
            decoder.Decode(mapping, redirOption)
            return NewRedir(redirOption)
        case "tproxy" =>
            let tproxyOption = TproxyOption()
            decoder.Decode(mapping, tproxyOption)
            return NewTproxy(tproxyOption)
        case _ =>
            throw Exception("unsupport proxy type: ${proxyType}")
    }
}

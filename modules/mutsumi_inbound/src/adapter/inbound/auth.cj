package mutsumi_inbound.adapter.inbound

// 对齐 mihomo adapter/inbound/auth.go（跳过认证的来源网段）。
// 差异：包级可变全局以 Cangjie 顶层 var 表达（读侧单线程假设同 Go）。

import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant

var skipAuthPrefixesVar: Array<netip.Prefix> = Array<netip.Prefix>(0, repeat: netip.MustParsePrefix("0.0.0.0/0"))

public func SetSkipAuthPrefixes(prefixes: Array<netip.Prefix>): Unit {
    skipAuthPrefixesVar = prefixes
}

public func SkipAuthPrefixes(): Array<netip.Prefix> {
    return skipAuthPrefixesVar
}

public func SkipAuthRemoteAddr(addr: net.Addr): Bool {
    let m = constant.Metadata()
    try {
        m.SetRemoteAddr(addr)
    } catch (e: Exception) {
        return false
    }
    return skipAuth(m.AddrPort().addr)
}

public func SkipAuthRemoteAddress(addr: String): Bool {
    let m = constant.Metadata()
    try {
        m.SetRemoteAddress(addr)
    } catch (e: Exception) {
        return false
    }
    return skipAuth(m.AddrPort().addr)
}

func skipAuth(addr: netip.Addr): Bool {
    return prefixesContains(skipAuthPrefixesVar, addr)
}

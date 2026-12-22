package mutsumi_inbound.adapter.inbound

// 对齐 mihomo adapter/inbound/ipfilter.go（LAN 允许/禁止网段）。
// 差异：上游 lanAllowedIPs 声明为空、由 executor.ApplyConfig 从
// RawConfig 默认值（0.0.0.0/0 + ::/0）注入；MiaoMeng executor 未移植 [-]，
// 声明处直接预置同款默认值（executor 批次再回接真实配置注入）。

import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant

var lanAllowedIPsVar: Array<netip.Prefix> = [
    netip.MustParsePrefix("0.0.0.0/0"),
    netip.MustParsePrefix("::/0"),
]
var lanDisAllowedIPsVar: Array<netip.Prefix> = Array<netip.Prefix>(0, repeat: netip.MustParsePrefix("0.0.0.0/0"))

public func SetAllowedIPs(prefixes: Array<netip.Prefix>): Unit {
    lanAllowedIPsVar = prefixes
}

public func SetDisAllowedIPs(prefixes: Array<netip.Prefix>): Unit {
    lanDisAllowedIPsVar = prefixes
}

public func AllowedIPs(): Array<netip.Prefix> {
    return lanAllowedIPsVar
}

public func DisAllowedIPs(): Array<netip.Prefix> {
    return lanDisAllowedIPsVar
}

public func IsRemoteAddrDisAllowed(addr: net.Addr): Bool {
    let m = constant.Metadata()
    try {
        m.SetRemoteAddr(addr)
    } catch (e: Exception) {
        return false
    }
    let ipAddr = m.AddrPort().addr
    if (ipAddr.IsValid()) {
        return isAllowed(ipAddr) && !isDisAllowed(ipAddr)
    }
    return false
}

func isAllowed(addr: netip.Addr): Bool {
    return prefixesContains(lanAllowedIPsVar, addr)
}

func isDisAllowed(addr: netip.Addr): Bool {
    return prefixesContains(lanDisAllowedIPsVar, addr)
}

package mutsumi_core.component.resolver

// 对照 mihomo component/resolver/ip4p.go。
// 差异：Go 用 addr.AsSlice()（4 字节 IPv4 起始 0x20 0x01 时索引 ip[12]
// 会越界 panic，属 mihomo 潜在缺陷）；Cangjie 一律 As16() 取 16 字节
// 形式判断，对 IPv4 地址安全（As16 补零后前缀不匹配 2001:0000）。

import std.sync.AtomicBool

import mutsumi_base.common.netip
import mutsumi_base.common.net.JoinHostPort
import mutsumi_log.log.Debugln

let ip4PEnable: AtomicBool = AtomicBool(false)

public func GetIP4PEnable(): Bool {
    return ip4PEnable.load()
}

public func SetIP4PEnable(enableIP4PConvert: Bool): Unit {
    ip4PEnable.store(enableIP4PConvert)
}

// LookupIP4P：2001:0000::/32（IP4P）段转换为 IPv4 地址 + 携带端口。
// kanged from https://github.com/heiher/frp/blob/ip4p/client/ip4p.go
public func LookupIP4P(addr: netip.Addr, port: String): (netip.Addr, String) {
    if (ip4PEnable.load()) {
        let ip = addr.As16()
        if (ip[0] == 0x20 && ip[1] == 0x01 &&
            ip[2] == 0x00 && ip[3] == 0x00) {
            let b = Array<Byte>(4, repeat: 0)
            b[0] = ip[12]
            b[1] = ip[13]
            b[2] = ip[14]
            b[3] = ip[15]
            let na = netip.AddrFrom4(b)
            let np = "${(Int64(ip[10]) << 8) + Int64(ip[11])}"
            Debugln("Convert IP4P address ${addr.toString()} to ${JoinHostPort(na.toString(), np)}")
            return (na, np)
        }
    }
    return (addr, port)
}

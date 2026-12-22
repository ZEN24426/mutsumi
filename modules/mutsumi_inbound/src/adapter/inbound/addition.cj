package mutsumi_inbound.adapter.inbound

// 批 178（#123 边 3 / 任务 #134）：定义已下沉 `mutsumi_proto.transport.socks5`（与 `transport.smux` 同属
// mutsumi-proto）。本件只留"再导出别名 + 单行转调壳"，为的是让 25 个 import 者的 108 处 `inbound.*`
// 限定名零改动 —— Cangjie 的包不会自动再导出 import 进来的类型，别名必须显式写；实测与判据口径见
// records/EDGE3-VISIBILITY-133.md（含坑 562：别名只消源码边、不消符号边）。

import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

public type Addition = socks5.Addition

public func ApplyAdditions(metadata: constant.Metadata, additions: Array<Addition>): Unit {
    socks5.ApplyAdditions(metadata, additions)
}

public func WithInName(name: String): Addition {
    return socks5.WithInName(name)
}

public func WithInUser(user: String): Addition {
    return socks5.WithInUser(user)
}

public func WithSpecialRules(specialRules: String): Addition {
    return socks5.WithSpecialRules(specialRules)
}

public func WithSpecialProxy(specialProxy: String): Addition {
    return socks5.WithSpecialProxy(specialProxy)
}

public func WithDstAddr(addr: net.Addr): Addition {
    return socks5.WithDstAddr(addr)
}

public func WithSrcAddr(addr: net.Addr): Addition {
    return socks5.WithSrcAddr(addr)
}

public func WithInAddr(addr: net.Addr): Addition {
    return socks5.WithInAddr(addr)
}

public func WithDSCP(dscp: UInt8): Addition {
    return socks5.WithDSCP(dscp)
}

public func Placeholder(metadata: constant.Metadata): Unit {
    socks5.Placeholder(metadata)
}


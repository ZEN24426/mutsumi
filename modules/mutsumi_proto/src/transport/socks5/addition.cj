package mutsumi_proto.transport.socks5

// 批 178（#123 边 3 / 任务 #134）自 `adapter/inbound` 下沉至此：本包与 `transport.smux` 同属
// mutsumi-proto，smux 侧因此不再向上引 `adapter.inbound`（判据见 records/EDGE3-VISIBILITY-133.md §九）。

// 对齐 mihomo adapter/inbound/addition.go。
// Addition 为元数据修饰闭包；Go 可变参数 ...Addition → Cangjie Array<Addition>。

import mutsumi_base.common.net
import mutsumi_contract.constant

public type Addition = (constant.Metadata) -> Unit

public func ApplyAdditions(metadata: constant.Metadata, additions: Array<Addition>): Unit {
    for (addition in additions) {
        addition(metadata)
    }
}

public func WithInName(name: String): Addition {
    return { metadata: constant.Metadata =>
        metadata.InName = name
    }
}

public func WithInUser(user: String): Addition {
    return { metadata: constant.Metadata =>
        metadata.InUser = user
    }
}

public func WithSpecialRules(specialRules: String): Addition {
    return { metadata: constant.Metadata =>
        metadata.SpecialRules = specialRules
    }
}

public func WithSpecialProxy(specialProxy: String): Addition {
    return { metadata: constant.Metadata =>
        metadata.SpecialProxy = specialProxy
    }
}

public func WithDstAddr(addr: net.Addr): Addition {
    return { metadata: constant.Metadata =>
        metadata.SetRemoteAddr(addr)
    }
}

public func WithSrcAddr(addr: net.Addr): Addition {
    return { metadata: constant.Metadata =>
        let m = constant.Metadata()
        m.SetRemoteAddr(addr)
        metadata.SrcIP = m.DstIP
        metadata.SrcPort = m.DstPort
    }
}

public func WithInAddr(addr: net.Addr): Addition {
    return { metadata: constant.Metadata =>
        let m = constant.Metadata()
        m.SetRemoteAddr(addr)
        metadata.InIP = m.DstIP
        metadata.InPort = m.DstPort
    }
}

public func WithDSCP(dscp: UInt8): Addition {
    return { metadata: constant.Metadata =>
        metadata.DSCP = dscp
    }
}

public func Placeholder(metadata: constant.Metadata): Unit {
}

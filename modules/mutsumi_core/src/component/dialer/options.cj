package mutsumi_core.component.dialer

// 对照 mihomo component/dialer/options.go。
// 差异：
//   - Go 的 option 为值类型 struct、Option 为闭包；Cangjie 无指针运算，
//     DialerOption 用 class（引用语义），WithOption 时经 CopyFrom 做字段级拷贝，
//     保持「applyOptions 产出的选项与调用方持有实例互不影响」的值语义。
//   - Go 小写 option 不导出；Cangjie 不允许 public 函数暴露未导出类型，
//     故公开为 DialerOption，选项闭包类型公开为 DialOption。

import std.sync.AtomicInt32
import mutsumi_base.common.atomic.{NewInt32, NewTypedValue, TypedValue}
import mutsumi_base.common.context.Context
import mutsumi_base.common.net.Conn
import mutsumi_base.common.netip
import mutsumi_core.component.resolver

// InterfaceFinder：按目的地地址查找出接口名（对照 Go dialer.InterfaceFinder）
public interface InterfaceFinder {
    func FindInterfaceName(destination: netip.Addr): String
}

// NetDialer：可替换的拨号实现（对照 Go dialer.NetDialer）
public interface NetDialer {
    func DialContext(ctx: Context, network: String, address: String): (Option<Conn>, Option<Exception>)
}

// 全局默认值（对照 Go DefaultInterface/DefaultRoutingMark/DefaultInterfaceFinder）
public let DefaultInterface: TypedValue<String> = NewTypedValue<String>("")
public let DefaultRoutingMark: AtomicInt32 = NewInt32(0)
public let DefaultInterfaceFinder: TypedValue<Option<InterfaceFinder>> = NewTypedValue<Option<InterfaceFinder>>(None)

// 拨号选项（对照 Go dialer.option）
public class DialerOption {
    public var interfaceName: String = ""
    public var fallbackBind: Bool = false // iface 包未移植：fallbackBind 暂不支持，保留对齐
    public var addrReuse: Bool = false
    public var routingMark: Int32 = 0
    public var network: Int32 = 0 // 0=不限 4=仅 IPv4 6=仅 IPv6
    public var prefer: Int32 = 0 // 0=不偏好 4/6=偏好
    public var tfo: Bool = false // std.net connect 无 early data：no-op，保留对齐
    public var mpTcp: Bool = false // std.net 无 MPTCP：no-op，保留对齐
    public var resolver: Option<resolver.Resolver> = None
    public var netDialer: Option<NetDialer> = None

    public init() {
    }

    // 字段级拷贝（对照 Go 值语义 option 的 `*opt = o`）
    public func CopyFrom(o: DialerOption): Unit {
        this.interfaceName = o.interfaceName
        this.fallbackBind = o.fallbackBind
        this.addrReuse = o.addrReuse
        this.routingMark = o.routingMark
        this.network = o.network
        this.prefer = o.prefer
        this.tfo = o.tfo
        this.mpTcp = o.mpTcp
        this.resolver = o.resolver
        this.netDialer = o.netDialer
    }

    // 是否全部字段均为零值（对照 Go `opt == option{}`）
    public func IsZero(): Bool {
        return this.interfaceName == "" &&
            !this.fallbackBind &&
            !this.addrReuse &&
            this.routingMark == 0 &&
            this.network == 0 &&
            this.prefer == 0 &&
            !this.tfo &&
            !this.mpTcp &&
            this.resolver.isNone() &&
            this.netDialer.isNone()
    }
}

// 选项闭包类型（对照 Go `type Option func(opt *option)`）
public type DialOption = (DialerOption) -> Unit

public func WithInterface(name: String): DialOption {
    return { opt: DialerOption =>
        opt.interfaceName = name
    }
}

public func WithFallbackBind(fallback: Bool): DialOption {
    return { opt: DialerOption =>
        opt.fallbackBind = fallback
    }
}

public func WithAddrReuse(reuse: Bool): DialOption {
    return { opt: DialerOption =>
        opt.addrReuse = reuse
    }
}

public func WithRoutingMark(mark: Int32): DialOption {
    return { opt: DialerOption =>
        opt.routingMark = mark
    }
}

public func WithResolver(r: resolver.Resolver): DialOption {
    return { opt: DialerOption =>
        opt.resolver = Some(r)
    }
}

public func WithPreferIPv4(): DialOption {
    return { opt: DialerOption =>
        opt.prefer = 4
    }
}

public func WithPreferIPv6(): DialOption {
    return { opt: DialerOption =>
        opt.prefer = 6
    }
}

public func WithOnlySingleStack(isIPv4: Bool): DialOption {
    return { opt: DialerOption =>
        if (isIPv4) {
            opt.network = 4
        } else {
            opt.network = 6
        }
    }
}

public func WithTFO(tfo: Bool): DialOption {
    return { opt: DialerOption =>
        opt.tfo = tfo
    }
}

public func WithMPTCP(mpTcp: Bool): DialOption {
    return { opt: DialerOption =>
        opt.mpTcp = mpTcp
    }
}

public func WithNetDialer(netDialer: NetDialer): DialOption {
    return { opt: DialerOption =>
        opt.netDialer = Some(netDialer)
    }
}

public func WithOption(o: DialerOption): DialOption {
    return { opt: DialerOption =>
        opt.CopyFrom(o)
    }
}

public func WithOptions(options: Array<DialOption>): DialOption {
    return { opt: DialerOption =>
        for (o in options) {
            o(opt)
        }
    }
}

public func IsZeroOptions(opts: Array<DialOption>): Bool {
    return applyOptions(opts).IsZero()
}

public func applyOptions(options: Array<DialOption>): DialerOption {
    let opt = DialerOption()
    for (o in options) {
        o(opt)
    }
    return opt
}

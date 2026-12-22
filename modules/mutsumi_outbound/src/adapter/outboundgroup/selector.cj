package mutsumi_outbound.adapter.outboundgroup

// 对照 mihomo adapter/outboundgroup/selector.go。
// 差异：Go 内嵌 GroupBase → Cangjie 类继承；错误契约 throw。

import std.collection.{ArrayList, HashMap}

import mutsumi_schema.common.json
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.context
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P

public class SelectorOption {
    @Tag["default-selected,omitempty"]
    public var DefaultSelected: String = ""

    public init() {
    }
}

public class Selector <: GroupBase & ProxyGroup & SelectAble {
    private let disableUDPV: Bool
    private var selectedV: String
    private let testUrlV: String

    init(option: GroupCommonOption, selectorOption: SelectorOption, emptyFallback: constant.Proxy, providers: Array<P.ProxyProvider>) {
        super(groupBaseOptionFromCommon(option, constant.AdapterType.Selector, emptyFallback, providers))
        this.disableUDPV = option.DisableUDP
        this.selectedV = selectorOption.DefaultSelected
        this.testUrlV = option.URL
    }

    // DialContext implements C.ProxyAdapter
    public override func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let c = selectedProxy(true).DialContext(ctx, metadata)
        c.AppendToChains(this)
        return c
    }

    // ListenPacketContext implements C.ProxyAdapter
    public override func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        let pc = selectedProxy(true).ListenPacketContext(ctx, metadata)
        pc.AppendToChains(this)
        return pc
    }

    // SupportUDP implements C.ProxyAdapter
    public override func SupportUDP(): Bool {
        if (disableUDPV) {
            return false
        }

        return selectedProxy(false).SupportUDP()
    }

    // IsL3Protocol implements C.ProxyAdapter
    public override func IsL3Protocol(metadata: constant.Metadata): Bool {
        return selectedProxy(false).IsL3Protocol(metadata)
    }

    // WriteMapping implements 控制面 JSON 快路径（覆写 Base：分组不输出 id 键）
    public override func WriteMapping(m: json.JsonMapping): Unit {
        let all = ArrayList<String>()
        for (proxy in GetProxies(false)) {
            all.add(proxy.Name())
        }
        // When testurl is the default value
        // do not append a value to ensure that the web dashboard follows the settings of the dashboard
        var url = testUrlV
        if (url == constant.DefaultTestURL) {
            url = ""
        }

        m.Put("type", Type().toString())
        m.Put("now", Now())
        m.Put("all", all)
        m.Put("testUrl", url)
        m.Put("hidden", Hidden())
        m.Put("icon", Icon())
        m.Put("emptyFallback", EmptyFallback().getOrThrow().Name())
    }

    public func Now(): String {
        return selectedProxy(false).Name()
    }

    // Set implements SelectAble
    public func Set(name: String): Option<Exception> {
        for (proxy in GetProxies(false)) {
            if (proxy.Name() == name) {
                selectedV = name
                return None
            }
        }

        return Some(Exception("proxy not exist"))
    }

    // ForceSet implements SelectAble
    public func ForceSet(name: String): Unit {
        selectedV = name
    }

    // Unwrap implements C.ProxyAdapter
    public override func Unwrap(metadata: constant.Metadata, touch: Bool): Option<constant.Proxy> {
        return Some(selectedProxy(touch))
    }

    func selectedProxy(touch: Bool): constant.Proxy {
        let proxies = GetProxies(touch)
        for (proxy in proxies) {
            if (proxy.Name() == selectedV) {
                return proxy
            }
        }

        return proxies[0]
    }

    // Providers implements ProxyGroup
    public func Providers(): Array<P.ProxyProvider> {
        return providersV
    }

    // Proxies implements ProxyGroup
    public func Proxies(): Array<constant.Proxy> {
        return GetProxies(false)
    }
}

// groupBaseOptionFromCommon：GroupCommonOption → GroupBaseOption（Go
// NewSelector 等构造器内联 GroupBaseOption 字面量的公共提取）。
func groupBaseOptionFromCommon(option: GroupCommonOption, tp: constant.AdapterType, emptyFallback: constant.Proxy, providers: Array<P.ProxyProvider>): GroupBaseOption {
    let gbo = GroupBaseOption()
    gbo.Name = option.Name
    gbo.Type = tp
    gbo.Hidden = option.Hidden
    gbo.Icon = option.Icon
    gbo.Filter = option.Filter
    gbo.ExcludeFilter = option.ExcludeFilter
    gbo.ExcludeType = option.ExcludeType
    gbo.TestTimeout = option.TestTimeout
    gbo.MaxFailedTimes = option.MaxFailedTimes
    gbo.EmptyFallback = Some(emptyFallback)
    gbo.Providers = providers
    return gbo
}

// NewSelector：构造 Selector 分组（对照 Go）。
public func NewSelector(option: GroupCommonOption, selectorOption: SelectorOption, emptyFallback: constant.Proxy, providers: Array<P.ProxyProvider>): Selector {
    return Selector(option, selectorOption, emptyFallback, providers)
}

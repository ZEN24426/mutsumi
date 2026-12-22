package mutsumi_outbound.adapter.outboundgroup

// 对照 mihomo adapter/outboundgroup/util.go。
// 差异：ProxyGroup 的 Go 编译期断言（var _ ProxyGroup = (*Fallback)(nil) 等）
// 由各分组类显式 `<: GroupBase & ProxyGroup [& SelectAble]` 声明承载。

import std.collection.HashMap

import mutsumi_base.common.context
import mutsumi_base.common.utils
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P

// ProxyGroup：策略分组公共接口（对照 Go ProxyGroup）。
public interface ProxyGroup <: constant.ProxyAdapter {
    func Providers(): Array<P.ProxyProvider>
    func Proxies(): Array<constant.Proxy>
    func Now(): String
    func Touch(): Unit

    func Hidden(): Bool
    func Icon(): String

    func URLTest(ctx: context.Context, url: String, expectedStatus: utils.IntRanges<UInt16>): (HashMap<String, UInt16>, Option<Exception>)
}

// SelectAble：可固定节点的分组（对照 Go SelectAble）。
public interface SelectAble {
    func Set(name: String): Option<Exception>
    func ForceSet(name: String): Unit
}

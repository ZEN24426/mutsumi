// DNS 服务入口（对照 mihomo dns/service.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_core.component.resolver
import mutsumi_contract.context.DNSContext

// Service DNS 服务入口（实现 resolver.Service）
public class Service <: resolver.Service {
    private let handler: Handler

    public init(res: resolver.Resolver, mapper: ResolverEnhancer) {
        this.handler = newHandler(res, mapper)
    }

    // ServeMsg 处理一条 DNS 消息（对照 Go ServeMsg）
    public func ServeMsg(ctx: context.Context, msg: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        if (msg.Question.size == 0) {
            return (None, Some(Exception("at least one question is required")))
        }

        let (rOpt, err) = handler(DNSContext(ctx), msg)
        if (err.isSome()) {
            return (rOpt, err)
        }

        // EDNS0 回显（RFC 6891 每跳伪记录）：
        // 客户端带 OPT 请求时回一个新生成的 OPT，覆盖监听服务器与 TUN 劫持两条路径。
        // 1232 为 dnsflagday 推荐值：IPv6 最小 MTU(1280) - IPv6 头(40) - UDP 头(8)。
        match (msg.IsEdns0()) {
            case Some(reqOpt) =>
                match (rOpt) {
                    case Some(r) =>
                        if (r.IsEdns0().isNone()) {
                            r.SetEdns0(1232, reqOpt.Do())
                        }
                    case None =>
                        ()
                }
            case None =>
                ()
        }

        return (rOpt, None)
    }
}

// NewService 构造服务
public func NewService(res: resolver.Resolver, mapper: ResolverEnhancer): Service {
    return Service(res, mapper)
}

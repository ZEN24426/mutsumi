package mutsumi_core.component.resolver

// 对照 mihomo component/resolver/service.go。

import mutsumi_base.common.context.Context
import mutsumi_base.common.dnsmsg

public var DefaultService: Option<Service> = None

// Service 按报文生成回复报文（对照 Go resolver.Service）
public interface Service {
    func ServeMsg(ctx: Context, msg: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>)
}

// ServeMsg 处理 dns.Msg 并返回解析后的 dns.Msg；
// DefaultService 未设置时返回 ErrIPNotFound
public func ServeMsg(ctx: Context, msg: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
    match (DefaultService) {
        case Some(server) =>
            return server.ServeMsg(ctx, msg)
        case None =>
            return (None, Some(ErrIPNotFound()))
    }
}

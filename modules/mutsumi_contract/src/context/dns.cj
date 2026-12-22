package mutsumi_contract.context

import mutsumi_base.common.context
import mutsumi_base.common.utils

public let DNSTypeHost: String = "host"
public let DNSTypeFakeIP: String = "fakeip"
public let DNSTypeRaw: String = "raw"

// 语义对齐 Go context.DNSContext：携带 UUID 与响应类型的 DNS 查询上下文
public class DNSContext <: context.Context {
    private let inner: context.Context
    private let id: utils.UUID
    private var tp: Option<String>

    public init(ctx: context.Context) {
        this.inner = ctx
        this.id = utils.NewUUIDV4()
        this.tp = None
    }

    // ID 实现 constant.PlainContext 的 ID
    public func ID(): utils.UUID {
        return id
    }

    // SetType 设置响应类型
    public func SetType(tp: String): Unit {
        this.tp = Some(tp)
    }

    // Type 返回响应类型
    public func Type(): Option<String> {
        return tp
    }

    public func Deadline(): Option<Duration> {
        return inner.Deadline()
    }

    public func Done(): Bool {
        return inner.Done()
    }

    public func Err(): Option<Exception> {
        return inner.Err()
    }

    public func Value(key: Any): Option<Any> {
        return inner.Value(key)
    }
}

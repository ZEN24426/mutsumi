package mortis_ctl.hub.route

// 对齐 mihomo hub/route/errors.go。
// 差异：Go *HTTPError 实现 error 接口；Cangjie 直接以类承载 Message 字段。

import mutsumi_schema.common.json.Tag

// HTTPError：API 自定义错误体。
public class HTTPError {
    @Tag["message"]
    public let Message: String

    public init(message: String) {
        this.Message = message
    }

    public func toString(): String {
        return Message
    }
}

public func newError(msg: String): HTTPError {
    return HTTPError(msg)
}

public let ErrUnauthorized = newError("Unauthorized")
public let ErrBadRequest = newError("Body invalid")
public let ErrForbidden = newError("Forbidden")
public let ErrNotFound = newError("Resource not found")
public let ErrRequestTimeout = newError("Timeout")

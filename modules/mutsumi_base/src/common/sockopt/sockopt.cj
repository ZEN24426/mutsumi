package mutsumi_base.common.sockopt

import mutsumi_base.common.net

// 对照 mihomo common/sockopt：Go 在 Linux 平台经 syscall.RawConn.Control 拿 fd
// 执行 setsockopt（SO_MARK / SO_REUSEADDR），非 Unix 平台静默返回 nil。
// MiaoMeng 目标平台 OHOS 虽为 Linux 内核，但 Cangjie std.net 未暴露 fd/RawConn，
// 无法执行 setsockopt——此处返回明确错误（fail-fast）而非假成功，
// 供调用方（component/dialer）记日志降级，避免静默失效。
// 后续若引入 FFI（libc setsockopt）可在此处替换实现。

public func MarkControl(fd: Int64, mark: Int64): Option<Exception> {
    return Some(UnsupportedException(
        "sockopt: SO_MARK is not implemented (no fd access in Cangjie std.net)"))
}

public func ReuseControl(fd: Int64): Option<Exception> {
    return Some(UnsupportedException(
        "sockopt: SO_REUSEADDR is not implemented (no fd access in Cangjie std.net)"))
}

public func UDPReuseaddr(c: net.PacketConn): Option<Exception> {
    return Some(UnsupportedException(
        "sockopt: UDP SO_REUSEADDR is not implemented (no fd access in Cangjie std.net)"))
}

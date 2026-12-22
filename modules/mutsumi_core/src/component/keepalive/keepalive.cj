package mutsumi_core.component.keepalive

// 对齐 mihomo component/keepalive/tcp_keepalive.go。
// 差异：上游向 net.Dialer 注入 KeepAlive 参数（setNetDialer/SetNetDialer），
// MiaoMeng 无 net.Dialer 注入点 [-]；本文件仅承载全局参数存取
// （executor.updateGeneral 写入、GetGeneral 读取）。

import std.sync.AtomicInt64
import std.sync.AtomicBool

let keepAliveIdle = AtomicInt64(0) // 纳秒（Go Duration 语义）
let keepAliveInterval = AtomicInt64(0)
let disableKeepAlive = AtomicBool(false)

// SetKeepAliveIdle 设置 TCP KeepAlive 空闲时长（纳秒）。
public func SetKeepAliveIdle(t: Int64): Unit {
    keepAliveIdle.store(t)
}

// SetKeepAliveInterval 设置 TCP KeepAlive 探测间隔（纳秒）。
public func SetKeepAliveInterval(t: Int64): Unit {
    keepAliveInterval.store(t)
}

// KeepAliveIdle 返回 TCP KeepAlive 空闲时长（纳秒）。
public func KeepAliveIdle(): Int64 {
    return keepAliveIdle.load()
}

// KeepAliveInterval 返回 TCP KeepAlive 探测间隔（纳秒）。
public func KeepAliveInterval(): Int64 {
    return keepAliveInterval.load()
}

// SetDisableKeepAlive 设置是否禁用 TCP KeepAlive。
public func SetDisableKeepAlive(disable: Bool): Unit {
    disableKeepAlive.store(disable)
}

// DisableKeepAlive 返回是否禁用 TCP KeepAlive。
public func DisableKeepAlive(): Bool {
    return disableKeepAlive.load()
}

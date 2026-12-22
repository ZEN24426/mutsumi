package mutsumi_core.ntp

// 对齐 mihomo ntp/time.go。
// 提供带偏移的 Now()（NTP 同步后的校正时钟）。

import std.sync.AtomicInt64
import std.time.DateTime

let offset = AtomicInt64(0) // 毫秒

// SetOffset 设置时钟偏移（毫秒）。
public func SetOffset(newOffset: Int64): Unit {
    offset.store(newOffset)
}

// GetOffset 返回时钟偏移（毫秒）。
public func GetOffset(): Int64 {
    return offset.load()
}

// Now 返回当前时间（叠加 NTP 偏移）。
// DateTime 无 addMillisecond/addDuration 成员——用 `+ Duration` 运算符（探针实证）。
public func Now(): DateTime {
    let now = DateTime.now()
    let o = GetOffset()
    if (o != 0) {
        return now + Duration.millisecond * o
    }
    return now
}

package mutsumi_base.common.atomic

import std.sync.Mutex

public class Int32Enum<T> {
    private let m: Mutex
    private var value: T

    public init(v: T) {
        m = Mutex()
        value = v
    }

    public func Store(v: T): Unit {
        m.lock()
        value = v
        m.unlock()
    }

    public func Load(): T {
        m.lock()
        let cur = value
        m.unlock()
        return cur
    }

    public func Swap(new: T): T {
        m.lock()
        let old = value
        value = new
        m.unlock()
        return old
    }
}

public func NewInt32Enum<T>(v: T): Int32Enum<T> {
    return Int32Enum<T>(v)
}

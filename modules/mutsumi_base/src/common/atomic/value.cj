package mutsumi_base.common.atomic

import std.sync.Mutex

public class TypedValue<T> {
    private let m: Mutex
    private var value: Option<T>

    public init() {
        m = Mutex()
        value = Option<T>.None
    }

    public init(v: T) {
        m = Mutex()
        value = Some(v)
    }

    public func Load(): T {
        m.lock()
        let cur = value
        m.unlock()
        match (cur) {
            case Some(x) =>
                return x
            case None =>
                throw IllegalStateException("atomic: typed value is nil")
        }
    }

    public func LoadOk(): Option<T> {
        m.lock()
        let cur = value
        m.unlock()
        return cur
    }

    public func Store(v: T): Unit {
        m.lock()
        value = Some(v)
        m.unlock()
    }

    public func Swap(new: T): T {
        m.lock()
        let old = value
        value = Some(new)
        m.unlock()
        match (old) {
            case Some(x) =>
                return x
            case None =>
                throw IllegalStateException("atomic: typed value is nil")
        }
    }
}

public func NewTypedValue<T>(t: T): TypedValue<T> {
    return TypedValue<T>(t)
}

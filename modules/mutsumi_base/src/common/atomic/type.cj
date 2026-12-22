package mutsumi_base.common.atomic

import std.sync.{AtomicBool, AtomicInt32, AtomicInt64, AtomicOptionReference, AtomicUInt32, AtomicUInt64}

public func NewBool(val: Bool): AtomicBool {
    return AtomicBool(val)
}

public func NewInt32(val: Int32): AtomicInt32 {
    return AtomicInt32(val)
}

public func NewInt64(val: Int64): AtomicInt64 {
    return AtomicInt64(val)
}

public func NewUint32(val: UInt32): AtomicUInt32 {
    return AtomicUInt32(val)
}

public func NewUint64(val: UInt64): AtomicUInt64 {
    return AtomicUInt64(val)
}

public func NewUintptr(val: UInt64): AtomicUInt64 {
    return AtomicUInt64(val)
}

// 无锁引用槽：底是 std.sync.AtomicOptionReference，签名与原 Mutex 版逐字对齐
// （Load(): Option<T> / Store(v) / StoreNone() / Swap(new): Option<T>），调用方零改动。
// 约束 T <: Object 是 AtomicOptionReference 自带的；本仓唯一使用者 anytls 传的是 class，
// 所以「只能装引用类型」不构成回归（Mutex 版可装 struct，但那需要拷贝语义，无人用）。
public class Pointer<T> where T <: Object {
    private let ref: AtomicOptionReference<T>

    public init() {
        ref = AtomicOptionReference<T>()
    }

    public init(v: T) {
        ref = AtomicOptionReference<T>()
        ref.store(Some(v))
    }

    public func Load(): Option<T> {
        return ref.load()
    }

    public func Store(v: T): Unit {
        ref.store(Some(v))
    }

    public func StoreNone(): Unit {
        ref.store(None)
    }

    public func Swap(new: T): Option<T> {
        return ref.swap(Some(new))
    }
}

public func NewPointer<T>(v: T): Pointer<T> where T <: Object {
    return Pointer<T>(v)
}

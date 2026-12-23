package mutsumi_base.common.utils

import std.collection.ArrayList

public func Filter<T>(tSlice: Array<T>, filter: (T) -> Bool): Array<T> {
    let result = ArrayList<T>()
    for (t in tSlice) {
        if (filter(t)) {
            result.add(t)
        }
    }
    return result.toArray()
}

public func Map<T, N>(arr: Array<T>, block: (T) -> N): Array<N> {
    return Array<N>(arr.size, { i => block(arr[i]) })
}

// ToStringSlice：对齐上游 common/utils/slice.go。
// String → 单元素切片；切片/数组 → 逐元素 toString；其他类型报错。
public func ToStringSlice(value: Any): (Array<String>, Option<Exception>) {
    if (value is String) {
        return (Array<String>(1, { _ => (value as String).getOrThrow() }), None)
    }
    if (value is Array<String>) {
        return ((value as Array<String>).getOrThrow(), None)
    }
    if (value is ArrayList<Any>) {
        let arr = (value as ArrayList<Any>).getOrThrow()
        let out = Array<String>(arr.size, { i => toStringAny((arr.get(i)).getOrThrow()) })
        return (out, None)
    }
    if (value is ArrayList<String>) {
        // 泛型不变：调用方可能持 ArrayList<String>（如测试向量），单独覆盖
        let arr = (value as ArrayList<String>).getOrThrow()
        return (arr.toArray(), None)
    }
    if (value is Array<Any>) {
        let arr = (value as Array<Any>).getOrThrow()
        let out = Array<String>(arr.size, { i => toStringAny(arr[i]) })
        return (out, None)
    }
    return (Array<String>(), Some(IllegalArgumentException("value format error, must be string or array")))
}

// fmt.Sprintf("%v", item) 的近似：String 原样，基础类型按字面，其余不支持。
// 上游 ToStringSlice 的实际输入元素为 yaml 标量（string/int/bool/float），此处覆盖同类范围。
private func toStringAny(v: Any): String {
    if (v is String) {
        return (v as String).getOrThrow()
    }
    if (v is Int64) {
        return "${(v as Int64).getOrThrow()}"
    }
    if (v is UInt64) {
        return "${(v as UInt64).getOrThrow()}"
    }
    if (v is Float64) {
        return "${(v as Float64).getOrThrow()}"
    }
    if (v is Bool) {
        return "${(v as Bool).getOrThrow()}"
    }
    throw IllegalArgumentException("value format error, unsupported element type")
}

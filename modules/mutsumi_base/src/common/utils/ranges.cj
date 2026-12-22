package mutsumi_base.common.utils

import std.collection.ArrayList
import std.convert.*

public struct IntRanges<T> where T <: Comparable<T> & ToString {
    private let ranges: Array<IntRange<T>>

    init(ranges: Array<IntRange<T>>) {
        this.ranges = ranges
    }

    public func isEmpty(): Bool {
        return ranges.size == 0
    }

    // Segments 返回区间段列表（只读副本，供调用方校验端点）。
    public func Segments(): Array<IntRange<T>> {
        return ranges
    }

    public func Check(status: T): Bool {
        if (ranges.size == 0) {
            return true
        }
        for (segment in ranges) {
            if (segment.Contains(status)) {
                return true
            }
        }
        return false
    }

    public func toString(): String {
        if (ranges.size == 0) {
            return "*"
        }
        let terms = ArrayList<String>()
        for (r in ranges) {
            terms.add(r.toString())
        }
        return String.join(terms.toArray(), delimiter: "/")
    }

    // 遍历所有区间内的每个整数，f 返回 false 时提前终止。
    // 对齐 Go IntRanges.Range：整数溢出（到达类型最大值）时停止该段遍历。
    public func Range(f: (T) -> Bool) {
        if (ranges.size == 0) {
            return
        }
        for (r in ranges) {
            var i = r.Start()
            let end = r.End()
            while (i <= end) {
                if (!f(i)) {
                    return
                }
                match (succ(i)) {
                    case Some(next) =>
                        i = next
                    case None =>
                        break // 整数溢出：停止本段遍历，继续下一段
                }
            }
        }
    }
}

// 通用后继函数。Cangjie 泛型不支持算术约束（Number/Integer 接口均无运算符），
// 故通过 reified 泛型的运行时类型分派实现，覆盖全部 8 种定宽整数。
// 按调用频率排序以减少无谓的类型探测开销。
private func succ<T>(i: T): Option<T> where T <: Comparable<T> & ToString {
    let a: Any = i
    if (let Some(v) <- (a as UInt16)) {
        if (v == UInt16.Max) {
            return None
        }
        if (let Some(r) <- ((v + UInt16(1)) as T)) {
            return Some(r)
        }
    }
    if (let Some(v) <- (a as Int64)) {
        if (v == Int64.Max) {
            return None
        }
        if (let Some(r) <- ((v + 1) as T)) {
            return Some(r)
        }
    }
    if (let Some(v) <- (a as UInt32)) {
        if (v == UInt32.Max) {
            return None
        }
        if (let Some(r) <- ((v + UInt32(1)) as T)) {
            return Some(r)
        }
    }
    if (let Some(v) <- (a as UInt8)) {
        if (v == UInt8.Max) {
            return None
        }
        if (let Some(r) <- ((v + UInt8(1)) as T)) {
            return Some(r)
        }
    }
    if (let Some(v) <- (a as Int32)) {
        if (v == Int32.Max) {
            return None
        }
        if (let Some(r) <- ((v + Int32(1)) as T)) {
            return Some(r)
        }
    }
    if (let Some(v) <- (a as Int16)) {
        if (v == Int16.Max) {
            return None
        }
        if (let Some(r) <- ((v + Int16(1)) as T)) {
            return Some(r)
        }
    }
    if (let Some(v) <- (a as UInt64)) {
        if (v == UInt64.Max) {
            return None
        }
        if (let Some(r) <- ((v + UInt64(1)) as T)) {
            return Some(r)
        }
    }
    if (let Some(v) <- (a as Int8)) {
        if (v == Int8.Max) {
            return None
        }
        if (let Some(r) <- ((v + Int8(1)) as T)) {
            return Some(r)
        }
    }
    return None
}

public func NewIntRanges<T>(expected: String, parseFn: (String) -> Option<T>): IntRanges<T> where T <: Comparable<T> & ToString {
    let trimmed = expected.trimAscii()
    if (trimmed.size == 0 || trimmed == "*") {
        return IntRanges<T>(ArrayList<IntRange<T>>().toArray())
    }
    let normalized = trimmed.replace(",", "/")
    let list = normalized.split("/")
    if (list.size > 28) {
        throw IllegalArgumentException("intRanges error, too many ranges to use, maximum support 28 ranges")
    }
    let result = ArrayList<IntRange<T>>()
    for (s in list) {
        if (s.size == 0) {
            continue
        }
        result.add(NewIntRange<T>(s, parseFn))
    }
    return IntRanges<T>(result.toArray())
}

public func NewUInt16Ranges(expected: String): IntRanges<UInt16> {
    return NewIntRanges<UInt16>(expected, { s: String => UInt16.tryParse(s) })
}

// 对齐上游 NewUnsignedRangesFromList[uint16]（config.parseSniffer 端口段用；
// Cangjie 泛型无算术约束，按实际使用类型具化 UInt16）
public func NewUInt16RangesFromList(list: Array<String>): IntRanges<UInt16> {
    return NewIntRangesFromList<UInt16>(list, { s: String => UInt16.tryParse(s) })
}

public func NewIntRangesFromList<T>(list: Array<String>, parseFn: (String) -> Option<T>): IntRanges<T> where T <: Comparable<T> & ToString {
    let result = ArrayList<IntRange<T>>()
    for (s in list) {
        if (s.size == 0) {
            continue
        }
        result.add(NewIntRange<T>(s, parseFn))
    }
    return IntRanges<T>(result.toArray())
}

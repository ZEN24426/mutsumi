package mutsumi_base.common.utils

public struct IntRange<T> where T <: Comparable<T> & ToString {
    private let start: T
    private let end: T

    init(start: T, end: T) {
        this.start = start
        this.end = end
    }

    public func Contains(t: T): Bool {
        return t >= start && t <= end
    }

    public func LeftContains(t: T): Bool {
        return t >= start && t < end
    }

    public func RightContains(t: T): Bool {
        return t > start && t <= end
    }

    public func Start(): T {
        return start
    }

    public func End(): T {
        return end
    }

    public func toString(): String {
        if (start == end) {
            return "${start}"
        }
        return "${start}-${end}"
    }
}

public func NewRange<T>(start: T, end: T): IntRange<T> where T <: Comparable<T> & ToString {
    if (start > end) {
        return IntRange<T>(end, start)
    }
    return IntRange<T>(start, end)
}

public func NewIntRange<T>(s: String, parseFn: (String) -> Option<T>): IntRange<T> where T <: Comparable<T> & ToString {
    let trimmed = s.trimAscii()
    if (trimmed.size == 0) {
        throw IllegalArgumentException("invalid range: empty string")
    }
    let status = trimmed.split("-")
    match (parseFn(status[0].trimAscii())) {
        case Some(start) =>
            if (status.size == 1) {
                return NewRange(start, start)
            }
            if (status.size == 2) {
                match (parseFn(status[1].trimAscii())) {
                    case Some(end) =>
                        return NewRange(start, end)
                    case None =>
                        throw IllegalArgumentException("invalid range: ${trimmed}")
                }
            }
            throw IllegalArgumentException("invalid range: ${trimmed}")
        case None =>
            throw IllegalArgumentException("invalid range: ${trimmed}")
    }
}

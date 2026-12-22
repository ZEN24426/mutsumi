package mutsumi_base.common.deque

let minCapacity: Int64 = 8

public class Deque<T> {
    private var buf: Array<Option<T>>
    private var head: Int64
    private var tail: Int64
    private var count: Int64
    private var minCap: Int64

    public init() {
        buf = Array<Option<T>>(0, repeat: Option<T>.None)
        head = 0
        tail = 0
        count = 0
        minCap = 0
    }

    public func Cap(): Int64 {
        return buf.size
    }

    public func Len(): Int64 {
        return count
    }

    public func PushBack(elem: T): Unit {
        growIfFull()
        buf[tail] = Some(elem)
        tail = next(tail)
        count += 1
    }

    public func PushFront(elem: T): Unit {
        growIfFull()
        head = prev(head)
        buf[head] = Some(elem)
        count += 1
    }

    public func PopFront(): T {
        if (count <= 0) {
            throw IllegalStateException("deque: PopFront() called on empty queue")
        }
        let ret = unwrap(buf[head])
        buf[head] = Option<T>.None
        head = next(head)
        count -= 1
        shrinkIfExcess()
        return ret
    }

    public func PopBack(): T {
        if (count <= 0) {
            throw IllegalStateException("deque: PopBack() called on empty queue")
        }
        tail = prev(tail)
        let ret = unwrap(buf[tail])
        buf[tail] = Option<T>.None
        count -= 1
        shrinkIfExcess()
        return ret
    }

    public func Front(): T {
        if (count <= 0) {
            throw IllegalStateException("deque: Front() called when empty")
        }
        return unwrap(buf[head])
    }

    public func Back(): T {
        if (count <= 0) {
            throw IllegalStateException("deque: Back() called when empty")
        }
        return unwrap(buf[prev(tail)])
    }

    public func At(i: Int64): T {
        checkRange(i)
        return unwrap(buf[(head + i) & (buf.size - 1)])
    }

    public func Set(i: Int64, item: T): Unit {
        checkRange(i)
        buf[(head + i) & (buf.size - 1)] = Some(item)
    }

    public func Clear(): Unit {
        if (count == 0) {
            return
        }
        var h = head
        let t = tail
        count = 0
        head = 0
        tail = 0
        if (h >= t) {
            while (h < buf.size) {
                buf[h] = Option<T>.None
                h += 1
            }
            h = 0
        }
        while (h < t) {
            buf[h] = Option<T>.None
            h += 1
        }
    }

    public func Grow(n: Int64): Unit {
        if (n < 0) {
            throw IllegalStateException("deque.Grow: negative count")
        }
        var c = Cap()
        let l = Len()
        if (n <= c - l) {
            return
        }
        if (c == 0) {
            c = minCapacity
        }
        let newLen = l + n
        while (c < newLen) {
            c <<= 1
        }
        if (l == 0) {
            buf = Array<Option<T>>(c, repeat: Option<T>.None)
            head = 0
            tail = 0
        } else {
            resize(c)
        }
    }

    public func Copy(src: Deque<T>): Int64 {
        Clear()
        Grow(src.Len())
        let n = src.copyOutInto(buf)
        count = n
        tail = n
        head = 0
        return n
    }

    public func AppendToSlice(out: Array<T>): Array<T> {
        if (count == 0) {
            return out
        }
        return Array<T>(out.size + count, { i =>
            if (i < out.size) {
                return out[i]
            }
            return At(i - out.size)
        })
    }

    public func CopyInSlice(input: Array<T>): Unit {
        if (buf.size < input.size) {
            var newCap = buf.size
            if (newCap == 0) {
                newCap = minCapacity
                minCap = minCapacity
            }
            while (newCap < input.size) {
                newCap <<= 1
            }
            buf = Array<Option<T>>(newCap, repeat: Option<T>.None)
        } else if (buf.size > input.size) {
            Clear()
        }
        var n: Int64 = 0
        while (n < input.size) {
            buf[n] = Some(input[n])
            n += 1
        }
        count = n
        tail = n
        head = 0
    }

    public func CopyOutSlice(out: Array<T>): Int64 {
        if (count == 0 || out.size == 0) {
            return 0
        }
        var h = head
        let t = tail
        var n: Int64 = 0
        var outIdx: Int64 = 0
        if (h >= t) {
            while (h < buf.size && outIdx < out.size) {
                out[outIdx] = unwrap(buf[h])
                h += 1
                outIdx += 1
                n += 1
            }
            if (outIdx >= out.size) {
                return n
            }
            h = 0
        }
        while (h < t && outIdx < out.size) {
            out[outIdx] = unwrap(buf[h])
            h += 1
            outIdx += 1
            n += 1
        }
        return n
    }

    private func copyOutInto(out: Array<Option<T>>): Int64 {
        if (count == 0 || out.size == 0) {
            return 0
        }
        var h = head
        let t = tail
        var n: Int64 = 0
        var outIdx: Int64 = 0
        if (h >= t) {
            while (h < buf.size && outIdx < out.size) {
                out[outIdx] = buf[h]
                h += 1
                outIdx += 1
                n += 1
            }
            if (outIdx >= out.size) {
                return n
            }
            h = 0
        }
        while (h < t && outIdx < out.size) {
            out[outIdx] = buf[h]
            h += 1
            outIdx += 1
            n += 1
        }
        return n
    }

    public func Rotate(n: Int64): Unit {
        if (Len() <= 1) {
            return
        }
        let nn = n % count
        if (nn == 0) {
            return
        }
        let modBits = buf.size - 1
        if (head == tail) {
            head = (head + nn) & modBits
            tail = head
            return
        }
        if (nn < 0) {
            var i = nn
            while (i < 0) {
                head = (head - 1) & modBits
                tail = (tail - 1) & modBits
                buf[head] = buf[tail]
                buf[tail] = Option<T>.None
                i += 1
            }
            return
        }
        var i = nn
        while (i > 0) {
            buf[tail] = buf[head]
            buf[head] = Option<T>.None
            head = (head + 1) & modBits
            tail = (tail + 1) & modBits
            i -= 1
        }
    }

    public func Index(f: (T) -> Bool): Int64 {
        if (Len() > 0) {
            let modBits = buf.size - 1
            for (i in 0..count) {
                if (f(unwrap(buf[(head + i) & modBits]))) {
                    return i
                }
            }
        }
        return -1
    }

    public func RIndex(f: (T) -> Bool): Int64 {
        if (Len() > 0) {
            let modBits = buf.size - 1
            var i = count - 1
            while (i >= 0) {
                if (f(unwrap(buf[(head + i) & modBits]))) {
                    return i
                }
                i -= 1
            }
        }
        return -1
    }

    public func Insert(at: Int64, item: T): Unit {
        if (at <= 0) {
            PushFront(item)
            return
        }
        if (at >= Len()) {
            PushBack(item)
            return
        }
        if (at * 2 < count) {
            PushFront(item)
            var front = head
            for (_ in 0..at) {
                let n = next(front)
                let tmp = buf[front]
                buf[front] = buf[n]
                buf[n] = tmp
                front = n
            }
            return
        }
        let swaps = count - at
        PushBack(item)
        var back = prev(tail)
        for (_ in 0..swaps) {
            let p = prev(back)
            let tmp = buf[back]
            buf[back] = buf[p]
            buf[p] = tmp
            back = p
        }
    }

    public func Remove(at: Int64): T {
        checkRange(at)
        var rm = (head + at) & (buf.size - 1)
        if (at * 2 < count) {
            for (_ in 0..at) {
                let p = prev(rm)
                let tmp = buf[p]
                buf[p] = buf[rm]
                buf[rm] = tmp
                rm = p
            }
            return PopFront()
        }
        let swaps = count - at - 1
        for (_ in 0..swaps) {
            let n = next(rm)
            let tmp = buf[rm]
            buf[rm] = buf[n]
            buf[n] = tmp
            rm = n
        }
        return PopBack()
    }

    public func SetBaseCap(baseCap: Int64): Unit {
        var mc = minCapacity
        while (mc < baseCap) {
            mc <<= 1
        }
        minCap = mc
    }

    public func Swap(idxA: Int64, idxB: Int64): Unit {
        checkRange(idxA)
        checkRange(idxB)
        if (idxA == idxB) {
            return
        }
        let realA = (head + idxA) & (buf.size - 1)
        let realB = (head + idxB) & (buf.size - 1)
        let tmp = buf[realA]
        buf[realA] = buf[realB]
        buf[realB] = tmp
    }

    private func unwrap(v: Option<T>): T {
        match (v) {
            case Some(x) =>
                return x
            case None =>
                throw IllegalStateException("deque: nil element")
        }
    }

    private func checkRange(i: Int64): Unit {
        if (i < 0 || i >= count) {
            throw IllegalStateException("deque: index out of range ${i} with length ${Len()}")
        }
    }

    private func prev(i: Int64): Int64 {
        return (i - 1) & (buf.size - 1)
    }

    private func next(i: Int64): Int64 {
        return (i + 1) & (buf.size - 1)
    }

    private func growIfFull(): Unit {
        if (count != buf.size) {
            return
        }
        if (buf.size == 0) {
            if (minCap == 0) {
                minCap = minCapacity
            }
            buf = Array<Option<T>>(minCap, repeat: Option<T>.None)
            return
        }
        resize(count << 1)
    }

    private func shrinkIfExcess(): Unit {
        if (buf.size > minCap && (count << 2) == buf.size) {
            resize(count << 1)
        }
    }

    private func shrinkToFit(): Unit {
        if (buf.size > minCap && (count << 2) <= buf.size) {
            if (count == 0) {
                head = 0
                tail = 0
                buf = Array<Option<T>>(minCap, repeat: Option<T>.None)
                return
            }
            var c = minCap
            while (c < count) {
                c <<= 1
            }
            resize(c)
        }
    }

    private func resize(newSize: Int64): Unit {
        let newBuf = Array<Option<T>>(newSize, repeat: Option<T>.None)
        if (tail > head) {
            var i = head
            var j: Int64 = 0
            while (i < tail) {
                newBuf[j] = buf[i]
                i += 1
                j += 1
            }
        } else {
            var j: Int64 = 0
            var i = head
            while (i < buf.size) {
                newBuf[j] = buf[i]
                i += 1
                j += 1
            }
            i = 0
            while (i < tail) {
                newBuf[j] = buf[i]
                i += 1
                j += 1
            }
        }
        head = 0
        tail = count
        buf = newBuf
    }
}

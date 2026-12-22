package mutsumi_base.common.queue

import std.collection.ArrayList
import std.sync.Mutex

public class Queue<T> {
    private let lock: Mutex
    private var items: ArrayList<T>

    public init(hint: Int64) {
        lock = Mutex()
        items = ArrayList<T>(hint)
    }

    public func Put(item: T): Unit {
        lock.lock()
        items.add(item)
        lock.unlock()
    }

    public func Put(items: Array<T>): Unit {
        if (items.size == 0) {
            return
        }
        lock.lock()
        for (it in items) {
            this.items.add(it)
        }
        lock.unlock()
    }

    public func Pop(): Option<T> {
        lock.lock()
        var head = Option<T>.None
        if (this.items.size > 0) {
            head = Some(this.items.remove(at: 0))
        }
        lock.unlock()
        return head
    }

    public func Last(): Option<T> {
        lock.lock()
        var last = Option<T>.None
        if (items.size > 0) {
            last = items.get(items.size - 1)
        }
        lock.unlock()
        return last
    }

    public func Copy(): Array<T> {
        lock.lock()
        let arr = items.toArray()
        lock.unlock()
        return arr
    }

    public func Len(): Int64 {
        lock.lock()
        let n = items.size
        lock.unlock()
        return n
    }
}

public func New<T>(hint: Int64): Queue<T> {
    return Queue<T>(hint)
}

package mutsumi_base.common.utils

import std.collection.ArrayList
import std.sync.Mutex

private class CallbackEntry<T> {
    var dead: Bool
    let funcBody: (T) -> Unit

    init(body: (T) -> Unit) {
        dead = false
        funcBody = body
    }
}

public class Callback<T> {
    private let list: ArrayList<CallbackEntry<T>>
    private let mutex: Mutex

    public init() {
        list = ArrayList<CallbackEntry<T>>()
        mutex = Mutex()
    }

    public func Register(item: (T) -> Unit): () -> Unit {
        let entry = CallbackEntry<T>(item)
        mutex.lock()
        list.add(entry)
        mutex.unlock()
        return { =>
            mutex.lock()
            entry.dead = true
            list.removeIf { e =>
                e.dead
            }
            mutex.unlock()
        }
    }

    public func Emit(item: T): Unit {
        mutex.lock()
        let funcs = ArrayList<(T) -> Unit>()
        for (e in list) {
            if (!e.dead) {
                funcs.add(e.funcBody)
            }
        }
        mutex.unlock()
        for (f in funcs) {
            spawn {
                f(item)
            }
        }
    }

    public func Clear(): Unit {
        mutex.lock()
        list.clear()
        mutex.unlock()
    }
}

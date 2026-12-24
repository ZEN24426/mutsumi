package mutsumi_base.common.utils

import std.sync.{Mutex, Condition}

public class WaitGroup {
    private let mon: Mutex = Mutex()
    private let cid: Condition
    private var count: Int64 = 0

    public init() {
        mon.lock()
        cid = mon.condition()
        mon.unlock()
    }

    public func Add(delta: Int64): Unit {
        mon.lock()
        count += delta
        if (count < 0) {
            mon.unlock()
            throw IllegalArgumentException("sync: negative WaitGroup counter")
        }
        if (count == 0) {
            cid.notifyAll()
        }
        mon.unlock()
    }

    public func Done(): Unit {
        Add(-1)
    }

    public func Wait(): Unit {
        while (true) {
            mon.lock()
            if (count == 0) {
                mon.unlock()
                return
            }
            cid.wait(timeout: Duration.second * 3600)
            mon.unlock()
        }
    }
}

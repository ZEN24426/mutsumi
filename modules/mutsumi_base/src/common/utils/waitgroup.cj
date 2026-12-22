package mutsumi_base.common.utils

import std.sync.{MultiConditionMonitor, ConditionID}

public class WaitGroup {
    private let mon: MultiConditionMonitor = MultiConditionMonitor()
    private let cid: ConditionID
    private var count: Int64 = 0

    public init() {
        mon.lock()
        cid = mon.newCondition()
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
            mon.notifyAll(cid)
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
            mon.wait(cid, timeout: Duration.second * 3600)
            mon.unlock()
        }
    }
}

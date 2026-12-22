package mutsumi_base.common.utils

import std.collection.ArrayList
import std.sync.{Mutex, MultiConditionMonitor, ConditionID, AtomicInt64}

let condWaiterSeq: AtomicInt64 = AtomicInt64(0)

class CondWaiter {
    let id: Int64
    let cid: ConditionID
    var done: Bool = false

    init(cid: ConditionID) {
        this.id = condWaiterSeq.fetchAdd(1)
        this.cid = cid
    }
}

public class Cond {
    private let lock: Mutex
    private let mon: MultiConditionMonitor = MultiConditionMonitor()
    private var waiters: ArrayList<CondWaiter> = ArrayList<CondWaiter>()

    public init() {
        lock = Mutex()
    }

    public func Lock(): Unit {
        lock.lock()
    }

    public func Unlock(): Unit {
        lock.unlock()
    }

    public func Wait(): Unit {
        // 修复丢失唤醒：注册 waiter 必须先于释放用户锁。
        // 整个"注册 + 释放用户锁 + 挂起"期间持有 mon：
        // Signal 需先拿 mon 才能 notify，而 mon.wait 原子地释放 mon 并挂起，
        // 因此任何 notify 都严格发生在本线程已注册并等待之后，不会空投。
        mon.lock()
        let w = CondWaiter(mon.newCondition())
        waiters.add(w)
        lock.unlock()
        mon.wait(w.cid)
        w.done = true
        removeWaiter(w)
        mon.unlock()
        lock.lock()
    }

    private func removeWaiter(w: CondWaiter): Unit {
        var i: Int64 = 0
        while (i < waiters.size) {
            if (waiters[i].id == w.id) {
                waiters.remove(at: i)
                return
            }
            i += 1
        }
    }

    public func Signal(): Unit {
        mon.lock()
        var i: Int64 = 0
        while (i < waiters.size) {
            let w = waiters[i]
            if (!w.done) {
                mon.notify(w.cid)
                break
            }
            i += 1
        }
        mon.unlock()
    }

    public func Broadcast(): Unit {
        mon.lock()
        for (w in waiters) {
            if (!w.done) {
                mon.notify(w.cid)
            }
        }
        mon.unlock()
    }
}

public struct CondEntry {
    public let Cond: Option<CondT>
    public let Existed: Bool

    public init(cond: Option<CondT>, existed: Bool) {
        this.Cond = cond
        this.Existed = existed
    }
}

type CondT = Cond

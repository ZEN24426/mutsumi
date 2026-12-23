package mutsumi_base.common.utils

import std.collection.ArrayList
import std.sync.{Mutex, AtomicInt64, Condition}

let condWaiterSeq: AtomicInt64 = AtomicInt64(0)

class CondWaiter {
    let id: Int64
    let cid: Condition
    var done: Bool = false

    init(cid: Condition) {
        this.id = condWaiterSeq.fetchAdd(1)
        this.cid = cid
    }
}

public class Cond {
    private let lock: Mutex
    private let mon: Mutex = Mutex()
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
        let w = CondWaiter(mon.condition())
        waiters.add(w)
        lock.unlock()
        w.cid.wait()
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
                w.cid.notify()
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
                w.cid.notify()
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

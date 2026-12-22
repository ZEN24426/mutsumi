package mutsumi_base.common.singleflight

import std.sync.{Mutex, AtomicInt64}
import std.collection.{HashMap, ArrayList}
import std.collection.concurrent.LinkedBlockingQueue
import mutsumi_base.common.utils.WaitGroup

public class Result<T> {
    public let Val: Option<T>
    public let Err: Option<Exception>
    public let Shared: Bool

    public init(val: Option<T>, err: Option<Exception>, shared: Bool) {
        Val = val
        Err = err
        Shared = shared
    }
}

let callUidCounter: AtomicInt64 = AtomicInt64(0)

class Call<T> {
    let uid: Int64 = callUidCounter.fetchAdd(1)
    let wg: WaitGroup = WaitGroup()
    var valOpt: Option<T> = None
    var errOpt: Option<Exception> = None
    var panicked: Bool = false
    var dups: Int64 = 0
    let chans: ArrayList<LinkedBlockingQueue<Result<T>>> = ArrayList<LinkedBlockingQueue<Result<T>>>()

    init() {
        wg.Add(1)
    }
}

public class Group<T> {
    let mu: Mutex = Mutex()
    var m: HashMap<String, Call<T>> = HashMap<String, Call<T>>()
    public var StoreResult: Bool = false

    public init() {
    }

    public func Do(key: String, fn: () -> (T, Option<Exception>)): (Option<T>, Option<Exception>, Bool) {
        mu.lock()
        let existing = m.get(key)
        match (existing) {
            case Some(c) =>
                c.dups += 1
                mu.unlock()
                c.wg.Wait()
                if (c.panicked) {
                    throw c.errOpt ?? Exception("singleflight: panicked without error")
                }
                return (c.valOpt, c.errOpt, true)
            case None =>
                ()
        }
        let c = Call<T>()
        m.add(key, c)
        mu.unlock()
        doCall(c, key, fn)
        if (c.panicked) {
            throw c.errOpt ?? Exception("singleflight: panicked without error")
        }
        return (c.valOpt, c.errOpt, c.dups > 0)
    }

    public func DoChan(key: String, fn: () -> (T, Option<Exception>)): LinkedBlockingQueue<Result<T>> {
        let ch = LinkedBlockingQueue<Result<T>>(1)
        mu.lock()
        let existing = m.get(key)
        match (existing) {
            case Some(c) =>
                c.dups += 1
                c.chans.add(ch)
                mu.unlock()
                return ch
            case None =>
                ()
        }
        let c = Call<T>()
        c.chans.add(ch)
        m.add(key, c)
        mu.unlock()
        spawn {
            doCall(c, key, fn)
        }
        return ch
    }

    func doCall(c: Call<T>, key: String, fn: () -> (T, Option<Exception>)): Unit {
        var rethrow: Option<Exception> = None
        try {
            let (v, e) = fn()
            c.valOpt = Some(v)
            c.errOpt = e
        } catch (ex: Exception) {
            c.panicked = true
            c.errOpt = Some(ex)
            rethrow = Some(ex)
        } finally {
            mu.lock()
            c.wg.Done()
            match (m.get(key)) {
                case Some(cur) =>
                    if (cur.uid == c.uid && !StoreResult) {
                        m.remove(key)
                    }
                case None =>
                    ()
            }
            let chansCopy = ArrayList<LinkedBlockingQueue<Result<T>>>()
            for (q in c.chans) {
                chansCopy.add(q)
            }
            c.chans.clear()
            mu.unlock()
            for (q in chansCopy) {
                q.enqueue(Result<T>(c.valOpt, c.errOpt, c.dups > 0))
            }
        }
        match (rethrow) {
            case Some(e) =>
                throw e
            case None =>
                ()
        }
    }

    public func Forget(key: String): Unit {
        mu.lock()
        m.remove(key)
        mu.unlock()
    }

    public func Reset(): Unit {
        mu.lock()
        m = HashMap<String, Call<T>>()
        mu.unlock()
    }
}

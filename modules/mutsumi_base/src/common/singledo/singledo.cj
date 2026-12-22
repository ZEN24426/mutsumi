package mutsumi_base.common.singledo

import std.sync.{Mutex, AtomicInt64}
import std.time.MonoTime
import mutsumi_base.common.utils.WaitGroup

public class Result<T> {
    public let Val: T
    public let Err: Option<Exception>
    public let Time: MonoTime

    public init(val: T, err: Option<Exception>, time: MonoTime) {
        Val = val
        Err = err
        Time = time
    }
}

let callUidCounter: AtomicInt64 = AtomicInt64(0)

class Call<T> {
    let uid: Int64 = callUidCounter.fetchAdd(1)
    let wg: WaitGroup = WaitGroup()
    var valOpt: Option<T> = None
    var errOpt: Option<Exception> = None

    init() {
        wg.Add(1)
    }
}

public class Single<T> {
    let mu: Mutex = Mutex()
    let wait: Duration
    var callRef: Option<Call<T>> = None
    var resultOpt: Option<Result<T>> = None

    public init(wait: Duration) {
        this.wait = wait
    }

    public func Do(fn: () -> (T, Option<Exception>)): (Option<T>, Option<Exception>, Bool) {
        mu.lock()
        match (resultOpt) {
            case Some(r) =>
                if (MonoTime.now() - r.Time < wait) {
                    mu.unlock()
                    return (Some(r.Val), r.Err, true)
                }
                resultOpt = None
            case None =>
                ()
        }
        match (callRef) {
            case Some(c) =>
                mu.unlock()
                c.wg.Wait()
                return (c.valOpt, c.errOpt, true)
            case None =>
                ()
        }
        let c = Call<T>()
        callRef = Some(c)
        mu.unlock()
        var vOpt: Option<T> = None
        var eOpt: Option<Exception> = None
        try {
            let (v, e) = fn()
            vOpt = Some(v)
            eOpt = e
        } catch (ex: Exception) {
            eOpt = Some(ex)
        }
        c.valOpt = vOpt
        c.errOpt = eOpt
        c.wg.Done()
        mu.lock()
        match (callRef) {
            case Some(cur) =>
                if (cur.uid == c.uid) {
                    callRef = None
                    match (vOpt) {
                        case Some(v) =>
                            resultOpt = Some(Result<T>(v, eOpt, MonoTime.now()))
                        case None =>
                            resultOpt = None
                    }
                }
            case None =>
                ()
        }
        mu.unlock()
        return (vOpt, eOpt, false)
    }

    public func Reset(): Unit {
        mu.lock()
        callRef = None
        resultOpt = None
        mu.unlock()
    }
}

public func NewSingle<T>(wait: Duration): Single<T> {
    return Single<T>(wait)
}

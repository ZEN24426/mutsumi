package mutsumi_base.common.picker

import std.sync.Mutex
import mutsumi_base.common.context
import mutsumi_base.common.utils.WaitGroup

public class Picker<T> {
    let ctx: context.CancelContext
    let mu: Mutex = Mutex()
    let wg: WaitGroup = WaitGroup()
    var resultOpt: Option<T> = None
    var errOpt: Option<Exception> = None
    var cancelDone: Bool = false

    public init(ctx: context.CancelContext) {
        this.ctx = ctx
    }

    func cancelInternal(): Unit {
        var need = false
        mu.lock()
        if (!cancelDone) {
            cancelDone = true
            need = true
        }
        mu.unlock()
        if (need) {
            ctx.Cancel()
        }
    }

    public func Wait(): Option<T> {
        wg.Wait()
        cancelInternal()
        return resultOpt
    }

    public func Error(): Option<Exception> {
        return errOpt
    }

    public func Go(f: () -> (T, Option<Exception>)): Unit {
        wg.Add(1)
        spawn {
            try {
                let (ret, err) = f()
                if (err.isNone()) {
                    var won = false
                    mu.lock()
                    if (resultOpt.isNone()) {
                        resultOpt = Some(ret)
                        won = true
                    }
                    mu.unlock()
                    if (won) {
                        cancelInternal()
                    }
                } else {
                    mu.lock()
                    if (errOpt.isNone()) {
                        errOpt = err
                    }
                    mu.unlock()
                }
            } finally {
                wg.Done()
            }
        }
    }

    public func Close(): Unit {
        cancelInternal()
    }
}

public func WithContext<T>(ctx: context.Context): (Picker<T>, context.CancelContext) {
    let (c, _) = context.WithCancel(ctx)
    return (Picker<T>(c), c)
}

public func WithTimeout<T>(ctx: context.Context, timeout: Duration): (Picker<T>, context.CancelContext) {
    let (c, _) = context.WithTimeout(ctx, timeout)
    return (Picker<T>(c), c)
}

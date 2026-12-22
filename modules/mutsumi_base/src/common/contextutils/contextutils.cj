package mutsumi_base.common.contextutils

import std.sync.Mutex
import mutsumi_base.common.context

class WithoutCancelContext <: context.Context {
    let c: context.Context

    init(c: context.Context) {
        this.c = c
    }

    public func Deadline(): Option<Duration> {
        return None
    }

    public func Done(): Bool {
        return false
    }

    public func Err(): Option<Exception> {
        return None
    }

    public func Value(key: Any): Option<Any> {
        return c.Value(key)
    }
}

public func WithoutCancel(parent: context.Context): context.Context {
    return WithoutCancelContext(parent)
}

class AfterFuncState {
    let mu: Mutex = Mutex()
    var stopped: Bool = false
    var started: Bool = false

    init() {
    }
}

public func AfterFunc(ctx: context.Context, f: () -> Unit): () -> Bool {
    let ccOpt = ctx as context.CancelContext
    match (ccOpt) {
        case Some(cc) =>
            if (cc.Done()) {
                spawn {
                    f()
                }
                return { => false }
            }
            let st = AfterFuncState()
            spawn {
                cc.WaitDone()
                var run = false
                st.mu.lock()
                if (!st.stopped) {
                    st.started = true
                    run = true
                }
                st.mu.unlock()
                if (run) {
                    f()
                }
            }
            return { =>
                st.mu.lock()
                st.stopped = true
                let r = !st.started
                st.mu.unlock()
                return r
            }
        case None =>
            ()
    }
    return { => true }
}

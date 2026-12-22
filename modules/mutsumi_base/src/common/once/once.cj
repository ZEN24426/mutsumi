package mutsumi_base.common.once

import std.sync.{AtomicBool, Mutex}

public class Once {
    private let m: Mutex
    private let done: AtomicBool

    public init() {
        m = Mutex()
        done = AtomicBool(false)
    }

    public func Do(f: () -> Unit): Unit {
        if (done.load()) {
            return
        }
        m.lock()
        try {
            if (!done.load()) {
                // done 必须在 f() 完成后置位：并发首调期间，后续调用阻塞在 m 上
                // 直至 f 完成（对齐 Go sync.Once），而不是提前返回。
                // f 抛异常时仍视为"已执行"（与 Go 一致）。
                try {
                    f()
                } finally {
                    done.store(true)
                }
            }
        } finally {
            m.unlock()
        }
    }

    public func Done(): Bool {
        return done.load()
    }

    public func Reset(): Unit {
        m.lock()
        done.store(false)
        m.unlock()
    }
}

public func Done(once: Once): Bool {
    return once.Done()
}

public func Reset(once: Once): Unit {
    once.Reset()
}

class OnceFuncHolder {
    private let once: Once
    private var fn: Option<() -> Unit>

    public init(f: () -> Unit) {
        once = Once()
        fn = Some(f)
    }

    public func call(): Unit {
        once.Do({ =>
            let cur = fn
            fn = Option<() -> Unit>.None
            match (cur) {
                case Some(f) =>
                    f()
                case None =>
                    ()
            }
        })
    }
}

public func OnceFunc(f: () -> Unit): () -> Unit {
    let holder = OnceFuncHolder(f)
    return { =>
        return holder.call()
    }
}

class OnceValueHolder<T> {
    private let once: Once
    private var fn: Option<() -> T>
    private var result: Option<T>

    public init(f: () -> T) {
        once = Once()
        fn = Some(f)
        result = Option<T>.None
    }

    public func call(): T {
        once.Do({ =>
            let cur = fn
            fn = Option<() -> T>.None
            match (cur) {
                case Some(f) =>
                    result = Some(f())
                case None =>
                    ()
            }
        })
        match (result) {
            case Some(v) =>
                return v
            case None =>
                throw IllegalStateException("once: value not set")
        }
    }
}

public func OnceValue<T>(f: () -> T): () -> T {
    let holder = OnceValueHolder<T>(f)
    return { =>
        return holder.call()
    }
}

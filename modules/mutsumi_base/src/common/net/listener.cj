package mutsumi_base.common.net

import std.collection.ArrayList
import std.sync.{Mutex, MultiConditionMonitor, ConditionID}

import mutsumi_base.common.context

class HandleContextListener <: Listener {
    let l: Listener
    let ctx: context.Context
    let cancel: () -> Unit
    let mon: MultiConditionMonitor = MultiConditionMonitor()
    let cid: ConditionID
    let conns: ArrayList<Conn> = ArrayList<Conn>()
    let initMutex: Mutex = Mutex()
    var err: Option<Exception> = None
    var closed: Bool = false
    var inited: Bool = false
    let handle: (context.Context, Conn) -> Conn
    let panicLog: Option<(Exception) -> Unit>

    init(l: Listener, ctx: context.Context, cancel: () -> Unit, handle: (context.Context, Conn) -> Conn, panicLog: Option<(Exception) -> Unit>) {
        this.l = l
        this.ctx = ctx
        this.cancel = cancel
        this.handle = handle
        this.panicLog = panicLog
        mon.lock()
        cid = mon.newCondition()
        mon.unlock()
    }

    func initOnce(): Unit {
        initMutex.lock()
        if (!inited) {
            inited = true
            spawn { acceptLoop() }
        }
        initMutex.unlock()
    }

    func acceptLoop(): Unit {
        while (true) {
            var cOpt: Option<Conn> = None
            try {
                cOpt = Some(l.Accept())
            } catch (e: Exception) {
                mon.lock()
                err = Some(e)
                closed = true
                mon.notifyAll(cid)
                mon.unlock()
                return
            }
            let c = cOpt.getOrThrow()
            spawn { handleConn(c) }
        }
    }

    func handleConn(c: Conn): Unit {
        var handled: Conn = c
        try {
            handled = handle(ctx, c)
        } catch (e: Exception) {
            match (panicLog) {
                case Some(f) =>
                    f(e)
                case None =>
                    let _ = 1
            }
            try {
                c.Close()
            } catch (e2: Exception) {
                let _ = 1
            }
            return
        }
        mon.lock()
        if (closed) {
            mon.unlock()
            try {
                handled.Close()
            } catch (e2: Exception) {
                let _ = 1
            }
            return
        }
        conns.add(handled)
        mon.notifyAll(cid)
        mon.unlock()
    }

    public func Accept(): Conn {
        initOnce()
        while (true) {
            mon.lock()
            if (conns.size > 0) {
                let c = conns.get(0).getOrThrow()
                conns.remove(0..1)
                mon.unlock()
                return c
            }
            if (closed) {
                let e = err
                mon.unlock()
                match (e) {
                    case Some(ex) =>
                        throw ex
                    case None =>
                        throw ErrClosedException()
                }
            }
            mon.wait(cid, timeout: Duration.second)
            mon.unlock()
        }
        throw ErrClosedException()
    }

    public func Close(): Unit {
        cancel()
        initMutex.lock()
        inited = true
        initMutex.unlock()
        mon.lock()
        closed = true
        if (err.isNone()) {
            err = Some(ErrClosedException())
        }
        let drained = conns.toArray()
        conns.clear()
        mon.notifyAll(cid)
        mon.unlock()
        for (c in drained) {
            let cc = c
            spawn {
                try {
                    cc.Close()
                } catch (e: Exception) {
                    let _ = 1
                }
            }
        }
        l.Close()
    }

    public func Addr(): AddrT {
        return l.Addr()
    }
}

public func NewHandleContextListener(ctx: context.Context, l: Listener, handle: (context.Context, Conn) -> Conn, panicLog: Option<(Exception) -> Unit>): Listener {
    let (cancelCtx, cancel) = context.WithCancel(ctx)
    return HandleContextListener(l, cancelCtx, cancel, handle, panicLog)
}

public func NewHandleContextListener(ctx: context.Context, l: Listener, handle: (context.Context, Conn) -> Conn): Listener {
    return NewHandleContextListener(ctx, l, handle, None)
}

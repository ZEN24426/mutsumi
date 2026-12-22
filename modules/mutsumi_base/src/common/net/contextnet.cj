package mutsumi_base.common.net

import std.sync.{MultiConditionMonitor, ConditionID}

import mutsumi_base.common.context
import mutsumi_base.common.contextutils

class DoneSignal {
    let mon: MultiConditionMonitor = MultiConditionMonitor()
    let cid: ConditionID
    var done: Bool = false

    init() {
        mon.lock()
        cid = mon.newCondition()
        mon.unlock()
    }

    func signalDone(): Unit {
        mon.lock()
        done = true
        mon.notifyAll(cid)
        mon.unlock()
    }

    func waitDone(): Unit {
        while (true) {
            mon.lock()
            if (done) {
                mon.unlock()
                return
            }
            mon.wait(cid, timeout: Duration.second * 3600)
            mon.unlock()
        }
    }
}

public func SetupContextForConn(ctx: context.Context, conn: Conn): (Option<Exception>) -> Option<Exception> {
    let stopc = DoneSignal()
    let stop = contextutils.AfterFunc(ctx, { =>
        try {
            conn.Close()
        } catch (e: Exception) {
            let _ = 1
        }
        stopc.signalDone()
    })
    return { inputErr: Option<Exception> =>
        if (!stop()) {
            stopc.waitDone()
            let ctxErr = ctx.Err()
            if (ctxErr.isSome() && inputErr.isSome()) {
                return ctxErr
            }
        }
        return inputErr
    }
}

public func RelayContext(ctx: context.Context, leftConn: Conn, rightConn: Conn): Option<Exception> {
    let stopc = DoneSignal()
    let stop = contextutils.AfterFunc(ctx, { =>
        try {
            leftConn.Close()
        } catch (e: Exception) {
            let _ = 1
        }
        try {
            rightConn.Close()
        } catch (e: Exception) {
            let _ = 1
        }
        stopc.signalDone()
    })
    Relay(leftConn, rightConn)
    if (!stop()) {
        stopc.waitDone()
        return ctx.Err()
    }
    return None
}

package mutsumi_base.common.context

import std.sync.{MultiConditionMonitor, ConditionID, AtomicInt64}
import std.collection.{ArrayList, HashMap}
import std.time.DateTime

// Cangjie 无引用相等运算符（无 ===，Exception 无 ==），Go 的 err == context.Canceled
// 单例比较改用类型哨兵：专用子类 + is 判断。
public class CanceledException <: Exception {
    public init() {
        super("context canceled")
    }
}

public class DeadlineExceededException <: Exception {
    public init() {
        super("context deadline exceeded")
    }
}

public let CanceledError: Exception = CanceledException()
public let DeadlineExceededError: Exception = DeadlineExceededException()

// IsContextCanceledOrDeadline 判断 err 是否为 context 取消/超时哨兵
// （替代 Go err == context.Canceled/DeadlineExceeded 引用比较）
public func IsContextCanceledOrDeadline(err: Exception): Bool {
    return err is CanceledException || err is DeadlineExceededException
}

let cancelStateIdGen: AtomicInt64 = AtomicInt64(0)

public interface Context {
    func Deadline(): Option<Duration>
    func Done(): Bool
    func Err(): Option<Exception>
    func Value(key: Any): Option<Any>
}

public class EmptyContext <: Context {
    public init() {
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
        let _ = key
        return None
    }
}

public func Background(): Context {
    return EmptyContext()
}

public func TODO(): Context {
    return EmptyContext()
}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// 取消状态树节点：
// - parent/children 构成取消传播树（对照 Go context 的 children map + removeChild）
// - id 供 children（HashMap 键）摘除定位（Cangjie 类无引用相等，无法按元素删除）
class CancelState {
    let id: Int64
    let mon: MultiConditionMonitor = MultiConditionMonitor()
    let cid: ConditionID
    var canceled: Bool = false
    var errOpt: Option<Exception> = None
    var deadlineMs: Option<Int64> = None
    var parent: Option<CancelState> = None
    let children: HashMap<Int64, CancelState> = HashMap<Int64, CancelState>()

    init() {
        id = cancelStateIdGen.fetchAdd(1)
        mon.lock()
        cid = mon.newCondition()
        mon.unlock()
    }

    // 持锁调用：标记取消并唤醒等待者；幂等
    func cancelLocked(err: Exception): Bool {
        if (canceled) {
            return false
        }
        canceled = true
        errOpt = Some(err)
        mon.notifyAll(cid)
        return true
    }
}

// 从父的 children 摘除（对照 Go context removeChild）。
// 只持父锁、不与自身锁嵌套——与 CancelContext.init 的「父锁→子锁」顺序不会成环；
// 摘除幂等（remove 不存在的键为 no-op），并发重复调用安全。
// parent 引用保留不置 None：已摘除节点复用该引用重复 detach 是 no-op，
// 避免无锁写 parent 字段的竞态。
func detachFromParent(st: CancelState): Unit {
    let pOpt = st.parent
    match (pOpt) {
        case Some(p) =>
            p.mon.lock()
            p.children.remove(st.id)
            p.mon.unlock()
        case None =>
            ()
    }
}

// 完整取消流程：摘除 → 自取消 → 级联子树。
// 任何取消来源（手动 Cancel / deadline 到期）统一走此路径，
// 保证子树级联与父列表摘除（此前 deadline 到期路径只标记自身，
// 依赖子继承 deadline 的惰性到期掩盖了级联缺失）。
func cancelFull(st: CancelState, err: Exception): Unit {
    detachFromParent(st)
    st.mon.lock()
    if (!st.cancelLocked(err)) {
        st.mon.unlock()
        return
    }
    let kids = ArrayList<CancelState>()
    for (c in st.children.values()) {
        kids.add(c)
    }
    st.children.clear()
    st.mon.unlock()
    for (c in kids) {
        cancelFull(c, err)
    }
}

// 惰性到期检测：到期则在锁外走完整取消（级联 + 摘除）
func expireIfDue(st: CancelState): Unit {
    st.mon.lock()
    if (st.canceled) {
        st.mon.unlock()
        return
    }
    match (st.deadlineMs) {
        case Some(d) =>
            if (nowMs() < d) {
                st.mon.unlock()
                return
            }
        case None =>
            st.mon.unlock()
            return
    }
    st.mon.unlock()
    cancelFull(st, DeadlineExceededError)
}

public class CancelContext <: Context {
    public let parent: Context
    let state: CancelState

    init(parent: Context, deadlineMs: Option<Int64>) {
        this.parent = parent
        let st = CancelState()
        var dl: Option<Int64> = deadlineMs
        match (parent.Deadline()) {
            case Some(pd) =>
                let pms = pd.toMilliseconds()
                match (dl) {
                    case Some(own) =>
                        if (pms < own) {
                            dl = Some(pms)
                        }
                    case None =>
                        dl = Some(pms)
                }
            case None =>
                ()
        }
        st.deadlineMs = dl
        let pcOpt = parent as CancelContext
        match (pcOpt) {
            case Some(pc) =>
                let ps = pc.state
                ps.mon.lock()
                if (ps.canceled) {
                    // 父已取消：直接继承其错误，不 attach（无需摘除）
                    st.mon.lock()
                    st.cancelLocked(ps.errOpt ?? CanceledError)
                    st.mon.unlock()
                } else {
                    // attach：登记到父的 children；记录父引用供取消时摘除
                    st.parent = Some(ps)
                    ps.children.add(st.id, st)
                }
                ps.mon.unlock()
            case None =>
                ()
        }
        state = st
    }

    public func Deadline(): Option<Duration> {
        match (state.deadlineMs) {
            case Some(d) =>
                return Some(Duration.millisecond * d)
            case None =>
                return None
        }
    }

    public func Done(): Bool {
        expireIfDue(state)
        state.mon.lock()
        let r = state.canceled
        state.mon.unlock()
        return r
    }

    public func Err(): Option<Exception> {
        expireIfDue(state)
        state.mon.lock()
        let r = state.errOpt
        state.mon.unlock()
        return r
    }

    public func Value(key: Any): Option<Any> {
        return parent.Value(key)
    }

    public func Cancel(): Unit {
        cancelFull(state, CanceledError)
    }

    public func WaitDone(): Bool {
        while (true) {
            expireIfDue(state)
            state.mon.lock()
            if (state.canceled) {
                state.mon.unlock()
                return true
            }
            var waitMs: Int64 = 3600000
            match (state.deadlineMs) {
                case Some(d) =>
                    let n = nowMs()
                    if (n >= d) {
                        state.mon.unlock()
                        cancelFull(state, DeadlineExceededError)
                        continue
                    }
                    waitMs = d - n
                case None =>
                    ()
            }
            state.mon.wait(state.cid, timeout: Duration.millisecond * waitMs)
            state.mon.unlock()
        }
        return true
    }
}

public func WithCancel(parent: Context): (CancelContext, () -> Unit) {
    let ctx = CancelContext(parent, None)
    return (ctx, { => ctx.Cancel() })
}

public func WithTimeout(parent: Context, timeout: Duration): (CancelContext, () -> Unit) {
    let dl = nowMs() + timeout.toMilliseconds()
    let ctx = CancelContext(parent, Some(dl))
    return (ctx, { => ctx.Cancel() })
}

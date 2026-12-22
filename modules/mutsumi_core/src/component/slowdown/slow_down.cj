package mutsumi_core.component.slowdown

// 对照 mihomo component/slowdown/slowdown.go。
// SlowDown：错误次数驱动的通用退避器——连续错误超过 10 次后，
// 后续调用需先等待指数退避时长（10ms 起、2 倍增长、上限 1s、带抖动）。
// 成功一次即清零计数并重置退避。

import std.sync.AtomicInt64
import std.time.DateTime

import mutsumi_base.common.context

public class SlowDown {
    internal let errTimes: AtomicInt64 = AtomicInt64(0)
    internal let backoff: Backoff

    public init() {
        this.backoff = Backoff(2.0, true, Duration.millisecond * 10, Duration.second)
    }

    // Wait 阻塞等待当前退避时长；ctx 取消时提前返回其错误。
    public func Wait(ctx: context.Context): Option<Exception> {
        let waitMs = this.backoff.NextBackOff().toMilliseconds()
        let endMs = DateTime.now().toUnixTimeStamp().toMilliseconds() + waitMs
        while (DateTime.now().toUnixTimeStamp().toMilliseconds() < endMs) {
            if (ctx.Done()) {
                return ctx.Err()
            }
            sleep(Duration.millisecond * 5)
        }
        return None
    }

    // ErrTimes 返回当前连续错误计数（调试/测试用）。
    public func ErrTimes(): Int64 {
        return this.errTimes.load()
    }

    // Reset 清零错误计数并重置退避。
    public func Reset(): Unit {
        this.errTimes.store(0)
        this.backoff.Reset()
    }
}

public func New(): SlowDown {
    return SlowDown()
}

// Do：包裹 fn 的慢化执行——错误计数超 10 时先 Wait（ctx 取消则直接失败），
// fn 成功则清零计数并重置退避，失败则计数加一。
// 与 Go 版差异：Cangjie 泛型无零值，返回值改用 Option<T> 携带结果。
public func Do<T>(s: SlowDown, ctx: context.Context, fn: () -> (T, Option<Exception>)): (Option<T>, Option<Exception>) {
    if (s.ErrTimes() > 10) {
        match (s.Wait(ctx)) {
            case Some(e) =>
                return (None, Some(e))
            case None =>
                ()
        }
    }
    let (t, err) = fn()
    if (err.isSome()) {
        let _ = s.errTimes.fetchAdd(1)
        return (None, err)
    }
    s.errTimes.store(0)
    s.Reset()
    return (Some(t), None)
}

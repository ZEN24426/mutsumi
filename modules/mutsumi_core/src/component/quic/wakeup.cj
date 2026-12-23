package mutsumi_core.component.quic

import std.sync.{MultiConditionMonitor, ConditionID}

// 事件唤醒：取代固定 2ms sleep 轮询。
// 等待侧 wait(timeout) 最多睡 timeout 就返回，唤醒侧 signal() 立即叫醒所有等待者，
// 因此任何一次等待的延迟都不超过旧实现的 2ms，而有事件时接近零。
// 原语与 mutsumi_base/common/net/contextnet.cj 的 DoneSignal 同口径（同一 SDK 的
// MultiConditionMonitor），不引入新的同步模型。
//
// 刻意保留超时而不是纯条件等待：QUIC 的等待条件（流有数据 / 流控额度腾出 / 新流到达）
// 分散在收包、Tick、关连接三处，纯条件等待一旦漏掉某个 signal 就是永久挂死，
// 而超时兜底让最坏情况退化成旧行为。
public class Wakeup {
    private let mon: MultiConditionMonitor = MultiConditionMonitor()
    private let cid: ConditionID
    private var seq: Int64 = 0
    private var seen: Int64 = 0

    public init() {
        mon.lock()
        cid = mon.newCondition()
        mon.unlock()
    }

    // 唤醒所有等待者。调用方可以持着本连接的状态锁：notifyAll 不阻塞，
    // 且等待侧从不持有本 monitor 去拿状态锁（见各调用点：先放状态锁再 wait）。
    public func signal(): Unit {
        mon.lock()
        seq += 1
        mon.notifyAll(cid)
        mon.unlock()
    }

    public func wait(timeout: Duration): Unit {
        mon.lock()
        // seq 必须被读，否则它只是自增的哑计数器：signal 落在「调用方查完队列」与「进入 wait」
        // 之间时事件丢失，等待方一律睡满 timeout——实测 hy2 UDP 读侧 64B-w64 因此恒定多花
        // 2~3ms（每级 WaitRecv 都吃一份）。比对世代号即可把这类丢唤醒变成不睡。
        // 多等待者共享一个 credit，最坏退化成原行为（睡满 timeout），不会更差。
        if (seq != seen) {
            seen = seq
            mon.unlock()
            return
        }
        mon.wait(cid, timeout: timeout)
        mon.unlock()
    }
}

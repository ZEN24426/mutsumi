// dns 包基础接口（对照 mihomo dns/resolver.go 顶部 + dialer.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import std.sync.{MultiConditionMonitor, ConditionID}
import std.time.DateTime

// DnsClient 上游客户端接口（对照 Go dnsClient）
public interface DnsClient {
    func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>)
    func Address(): String
    func ResetConnection(): Unit
}

// Wrapper 可解包的包装层客户端（对照 Go interface{ Unwrap() dnsClient }）
public interface Wrapper {
    func Unwrap(): DnsClient
}

// DnsCache 消息缓存接口（对照 Go dnsCache）
// hit 语义：GetWithExpire 首返回值为 Some 即命中（对照 Go (msg, expire, hit) 的 hit）
public interface DnsCache {
    func GetWithExpire(key: String): (Option<dnsmsg.Msg>, Option<DateTime>)
    func SetWithExpire(key: String, value: dnsmsg.Msg, expire: DateTime): Unit
    func Clear(): Unit
}

// ExchangeResult 异步交换结果（对照 Go result 结构）
public class ExchangeResult {
    public let Msg: Option<dnsmsg.Msg>
    public let Err: Option<Exception>

    public init(msg: Option<dnsmsg.Msg>, err: Option<Exception>) {
        Msg = msg
        Err = err
    }
}

// AsyncResult 单值异步槽（等价 Go 带缓冲 chan + select 超时）：
// set 恰成功一次；waitTimeout 返回到期前到达的值。
public class AsyncResult<T> {
    private let mcm: MultiConditionMonitor = MultiConditionMonitor()
    private let cid: ConditionID
    private var v: Option<T> = None
    private var done: Bool = false

    public init() {
        this.mcm.lock()
        this.cid = this.mcm.newCondition()
        this.mcm.unlock()
    }

    public func set(x: T): Unit {
        mcm.lock()
        if (!done) {
            v = Some(x)
            done = true
            mcm.notifyAll(cid)
        }
        mcm.unlock()
    }

    // close 语义：标记无值终止（对照 Go close(ch)，读取方据此区分“无结果”）
    public func close(): Unit {
        mcm.lock()
        done = true
        mcm.notifyAll(cid)
        mcm.unlock()
    }

    // wait 无超时阻塞等待直至 set/close；返回最终值（close 后可能为 None）。
    public func wait(): Option<T> {
        mcm.lock()
        while (!done) {
            mcm.wait(cid)
        }
        let out = v
        mcm.unlock()
        return out
    }

    // waitTimeout 等待至多 timeout 毫秒；返回 (值, 是否结束)。
    // ended=true 且 value=None 对应 Go “ch 已关闭无值”；ended=false 对应超时。
    public func waitTimeout(timeout: Duration): (Option<T>, Bool) {
        mcm.lock()
        if (!done) {
            mcm.wait(cid, timeout: timeout)
        }
        let out = v
        let ended = done
        mcm.unlock()
        return (out, ended)
    }
}

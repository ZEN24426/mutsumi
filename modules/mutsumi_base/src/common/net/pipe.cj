package mutsumi_base.common.net

// Pipe：对照 mihomo common/net/deadline/pipe_sing.go 的 Pipe()（Dns 出站 TCP 劫持用）。
// 差异：
//   - sing 管道 + runtime timer → MultiConditionMonitor 有界语义：无界 chunk 队列，
//     写即刻返回、读阻塞至有数据/关闭/超时；
//   - 读超时经 SetReadDeadline 绝对 Unix 毫秒时间戳控制（0 清除，惯例同包内其他实现）；
//   - pipe 为单共享对象：任一端 Close 即双端关闭（写 ErrClosed；
//     读端已缓冲 chunk 保留可读、读尽后才 EOF——sing pipe Close 语义，坑 234）。

import std.collection.ArrayList
import std.sync.{MultiConditionMonitor, ConditionID}
import std.time.DateTime

class pipeAddr <: Addr {
    public func Network(): String {
        return "pipe"
    }

    public func toString(): String {
        return "pipe"
    }
}

class pipePair {
    let mon = MultiConditionMonitor()
    let cid: ConditionID
    // chunksA：A 端可读队列（B 写入）；chunksB：B 端可读队列（A 写入）
    // headOffA/headOffB：本端队首 chunk 的已读偏移（ArrayList 无 insert，
    // 部分消费靠偏移量实现）
    var chunksA = ArrayList<Array<Byte>>()
    var chunksB = ArrayList<Array<Byte>>()
    var headOffA: Int64 = 0
    var headOffB: Int64 = 0
    var closed = false
    var readDeadlineA: Int64 = 0
    var readDeadlineB: Int64 = 0
    var writeDeadlineA: Int64 = 0
    var writeDeadlineB: Int64 = 0

    init() {
        mon.lock()
        cid = mon.newCondition()
        mon.unlock()
    }

    func nowMs(): Int64 {
        return DateTime.now().toUnixTimeStamp().toMilliseconds()
    }
}

class pipeEnd <: Conn {
    private let pair: pipePair
    private let isA: Bool

    init(pair: pipePair, isA: Bool) {
        this.pair = pair
        this.isA = isA
    }

    private func myQueue(): ArrayList<Array<Byte>> {
        return if (isA) {
            pair.chunksA
        } else {
            pair.chunksB
        }
    }

    private func myHeadOff(): Int64 {
        return if (isA) {
            pair.headOffA
        } else {
            pair.headOffB
        }
    }

    private func setMyHeadOff(v: Int64): Unit {
        if (isA) {
            pair.headOffA = v
        } else {
            pair.headOffB = v
        }
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        pair.mon.lock()
        while (true) {
            let q = myQueue()
            if (q.size > 0) {
                let chunk = (q.get(0)).getOrThrow()
                let off = myHeadOff()
                let avail = chunk.size - off
                let n = if (length < avail) {
                    length
                } else {
                    avail
                }
                buffer[offset..(offset + n)] = chunk[off..(off + n)]
                if (off + n < chunk.size) {
                    setMyHeadOff(off + n)
                } else {
                    let _ = q.remove(at: 0)
                    setMyHeadOff(0)
                }
                pair.mon.notifyAll(pair.cid)
                pair.mon.unlock()
                return (n, None)
            }
            if (pair.closed) {
                pair.mon.unlock()
                return (0, Some(EOFException()))
            }
            let dl = if (isA) {
                pair.readDeadlineA
            } else {
                pair.readDeadlineB
            }
            var waitMs: Int64 = 1000
            if (dl > 0) {
                let remain = dl - pair.nowMs()
                if (remain <= 0) {
                    pair.mon.unlock()
                    return (0, Some(NetTimeoutException("i/o timeout")))
                }
                if (remain < waitMs) {
                    waitMs = remain
                }
            }
            pair.mon.wait(pair.cid, timeout: Duration.millisecond * waitMs)
        }
        return (0, None) // 不可达
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        pair.mon.lock()
        if (pair.closed) {
            pair.mon.unlock()
            return (0, Some(ErrClosedException()))
        }
        let wdl = if (isA) {
            pair.writeDeadlineA
        } else {
            pair.writeDeadlineB
        }
        if (wdl > 0 && pair.nowMs() > wdl) {
            pair.mon.unlock()
            return (0, Some(NetTimeoutException("i/o timeout")))
        }
        let copyBuf = Array<Byte>(length, repeat: 0)
        copyBuf[0..length] = buffer[offset..(offset + length)]
        if (isA) {
            pair.chunksB.add(copyBuf)
        } else {
            pair.chunksA.add(copyBuf)
        }
        pair.mon.notifyAll(pair.cid)
        pair.mon.unlock()
        return (length, None)
    }

    public func Close(): Unit {
        // sing pipe 语义：Close 仅标记"不再有新数据"，
        // 已缓冲的 chunk 保留可读（Read 队列优先），读尽后返回 EOF。
        // 不可清空队列——tunnel 关闭写端时读端可能尚未读完（HTTP plain
        // 代理 body 丢失实测，坑 234）。
        pair.mon.lock()
        pair.closed = true
        pair.mon.notifyAll(pair.cid)
        pair.mon.unlock()
    }

    public func LocalAddr(): Addr {
        return pipeAddr()
    }

    public func RemoteAddr(): Addr {
        return pipeAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        pair.mon.lock()
        if (isA) {
            pair.readDeadlineA = t
            pair.writeDeadlineA = t
        } else {
            pair.readDeadlineB = t
            pair.writeDeadlineB = t
        }
        pair.mon.notifyAll(pair.cid)
        pair.mon.unlock()
    }

    public func SetReadDeadline(t: Int64): Unit {
        pair.mon.lock()
        if (isA) {
            pair.readDeadlineA = t
        } else {
            pair.readDeadlineB = t
        }
        pair.mon.notifyAll(pair.cid)
        pair.mon.unlock()
    }

    public func SetWriteDeadline(t: Int64): Unit {
        pair.mon.lock()
        if (isA) {
            pair.writeDeadlineA = t
        } else {
            pair.writeDeadlineB = t
        }
        pair.mon.unlock()
    }
}

// Pipe：创建一对内存连接，一端写入的数据在另一端可读（Dns 出站用）。
public func Pipe(): (Conn, Conn) {
    let pair = pipePair()
    return (pipeEnd(pair, true), pipeEnd(pair, false))
}

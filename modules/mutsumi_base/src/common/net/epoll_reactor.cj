package mutsumi_base.common.net

// Linux epoll Reactor（数据面 TCP 非阻塞等待）：
//   - 单例 epoll fd + eventfd（优雅停止唤醒），后台纤程循环 epoll_wait；
//   - 按 fd 索引的槽位表（动态扩容），每槽一个 Mutex 与读/写 Condition；
//   - 等待协议：syscall 前读取方向 gen，EAGAIN/EINPROGRESS 后锁槽位，
//     gen 已变化或 closed 直接重试，否则 Condition.wait(timeout) 挂起；
//   - Reactor 收到 EPOLLIN/EPOLLOUT/ERR/HUP/RDHUP 后在槽位锁内递增 gen
//     并 notifyAll，保证唤醒与 syscall 之间零丢失；
//   - 关闭：EPOLL_CTL_DEL → closed=true → 递增两方向 gen → notifyAll → close；
//   - 事件数组放堆外 RawSlab，Reactor 循环栈只保留原始整型与指针。
// 平台隔离：仅本文件使用 Linux epoll/eventfd FFI；非 Linux 目标可回退 sysnet.cj。

import std.collection.ArrayList
import std.sync.{AtomicInt64, Condition, Mutex}
import mutsumi_base.common.pool.DefaultRawSlabPool

@C
foreign func epoll_create1(flags: Int32): Int32

@C
foreign func epoll_ctl(epfd: Int32, op: Int32, fd: Int32, event: CPointer<UInt8>): Int32

@C
foreign func epoll_wait(epfd: Int32, events: CPointer<UInt8>, maxevents: Int32, timeout: Int32): Int32

@C
foreign func eventfd(initval: UInt32, flags: Int32): Int32

@C
foreign func write(fd: Int32, buf: CPointer<UInt8>, count: UIntNative): IntNative

let ntcEpollCloexec: Int32 = 0x80000
let ntcEpollCtlAdd: Int32 = 1
let ntcEpollCtlDel: Int32 = 2
let ntcEpollIn: Int64 = 0x1
let ntcEpollOut: Int64 = 0x4
let ntcEpollErr: Int64 = 0x8
let ntcEpollHup: Int64 = 0x10
let ntcEpollRdhup: Int64 = 0x2000
let ntcEpollEt: Int64 = 0x80000000
let ntcEfdCloexec: Int32 = 0x80000
let ntcEfdNonblock: Int32 = 0x800
let ntcEpollEventSize: Int64 = 12
let ntcEpollMaxEvents: Int32 = 256
let ntcEpollWaitTimeoutMs: Int32 = 50

func epollWriteU32(p: CPointer<UInt8>, off: Int64, v: Int64): Unit {
    unsafe {
        (p + off).write(UInt8(v & 0xff))
        (p + off + 1).write(UInt8((v >> 8) & 0xff))
        (p + off + 2).write(UInt8((v >> 16) & 0xff))
        (p + off + 3).write(UInt8((v >> 24) & 0xff))
    }
}

func epollReadU32(p: CPointer<UInt8>, off: Int64): Int64 {
    let b0 = Int64(unsafe { (p + off).read() })
    let b1 = Int64(unsafe { (p + off + 1).read() })
    let b2 = Int64(unsafe { (p + off + 2).read() })
    let b3 = Int64(unsafe { (p + off + 3).read() })
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
}

public class EpollSlot {
    let fd: Int32
    let seq: Int64
    let readMu: Mutex
    let writeMu: Mutex
    let readCond: Condition
    let writeCond: Condition
    let readGen: AtomicInt64 = AtomicInt64(0)
    let writeGen: AtomicInt64 = AtomicInt64(0)
    var readClosed: Bool = false
    var writeClosed: Bool = false

    init(fd: Int32, seq: Int64) {
        this.fd = fd
        this.seq = seq
        this.readMu = Mutex()
        this.readMu.lock()
        this.readCond = this.readMu.condition()
        this.readMu.unlock()
        this.writeMu = Mutex()
        this.writeMu.lock()
        this.writeCond = this.writeMu.condition()
        this.writeMu.unlock()
    }

    public func ReadGen(): Int64 {
        return readGen.load()
    }

    public func WriteGen(): Int64 {
        return writeGen.load()
    }

    public func WakeAll(): Unit {
        readMu.lock()
        if (!readClosed) {
            readGen.fetchAdd(1)
            readCond.notifyAll()
        }
        readMu.unlock()
        writeMu.lock()
        if (!writeClosed) {
            writeGen.fetchAdd(1)
            writeCond.notifyAll()
        }
        writeMu.unlock()
    }

    func onReady(ev: Int64): Unit {
        let readMask = ntcEpollIn | ntcEpollRdhup | ntcEpollErr | ntcEpollHup
        let writeMask = ntcEpollOut | ntcEpollErr | ntcEpollHup
        if ((ev & readMask) != 0) {
            readMu.lock()
            if (!readClosed) {
                readGen.fetchAdd(1)
                readCond.notifyAll()
            }
            readMu.unlock()
        }
        if ((ev & writeMask) != 0) {
            writeMu.lock()
            if (!writeClosed) {
                writeGen.fetchAdd(1)
                writeCond.notifyAll()
            }
            writeMu.unlock()
        }
    }

    func markClosed(): Unit {
        readMu.lock()
        readClosed = true
        readGen.fetchAdd(1)
        readCond.notifyAll()
        readMu.unlock()
        writeMu.lock()
        writeClosed = true
        writeGen.fetchAdd(1)
        writeCond.notifyAll()
        writeMu.unlock()
    }
}

func epollWaitRead(slot: EpollSlot, gen: Int64, deadlineMs: Int64): Option<Exception> {
    slot.readMu.lock()
    while (true) {
        if (slot.readClosed) {
            slot.readMu.unlock()
            return Some(ErrClosedException())
        }
        if (slot.readGen.load() != gen) {
            slot.readMu.unlock()
            return None
        }
        if (deadlineMs != 0) {
            let now = ntcNowMs()
            let remain = deadlineMs - now
            if (remain <= 0) {
                slot.readMu.unlock()
                return Some(NetTimeoutException("i/o timeout"))
            }
            let maxMs: Int64 = 3600000
            let capped = if (remain > maxMs) { maxMs } else { remain }
            slot.readCond.wait(timeout: Duration.millisecond * capped)
        } else {
            slot.readCond.wait()
        }
    }
    slot.readMu.unlock()
    return None
}

func epollWaitWrite(slot: EpollSlot, gen: Int64, deadlineMs: Int64): Option<Exception> {
    slot.writeMu.lock()
    while (true) {
        if (slot.writeClosed) {
            slot.writeMu.unlock()
            return Some(ErrClosedException())
        }
        if (slot.writeGen.load() != gen) {
            slot.writeMu.unlock()
            return None
        }
        if (deadlineMs != 0) {
            let now = ntcNowMs()
            let remain = deadlineMs - now
            if (remain <= 0) {
                slot.writeMu.unlock()
                return Some(NetTimeoutException("i/o timeout"))
            }
            let maxMs: Int64 = 3600000
            let capped = if (remain > maxMs) { maxMs } else { remain }
            slot.writeCond.wait(timeout: Duration.millisecond * capped)
        } else {
            slot.writeCond.wait()
        }
    }
    slot.writeMu.unlock()
    return None
}

// 等待槽位 gen 变化或关闭；None=需要重试 syscall，Some=关闭/超时错误。
public func EpollWaitChange(slot: EpollSlot, gen: Int64, isWrite: Bool,
    deadlineMs: Int64): Option<Exception> {
    if (isWrite) {
        return epollWaitWrite(slot, gen, deadlineMs)
    }
    return epollWaitRead(slot, gen, deadlineMs)
}

// 分片数量固定为 2 的幂次：fd & (shardCount - 1) O(1) 定位分片，
// 每分片独立 epoll_fd/eventfd/槽位表/事件缓冲区/后台纤程。
// 实测 4 分片把同一连接两向拆到不同 Reactor 纤程后 tail 反而变差
// （direct-256 p95 2.75ms / p99 4.56ms，2 分片 p95 1.7ms / p99 ~3.1ms），
// 故固定 2 分片：既保留多核并发，又不放大跨分片调度尾延迟。
let ntcReactorShards: Int64 = 2
let ntcReactorShardMask: Int64 = 1

public class EpollShard {
    let index: Int64
    private let startMu: Mutex = Mutex()
    private let tableMu: Mutex = Mutex()
    private var started: Bool = false
    private var stopped: Bool = false
    private var loopDone: Bool = false
    private var epfd: Int32 = -1
    private var eventFd: Int32 = -1
    private var seqCounter: Int64 = 0
    private var slots: ArrayList<Option<EpollSlot>> = ArrayList<Option<EpollSlot>>()

    init(index: Int64) {
        this.index = index
    }

    private func ensureStarted(): Option<Exception> {
        startMu.lock()
        try {
            if (stopped) {
                return Some(Exception("epoll reactor: already stopped"))
            }
            if (started) {
                return None
            }
            let ep = unsafe { epoll_create1(ntcEpollCloexec) }
            if (ep < 0) {
                return Some(Exception("epoll reactor: epoll_create1 failed errno=${ntcErrno()}"))
            }
            let efd = unsafe { eventfd(UInt32(0), ntcEfdCloexec | ntcEfdNonblock) }
            if (efd < 0) {
                let eno = ntcErrno()
                let _ = unsafe { close(ep) }
                return Some(Exception("epoll reactor: eventfd failed errno=${eno}"))
            }
            let slab = DefaultRawSlabPool.Borrow()
            var okErr: Option<Exception> = None
            try {
                epollWriteU32(slab.ptr, 0, ntcEpollIn)
                epollWriteU32(slab.ptr, 4, 0xffffffff)
                epollWriteU32(slab.ptr, 8, 0)
                let rc = unsafe { epoll_ctl(ep, ntcEpollCtlAdd, efd, slab.ptr) }
                if (rc != 0) {
                    let eno = ntcErrno()
                    okErr = Some(Exception("epoll reactor: add eventfd failed errno=${eno}"))
                }
            } finally {
                DefaultRawSlabPool.Release(slab)
            }
            if (let Some(e) <- okErr) {
                let _ = unsafe { close(efd) }
                let _ = unsafe { close(ep) }
                return Some(e)
            }
            this.epfd = ep
            this.eventFd = efd
            this.started = true
            spawn { this.reactorLoop(ep) }
            return None
        } finally {
            startMu.unlock()
        }
    }

    public func Register(fd: Int32): (Option<EpollSlot>, Option<Exception>) {
        if (fd < 0) {
            return (None, Some(Exception("epoll reactor: invalid fd ${fd}")))
        }
        let serr = ensureStarted()
        if (serr.isSome()) {
            return (None, serr)
        }
        tableMu.lock()
        try {
            let idx = Int64(fd)
            while (slots.size <= idx) {
                slots.add(None)
            }
            seqCounter += 1
            if (seqCounter > 0x7fffffff) {
                seqCounter = 1
            }
            let seq = seqCounter
            let slab = DefaultRawSlabPool.Borrow()
            let rc = try {
                let mask = ntcEpollEt | ntcEpollIn | ntcEpollOut | ntcEpollRdhup
                epollWriteU32(slab.ptr, 0, mask)
                epollWriteU32(slab.ptr, 4, Int64(fd))
                epollWriteU32(slab.ptr, 8, seq)
                unsafe { epoll_ctl(epfd, ntcEpollCtlAdd, fd, slab.ptr) }
            } finally {
                DefaultRawSlabPool.Release(slab)
            }
            if (rc != 0) {
                return (None, Some(Exception("epoll reactor: add fd ${fd} failed errno=${ntcErrno()}")))
            }
            let slot = EpollSlot(fd, seq)
            slots[idx] = Some(slot)
            return (Some(slot), None)
        } finally {
            tableMu.unlock()
        }
    }

    public func Unregister(fd: Int32, slot: EpollSlot): Unit {
        if (fd < 0) {
            slot.markClosed()
            return
        }
        tableMu.lock()
        try {
            let idx = Int64(fd)
            if (idx >= 0 && idx < slots.size) {
                match (slots[idx]) {
                    case Some(cur) =>
                        if (cur.seq == slot.seq) {
                            let slab = DefaultRawSlabPool.Borrow()
                            try {
                                epollWriteU32(slab.ptr, 0, 0)
                                epollWriteU32(slab.ptr, 4, 0)
                                epollWriteU32(slab.ptr, 8, 0)
                                let _ = unsafe { epoll_ctl(epfd, ntcEpollCtlDel, fd, slab.ptr) }
                            } finally {
                                DefaultRawSlabPool.Release(slab)
                            }
                            slots[idx] = None
                        }
                    case None => ()
                }
            }
        } finally {
            tableMu.unlock()
        }
        slot.markClosed()
    }

    public func Shutdown(): Unit {
        startMu.lock()
        var efd: Int32 = -1
        try {
            if (!started || stopped) {
                return
            }
            stopped = true
            efd = eventFd
        } finally {
            startMu.unlock()
        }
        if (efd >= 0) {
            let slab = DefaultRawSlabPool.Borrow()
            try {
                epollWriteU32(slab.ptr, 0, 1)
                epollWriteU32(slab.ptr, 4, 0)
                let _ = unsafe { write(efd, slab.ptr, UIntNative(8)) }
            } finally {
                DefaultRawSlabPool.Release(slab)
            }
        }
        // 等 reactorLoop 退出后再回收 epfd/eventFd，避免关闭与 epoll_wait 竞态。
        var waited = 0
        while (waited < 2000) {
            startMu.lock()
            let done = loopDone
            startMu.unlock()
            if (done) {
                break
            }
            sleep(Duration.millisecond)
            waited += 1
        }
        startMu.lock()
        let done = loopDone
        startMu.unlock()
        if (!done) {
            return
        }
        // 与 Register/Unregister 的 tableMu 互斥，避免 epoll_ctl 使用已关闭 fd。
        tableMu.lock()
        let ep = epfd
        let efdClose = eventFd
        epfd = -1
        eventFd = -1
        tableMu.unlock()
        if (efdClose >= 0) {
            let _ = unsafe { close(efdClose) }
        }
        if (ep >= 0) {
            let _ = unsafe { close(ep) }
        }
    }

    private func lookupSlot(fd: Int32, seq: Int64): Option<EpollSlot> {
        tableMu.lock()
        var res: Option<EpollSlot> = None
        let idx = Int64(fd)
        if (idx >= 0 && idx < slots.size) {
            match (slots[idx]) {
                case Some(s) =>
                    if (s.seq == seq) {
                        res = Some(s)
                    }
                case None => ()
            }
        }
        tableMu.unlock()
        return res
    }

    private func isStopped(): Bool {
        startMu.lock()
        let v = stopped
        startMu.unlock()
        return v
    }

    private func processEvent(fd: Int32, seq: Int64, ev: Int64): Unit {
        if (fd < 0) {
            return
        }
        match (lookupSlot(fd, seq)) {
            case Some(s) => s.onReady(ev)
            case None => ()
        }
    }

    private func reactorLoop(ep: Int32): Unit {
        let slab = DefaultRawSlabPool.Borrow()
        let events = slab.ptr
        try {
            while (true) {
                let n = unsafe { epoll_wait(ep, events, ntcEpollMaxEvents, ntcEpollWaitTimeoutMs) }
                if (n < 0) {
                    let eno = ntcErrno()
                    if (eno == ntcEINTR) {
                        continue
                    }
                    if (isStopped()) {
                        return
                    }
                    continue
                }
                var e: Int32 = 0
                while (e < n) {
                    let off = Int64(e) * ntcEpollEventSize
                    let ev = epollReadU32(events, off)
                    let fd = Int32(epollReadU32(events, off + 4))
                    let seq = epollReadU32(events, off + 8)
                    processEvent(fd, seq, ev)
                    e += 1
                }
                if (isStopped()) {
                    return
                }
            }
        } finally {
            DefaultRawSlabPool.Release(slab)
            startMu.lock()
            loopDone = true
            startMu.unlock()
        }
    }
}

public class EpollReactor {
    public static let shared: EpollReactor = EpollReactor()

    private let shards: Array<EpollShard>

    private init() {
        this.shards = Array<EpollShard>(ntcReactorShards, { i => EpollShard(i) })
    }

    private func shardOf(fd: Int32): EpollShard {
        let i = Int64(fd) & ntcReactorShardMask
        return shards[i]
    }

    public func Register(fd: Int32): (Option<EpollSlot>, Option<Exception>) {
        if (fd < 0) {
            return (None, Some(Exception("epoll reactor: invalid fd ${fd}")))
        }
        return shardOf(fd).Register(fd)
    }

    public func Unregister(fd: Int32, slot: EpollSlot): Unit {
        if (fd < 0) {
            slot.markClosed()
            return
        }
        shardOf(fd).Unregister(fd, slot)
    }

    public func Shutdown(): Unit {
        var i: Int64 = 0
        while (i < shards.size) {
            shards[i].Shutdown()
            i += 1
        }
    }
}

package mutsumi_base.common.net

// 对照 mihomo common/net/deadline（conn.go / packet.go / packet_enhance.go）。
// 作用：为无法正确处理 SetReadDeadline 的内存连接（pipe/nat/缓存等）提供
// 读超时能力——SetReadDeadline 不透传底层，而是记录 deadline 并在 Read
// 路径上以「等待结果或超时先到者」的方式模拟 Go 的 channel select 语义。
// t 参数为 Unix 毫秒时间戳，0 表示清除 deadline。
//
// Go 版基于 chan（容量 1 的 resultCh + PipeDeadline timer channel）实现
// select；Cangjie 版等价映射为 MultiConditionMonitor 上的状态机：
//   cached=None & pipeBusy=false  ≡  resultCh 里有 nil（空闲令牌）
//   cached=Some(r)                ≡  resultCh 里有读结果
//   pipeBusy=true                 ≡  resultCh 为空（pipe 读线程持有令牌）
// 超时由 wait(timeout=剩余毫秒) 实现，无需独立 timer 线程。

import std.sync.{MultiConditionMonitor, ConditionID}
import std.time.DateTime
import mutsumi_base.common.buf
import mutsumi_base.common.netip
import mutsumi_base.common.pool

// Go os.ErrDeadlineExceeded
public let ErrDeadlineExceeded: Exception = NetTimeoutException("i/o timeout")

func deadlineNowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func copyInto(dst: Array<Byte>, dstOffset: Int64, src: Array<Byte>, maxLen: Int64): Int64 {
    // maxLen：调用方请求的最大拷贝量（对应 Go copy(dst[:length], src) 的切片长度约束）
    let avail = dst.size - dstOffset
    let n1 = if (avail < src.size) { avail } else { src.size }
    let n = if (n1 < maxLen) { n1 } else { maxLen }
    var i: Int64 = 0
    while (i < n) {
        dst[dstOffset + i] = src[i]
        i += 1
    }
    return n
}

func dummyAddr(): Addr {
    return UDPAddr(netip.MustParseAddr("0.0.0.0"), UInt16(0))
}

// ===== 流式连接的 deadline 包装（对照 deadline/conn.go）=====

protected class ConnReadResult {
    var data: Array<Byte>
    var err: Option<Exception>

    init(data: Array<Byte>, err: Option<Exception>) {
        this.data = data
        this.err = err
    }
}

public class DeadlineConn <: ExtendedConn {
    protected let conn: ExtendedConn
    protected let mon: MultiConditionMonitor
    protected let cid: ConditionID
    protected var cached: Option<ConnReadResult> = None
    protected var pipeBusy: Bool = false
    protected var readDeadlineMs: Int64 = 0
    protected var disablePipe: Bool = false
    protected var inRead: Bool = false

    public init(conn: Conn) {
        this.conn = NewExtendedConn(conn)
        this.mon = MultiConditionMonitor()
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        // 「select 缓存或超时」等价状态机
        this.mon.lock()
        while (true) {
            match (this.cached) {
                case Some(r) =>
                    let n = copyInto(buffer, offset, r.data, length)
                    if (n >= r.data.size) {
                        this.cached = None // finish cache read
                    } else {
                        r.data = r.data[n..r.data.size]
                        this.cached = Some(r) // 剩余推回，供下次 Read
                    }
                    this.mon.unlock()
                    return (n, r.err)
                case None =>
                    if (!this.pipeBusy) {
                        this.mon.unlock()
                        break // 空闲令牌在手，进入直读/启动 pipe
                    }
                    // pipe 读线程在跑：等待结果或超时
                    if (this.readDeadlineMs > 0) {
                        let now = deadlineNowMs()
                        if (now >= this.readDeadlineMs) {
                            this.mon.unlock()
                            return (0, Some(ErrDeadlineExceeded))
                        }
                        this.mon.wait(this.cid, timeout: Duration.millisecond * (this.readDeadlineMs - now))
                    } else {
                        this.mon.wait(this.cid, timeout: Duration.millisecond * 3600000)
                    }
            }
        }
        if (this.disablePipe) {
            return this.conn.Read(buffer, offset, length)
        }
        if (this.readDeadlineMs == 0) {
            this.mon.lock()
            this.inRead = true
            this.mon.unlock()
            let r = this.conn.Read(buffer, offset, length)
            this.mon.lock()
            this.inRead = false
            this.mon.notifyAll(this.cid)
            this.mon.unlock()
            return r
        }
        // 有 deadline：启动 pipe 读线程，递归等待结果或超时
        this.mon.lock()
        this.pipeBusy = true // 取走空闲令牌
        this.mon.unlock()
        let sz = length
        spawn {
            this.pipeRead(sz)
        }
        return this.Read(buffer, offset, length)
    }

    private func pipeRead(size: Int64): Unit {
        // 独立缓冲（pool 复用）：超时返回后调用方的 buffer 可能被复用，
        // 管道读结果必须自持数据。
        let buf0 = pool.Get(size)
        let (n, err) = this.conn.Read(buf0, 0, size)
        let data = buf0[0..n]
        let _ = pool.Put(buf0)
        this.mon.lock()
        this.cached = Some(ConnReadResult(data, err))
        this.pipeBusy = false
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        this.mon.lock()
        while (true) {
            match (this.cached) {
                case Some(r) =>
                    let (n, _) = buffer.Write(r.data)
                    if (n >= r.data.size) {
                        this.cached = None
                    } else {
                        r.data = r.data[n..r.data.size]
                        this.cached = Some(r)
                    }
                    this.mon.unlock()
                    return r.err
                case None =>
                    if (!this.pipeBusy) {
                        this.mon.unlock()
                        break
                    }
                    if (this.readDeadlineMs > 0) {
                        let now = deadlineNowMs()
                        if (now >= this.readDeadlineMs) {
                            this.mon.unlock()
                            return Some(ErrDeadlineExceeded)
                        }
                        this.mon.wait(this.cid, timeout: Duration.millisecond * (this.readDeadlineMs - now))
                    } else {
                        this.mon.wait(this.cid, timeout: Duration.millisecond * 3600000)
                    }
            }
        }
        if (this.disablePipe) {
            return this.conn.ReadBuffer(buffer)
        }
        if (this.readDeadlineMs == 0) {
            this.mon.lock()
            this.inRead = true
            this.mon.unlock()
            let err = this.conn.ReadBuffer(buffer)
            this.mon.lock()
            this.inRead = false
            this.mon.notifyAll(this.cid)
            this.mon.unlock()
            return err
        }
        this.mon.lock()
        this.pipeBusy = true
        this.mon.unlock()
        let sz = buffer.FreeLen()
        spawn {
            this.pipeRead(sz)
        }
        return this.ReadBuffer(buffer)
    }

    // 核心差异点：SetReadDeadline 不透传底层（内存连接不支持），
    // 仅记录并由 Read 路径的等待/超时机制实现。
    public func SetReadDeadline(t: Int64): Unit {
        this.mon.lock()
        if (this.disablePipe) {
            this.mon.unlock()
            this.conn.SetReadDeadline(t)
            return
        }
        if (this.inRead) {
            // 调用方正阻塞在直读：切换为透传模式，让底层打断
            this.disablePipe = true
            this.mon.notifyAll(this.cid)
            this.mon.unlock()
            this.conn.SetReadDeadline(t)
            return
        }
        this.readDeadlineMs = t
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.conn.Write(buffer, offset, length)
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        return this.conn.WriteBuffer(buffer)
    }

    public func Close(): Unit {
        this.conn.Close()
    }

    public func LocalAddr(): Addr {
        return this.conn.LocalAddr()
    }

    public func RemoteAddr(): Addr {
        return this.conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.conn.SetDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.conn.SetWriteDeadline(t)
    }

    public func Upstream(): Any {
        return this.conn
    }

    public func ReaderReplaceable(): Bool {
        this.mon.lock()
        if (this.cached.isSome()) {
            this.mon.unlock()
            return false // 有缓存数据待消费
        }
        if (this.pipeBusy) {
            this.mon.unlock()
            return false // pipe 读线程在跑
        }
        let r = this.disablePipe || this.readDeadlineMs == 0
        this.mon.unlock()
        return r
    }

    public func WriterReplaceable(): Bool {
        return true
    }
}

// NewDeadlineConn：为无法正确处理 readDeadline 的连接加安全包装
// （对照 mihomo common/net/sing.go NewDeadlineConn → deadline.NewConn）。
public func NewDeadlineConn(conn: Conn): ExtendedConn {
    if (conn is DeadlineConn) {
        // Cangjie 的 is 不做类型窄化，需 as 显式转换
        return (conn as DeadlineConn).getOrThrow()
    }
    return DeadlineConn(conn)
}

public func IsDeadlineConn(conn: Any): Bool {
    return conn is DeadlineConn
}

// ===== PacketConn 的 deadline 包装（对照 deadline/packet.go + packet_enhance.go）=====

// 缓存槽：ReadFrom 与 WaitReadFrom 共享（对应 Go 版复用同一 resultCh）；
// 类型不匹配时推回等待另一读法消费（单读者模型）。
protected enum PCReadResult {
    | From(Array<Byte>, Addr, Option<Exception>)
    | Wait(WaitReadFromResult)
}

// open：供 DeadlineEnhancePacketConn 继承（Cangjie 类默认不可继承）
public open class DeadlinePacketConn <: PacketConn {
    protected let pc: PacketConn
    protected let mon: MultiConditionMonitor
    protected let cid: ConditionID
    protected var cached: Option<PCReadResult> = None
    protected var pipeBusy: Bool = false
    protected var readDeadlineMs: Int64 = 0
    protected var disablePipe: Bool = false
    protected var inRead: Bool = false

    public init(pc: PacketConn) {
        this.pc = pc
        this.mon = MultiConditionMonitor()
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Addr, Option<Exception>) {
        this.mon.lock()
        while (true) {
            match (this.cached) {
                case Some(PCReadResult.From(data, addr, err)) =>
                    this.cached = None // 数据报一次性消费
                    let n = copyInto(buffer, offset, data, length)
                    this.mon.unlock()
                    return (n, addr, err)
                case Some(PCReadResult.Wait(_)) =>
                    // 另一读法的结果：推回等待其消费者（让步）
                    this.mon.wait(this.cid, timeout: Duration.millisecond)
                case None =>
                    if (!this.pipeBusy) {
                        this.mon.unlock()
                        break
                    }
                    if (this.readDeadlineMs > 0) {
                        let now = deadlineNowMs()
                        if (now >= this.readDeadlineMs) {
                            this.mon.unlock()
                            return (0, dummyAddr(), Some(ErrDeadlineExceeded))
                        }
                        this.mon.wait(this.cid, timeout: Duration.millisecond * (this.readDeadlineMs - now))
                    } else {
                        this.mon.wait(this.cid, timeout: Duration.millisecond * 3600000)
                    }
            }
        }
        if (this.disablePipe) {
            return this.pc.ReadFrom(buffer, offset, length)
        }
        if (this.readDeadlineMs == 0) {
            this.mon.lock()
            this.inRead = true
            this.mon.unlock()
            let r = this.pc.ReadFrom(buffer, offset, length)
            this.mon.lock()
            this.inRead = false
            this.mon.notifyAll(this.cid)
            this.mon.unlock()
            return r
        }
        this.mon.lock()
        this.pipeBusy = true
        this.mon.unlock()
        let sz = length
        spawn {
            this.pipeReadFrom(sz)
        }
        return this.ReadFrom(buffer, offset, length)
    }

    private func pipeReadFrom(size: Int64): Unit {
        let buf0 = pool.Get(size)
        let (n, addr, err) = this.pc.ReadFrom(buf0, 0, size)
        let data = buf0[0..n]
        let _ = pool.Put(buf0)
        this.mon.lock()
        this.cached = Some(PCReadResult.From(data, addr, err))
        this.pipeBusy = false
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: Addr): (Int64, Option<Exception>) {
        return this.pc.WriteTo(buffer, offset, length, addr)
    }

    public func LocalAddr(): Addr {
        return this.pc.LocalAddr()
    }

    public func Close(): Unit {
        this.pc.Close()
    }

    public func SetDeadline(t: Int64): Unit {
        this.pc.SetDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.pc.SetWriteDeadline(t)
    }

    // 同 DeadlineConn：不透传，由 ReadFrom 等待机制实现
    public func SetReadDeadline(t: Int64): Unit {
        this.mon.lock()
        if (this.disablePipe) {
            this.mon.unlock()
            this.pc.SetReadDeadline(t)
            return
        }
        if (this.inRead) {
            this.disablePipe = true
            this.mon.notifyAll(this.cid)
            this.mon.unlock()
            this.pc.SetReadDeadline(t)
            return
        }
        this.readDeadlineMs = t
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }
}

// 带 WaitReadFrom 的 deadline 包装（对照 deadline/packet_enhance.go）
public class DeadlineEnhancePacketConn <: DeadlinePacketConn & EnhancePacketConn {
    private let epc: PacketWaitReader

    public init(pc: PacketConn) {
        // super 必须是构造器首个表达式
        super(pc)
        this.epc = (pc as PacketWaitReader).getOrThrow()
    }

    public func WaitReadFrom(): WaitReadFromResult {
        this.mon.lock()
        while (true) {
            match (this.cached) {
                case Some(PCReadResult.Wait(w)) =>
                    this.cached = None // finish cache read
                    this.mon.unlock()
                    return w
                case Some(PCReadResult.From(_, _, _)) =>
                    // 另一读法的结果：推回等待其消费者（让步）
                    this.mon.wait(this.cid, timeout: Duration.millisecond)
                case None =>
                    if (!this.pipeBusy) {
                        this.mon.unlock()
                        break
                    }
                    if (this.readDeadlineMs > 0) {
                        let now = deadlineNowMs()
                        if (now >= this.readDeadlineMs) {
                            this.mon.unlock()
                            return WaitReadFromResult(Array<Byte>(0, repeat: 0), { => }, dummyAddr(),
                                Some(ErrDeadlineExceeded))
                        }
                        this.mon.wait(this.cid, timeout: Duration.millisecond * (this.readDeadlineMs - now))
                    } else {
                        this.mon.wait(this.cid, timeout: Duration.millisecond * 3600000)
                    }
            }
        }
        if (this.disablePipe) {
            return this.epc.WaitReadFrom()
        }
        if (this.readDeadlineMs == 0) {
            this.mon.lock()
            this.inRead = true
            this.mon.unlock()
            let w = this.epc.WaitReadFrom()
            this.mon.lock()
            this.inRead = false
            this.mon.notifyAll(this.cid)
            this.mon.unlock()
            return w
        }
        this.mon.lock()
        this.pipeBusy = true
        this.mon.unlock()
        spawn {
            this.pipeWaitReadFrom()
        }
        return this.WaitReadFrom()
    }

    private func pipeWaitReadFrom(): Unit {
        let w = this.epc.WaitReadFrom()
        this.mon.lock()
        this.cached = Some(PCReadResult.Wait(w))
        this.pipeBusy = false
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
    }
}

// NewDeadlineNetPacketConn / NewDeadlineEnhancePacketConn：
// 对照 mihomo common/net/packet.go 的同名工厂变量。
public func NewDeadlineNetPacketConn(pc: PacketConn): PacketConn {
    if (pc is DeadlinePacketConn) {
        return pc
    }
    if ((pc as PacketWaitReader).isSome()) {
        return DeadlineEnhancePacketConn(pc)
    }
    return DeadlinePacketConn(pc)
}

public func NewDeadlineEnhancePacketConn(pc: EnhancePacketConn): EnhancePacketConn {
    if (pc is DeadlineEnhancePacketConn) {
        return pc
    }
    return DeadlineEnhancePacketConn(pc)
}

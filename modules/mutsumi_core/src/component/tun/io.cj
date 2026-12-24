package mutsumi_core.component.tun

// TUN 设备 IO（第一阶段）：Linux /dev/net/tun 打开/ioctl，或复用外部 fd
// （后续鸿蒙 VPN 扩展传入 fd）。读写为阻塞语义，由引擎线程调用。
// 停止唤醒（gaps G-3）：FdTun 自持一条匿名管道，Read 用 poll 同时等 tunFd 与
// 管道；Close 写一个唤醒字节即可让阻塞中的读在毫秒级返回，且绝不关闭外部
// （owns=false）tunFd——Linux 自建路径也不再依赖"关 fd 打断 read"这种竞态语义。

import std.sync.Mutex

import mutsumi_base.common.io
import mutsumi_base.common.pool.{TinySlabPool, SmallSlabPool, LargeSlabPool, SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

public interface TunIO {
    func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>)
    func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>)
    func Close(): Unit
}

// linux ifreq 前 40 字节足够：name[16] + union(flags 位于偏移 16)。
let tunIffTun: Int64 = 0x0001
let tunIffNoPi: Int64 = 0x1000
let tunSetIff: UInt64 = 0x400454ca
let tunIfReqSize: Int64 = 40

// struct pollfd { int32 fd; int16 events; int16 revents; }（x86_64/aarch64 均 8 字节）
let pollFdSize: Int64 = 8
let pollIn: Int64 = 0x0001
let pollErr: Int64 = 0x0008
let pollHup: Int64 = 0x0010
let pollNval: Int64 = 0x0020

@C
foreign func open(path: CString, flags: Int32, mode: Int32): Int32

@C
foreign func ioctl(fd: Int32, request: UInt64, arg: CPointer<UInt8>): Int32

@C
foreign func read(fd: Int32, buf: CPointer<UInt8>, count: IntNative): IntNative

@C
foreign func write(fd: Int32, buf: CPointer<UInt8>, count: IntNative): IntNative

@C
foreign func close(fd: Int32): Int32

@C
foreign func pipe(fds: CPointer<UInt8>): Int32

@C
foreign func poll(fds: CPointer<UInt8>, nfds: Int32, timeout: Int32): Int32

func putI32Le(b: Array<Byte>, at: Int64, v: Int32): Unit {
    let u = Int64(v)
    b[at] = UInt8(u & 0xff)
    b[at + 1] = UInt8((u >> 8) & 0xff)
    b[at + 2] = UInt8((u >> 16) & 0xff)
    b[at + 3] = UInt8((u >> 24) & 0xff)
}

func readI32Le(b: Array<Byte>, at: Int64): Int32 {
    var v: Int64 = 0
    for (i in 0..4) {
        v = v | (Int64(b[at + i]) << (8 * i))
    }
    return Int32(v)
}

func readU16Le(b: Array<Byte>, at: Int64): Int64 {
    return Int64(b[at]) | (Int64(b[at + 1]) << 8)
}

// openWakePipe 建立自唤醒匿名管道；失败返回 (-1, -1)，此时 Read 退回
// 纯阻塞语义（与旧版一致，只是失去无破坏唤醒能力，不改变正确性）。
func openWakePipe(): (Int32, Int32) {
    let slab = TinySlabPool.Borrow()
    try {
        let rc = unsafe { pipe(slab.ptr) }
        if (rc != 0) {
            return (-1, -1)
        }
        let buf = Array<Byte>(pollFdSize, repeat: 0)
        CopyRawToArray(slab.ptr, buf, 0, pollFdSize)
        return (readI32Le(buf, 0), readI32Le(buf, 4))
    } finally {
        TinySlabPool.Release(slab)
    }
}

func writeWakeByte(w: Int32): Unit {
    let slab = TinySlabPool.Borrow()
    try {
        unsafe { slab.ptr.write(UInt8(1)) }
        let _ = unsafe { write(w, slab.ptr, 1) }
    } finally {
        TinySlabPool.Release(slab)
    }
}

// pollReady 同时等 tunFd 可读与唤醒字节到达；返回 true 表示 tunFd 可读。
// 唤醒字节、POLLERR/POLLHUP/POLLNVAL（宿主拆掉 VPN 接口时外部 fd 会 HUP/ERR）
// 都以 EOF 返回，驱动引擎读循环退出。
func pollReady(fd: Int32, wakeR: Int32): (Bool, Option<Exception>) {
    let fds = Array<Byte>(pollFdSize * 2, repeat: 0)
    putI32Le(fds, 0, fd)
    putI32Le(fds, 4, Int32(pollIn))
    putI32Le(fds, pollFdSize, wakeR)
    putI32Le(fds, pollFdSize + 4, Int32(pollIn))
    let slab = TinySlabPool.Borrow()
    try {
        CopyArrayToRaw(fds, 0, slab.ptr, pollFdSize * 2)
        let rc = unsafe { poll(slab.ptr, 2, -1) }
        if (rc < 0) {
            return (false, Some(Exception("tun: poll failed: ${rc}")))
        }
        CopyRawToArray(slab.ptr, fds, 0, pollFdSize * 2)
    } finally {
        TinySlabPool.Release(slab)
    }
    let reventsTun = readU16Le(fds, 6)
    let reventsWake = readU16Le(fds, pollFdSize + 6)
    if ((reventsWake & pollIn) != 0) {
        return (false, Some(io.EOFException()))
    }
    if ((reventsTun & (pollErr | pollHup | pollNval)) != 0) {
        return (false, Some(io.EOFException()))
    }
    if ((reventsTun & pollIn) != 0) {
        return (true, None)
    }
    return (false, Some(io.EOFException()))
}

// FdTun：基于文件描述符的 TUN 连接。
public class FdTun <: TunIO {
    private let owns: Bool
    private var fd: Int32
    private let wmux = Mutex()
    private var closed: Bool = false
    private var wakeR: Int32 = -1
    private var wakeW: Int32 = -1
    private var activeIO: Int64 = 0
    private var fdsClosed: Bool = false

    // 复用外部 fd（如鸿蒙 VPN 扩展传入；owns=false 时 Close 不关闭 fd，
    // 阻塞中的 Read 由唤醒管道秒级退出，见 gaps G-3）。
    public init(fd: Int32, owns!: Bool = true) {
        this.fd = fd
        this.owns = owns
        let (r, w) = openWakePipe()
        this.wakeR = r
        this.wakeW = w
    }

    // 打开 Linux /dev/net/tun（TUN + NO_PI）。
    public init(deviceName!: String = "tun0") {
        let cname = unsafe { LibC.mallocCString("/dev/net/tun") }
        let f = unsafe { open(cname, 2, 0) } // O_RDWR
        if (f < 0) {
            throw Exception("tun: open /dev/net/tun failed: ${f}")
        }
        let req = Array<Byte>(tunIfReqSize, repeat: 0)
        let nameBytes = deviceName.toArray()
        let n = if (nameBytes.size < 15) { nameBytes.size } else { 15 }
        for (i in 0..n) {
            req[i] = nameBytes[i]
        }
        let flags = tunIffTun | tunIffNoPi
        req[16] = UInt8(flags & 0xff)
        req[17] = UInt8((flags >> 8) & 0xff)
        let slab = TinySlabPool.Borrow()
        let rc = try {
            CopyArrayToRaw(req, 0, slab.ptr, tunIfReqSize)
            unsafe { ioctl(f, tunSetIff, slab.ptr) }
        } finally {
            TinySlabPool.Release(slab)
        }
        if (rc < 0) {
            let _ = unsafe { close(f) }
            throw Exception("tun: TUNSETIFF failed: ${rc}")
        }
        this.fd = f
        this.owns = true
        let (r, w) = openWakePipe()
        this.wakeR = r
        this.wakeW = w
    }

    public func Fd(): Int32 {
        return this.fd
    }

    // beginIO/endIO 成对出现：所有可能触碰 fd/唤醒管道的读写都计入在途数，
    // Close 后主 fd 与唤醒管道只在最后一个在途操作退出后才真正关闭。
    func beginIO(): Bool {
        this.wmux.lock()
        if (this.closed) {
            this.wmux.unlock()
            return false
        }
        this.activeIO = this.activeIO + 1
        this.wmux.unlock()
        return true
    }

    func endIO(): Unit {
        this.wmux.lock()
        this.activeIO = this.activeIO - 1
        if (this.closed && !this.fdsClosed && this.activeIO == 0) {
            this.closeFdsLocked()
        }
        this.wmux.unlock()
    }

    func closeFdsLocked(): Unit {
        if (this.wakeR >= 0) {
            let _ = unsafe { close(this.wakeR) }
            this.wakeR = -1
        }
        if (this.wakeW >= 0) {
            let _ = unsafe { close(this.wakeW) }
            this.wakeW = -1
        }
        // owns=false（外部注入 fd）：绝不关闭宿主的 fd——唤醒只靠唤醒管道字节。
        if (this.owns && this.fd >= 0) {
            let _ = unsafe { close(this.fd) }
            this.fd = -1
        }
        this.fdsClosed = true
    }

    func validRange(b: Array<Byte>, offset: Int64, length: Int64): Bool {
        if (offset < 0 || length < 0 || offset > b.size) {
            return false
        }
        return length <= b.size - offset
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (!this.validRange(b, offset, length)) {
            return (0, Some(IllegalArgumentException("tun: read buffer out of range")))
        }
        if (length == 0) {
            return (0, Some(io.EOFException()))
        }
        if (!this.beginIO()) {
            return (0, Some(io.EOFException()))
        }
        try {
            // 无唤醒管道（pipe() 失败兜底）：保持旧版纯阻塞 read 语义。
            if (this.wakeR < 0) {
                return this.rawRead(b, offset, length)
            }
            let (ready, perr) = pollReady(this.fd, this.wakeR)
            if (perr.isSome()) {
                return (0, perr)
            }
            if (!ready) {
                return (0, Some(io.EOFException()))
            }
            return this.rawRead(b, offset, length)
        } finally {
            this.endIO()
        }
    }

    func rawRead(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length > LargeSlabSize) {
            return (0, Some(Exception("tun: read too large")))
        }
        let small = length <= SmallSlabSize
        let slab = if (small) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            let n = unsafe { read(this.fd, slab.ptr, IntNative(length)) }
            if (n < 0) {
                return (0, Some(Exception("tun: read failed")))
            }
            if (n == 0) {
                return (0, Some(io.EOFException()))
            }
            let rn = Int64(n)
            CopyRawToArray(slab.ptr, b, offset, rn)
            return (rn, None)
        } finally {
            if (small) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
        }
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (!this.validRange(b, offset, length)) {
            return (0, Some(IllegalArgumentException("tun: write buffer out of range")))
        }
        if (length == 0) {
            return (0, Some(Exception("tun: write on closed")))
        }
        if (length > LargeSlabSize) {
            return (0, Some(Exception("tun: write too large")))
        }
        let small = length <= SmallSlabSize
        let slab = if (small) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            CopyArrayToRaw(b, offset, slab.ptr, length)
            if (!this.beginIO()) {
                return (0, Some(Exception("tun: write on closed")))
            }
            try {
                this.wmux.lock()
                try {
                    if (this.closed) {
                        return (0, Some(Exception("tun: write on closed")))
                    }
                    let n = unsafe { write(this.fd, slab.ptr, IntNative(length)) }
                    if (n < 0) {
                        return (0, Some(Exception("tun: write failed")))
                    }
                    return (Int64(n), None)
                } finally {
                    this.wmux.unlock()
                }
            } finally {
                this.endIO()
            }
        } finally {
            if (small) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
        }
    }

    public func Close(): Unit {
        this.wmux.lock()
        if (this.closed) {
            this.wmux.unlock()
            return
        }
        this.closed = true
        // 先写唤醒字节让挂在 poll 上的读纤程毫秒级退出；主 fd 与唤醒管道 fd
        // 的回收推迟到最后一个在途读写退出之后（避免"关 fd 与并发 poll/read/write"竞态）。
        if (this.wakeW >= 0) {
            writeWakeByte(this.wakeW)
        }
        if (this.activeIO == 0) {
            this.closeFdsLocked()
        }
        this.wmux.unlock()
    }
}
package mutsumi_base.common.net

// 原生非阻塞 POSIX TCP（Linux 数据面热路径）：
//   - socket/accept4 带 SOCK_NONBLOCK|SOCK_CLOEXEC，recv/send 永不阻塞 OS 工作线程；
//   - EAGAIN/EINPROGRESS 时交给自研分片 epoll Reactor（epoll_reactor.cj）：
//     每分片独立 epoll fd + eventfd + 后台纤程，槽位 Mutex + 读/写 Condition + gen 协议挂起；
//     不调用任何运行时 fd 等待原语，也不 sleep 轮询；
//   - fd 注册/关闭各一次 epoll_ctl（edge-triggered），关闭先 EPOLL_CTL_DEL、
//     置 closed、递增 gen 并 notifyAll，再 close(fd)；
//   - 读写暂存全部走堆外 RawSlab（中继用分片池 pool.RelaySlabPool），兼容接口
//     Read/Write(Array<Byte>) 只做 pool.CopyRaw* 的 8 字节宽拷贝，绝不触碰托管
//     数组裸指针（那是 std.net 移动 GC 崩溃源），绕开 acquireArrayRawData；
//   - ReadRaw/WriteRaw 直接吃 CPointer<UInt8>，供中继与协议层零托管中转搬运；
//   - deadline 变更经槽位 WakeAll（递增 gen + notifyAll）唤醒等待者重算超时。
//
// 平台隔离：本文件只用 Linux libc 稳定的 POSIX 接口，常量取 asm-generic 值
// （x86_64 与 aarch64-linux/OHOS 同值），无架构相关 syscall 号；
// 非 Linux 目标可 keep sysnet.cj 的 std.net 适配层做回退。

import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.netip
import mutsumi_base.common.pool.{RawSlab, DefaultRawSlabPool, RelaySlabPool, CopyArrayToRaw, CopyRawToArray}

// ---------------------------------------------------------------------------
// libc / 运行时 FFI
// ---------------------------------------------------------------------------

@C
foreign func socket(domain: Int32, kind: Int32, protocol: Int32): Int32

@C
foreign func connect(fd: Int32, addr: CPointer<UInt8>, len: UInt32): Int32

@C
foreign func bind(fd: Int32, addr: CPointer<UInt8>, len: UInt32): Int32

@C
foreign func listen(fd: Int32, backlog: Int32): Int32

@C
foreign func accept4(fd: Int32, addr: CPointer<UInt8>, alen: CPointer<UInt8>, flags: Int32): Int32

@C
foreign func getsockname(fd: Int32, addr: CPointer<UInt8>, alen: CPointer<UInt8>): Int32

@C
foreign func getpeername(fd: Int32, addr: CPointer<UInt8>, alen: CPointer<UInt8>): Int32

@C
foreign func getsockopt(fd: Int32, level: Int32, opt: Int32, val: CPointer<UInt8>,
    alen: CPointer<UInt8>): Int32

@C
foreign func setsockopt(fd: Int32, level: Int32, opt: Int32, val: CPointer<UInt8>,
    len: UInt32): Int32

@C
foreign func recv(fd: Int32, buf: CPointer<UInt8>, len: UIntNative, flags: Int32): IntNative

@C
foreign func send(fd: Int32, buf: CPointer<UInt8>, len: UIntNative, flags: Int32): IntNative

@C
foreign func shutdown(fd: Int32, how: Int32): Int32

@C
foreign func close(fd: Int32): Int32

@C
foreign func __errno_location(): CPointer<Int32>

// ---------------------------------------------------------------------------
// 常量（Linux asm-generic，x86_64 / aarch64 同值）
// ---------------------------------------------------------------------------

let ntcAFInet: Int32 = 2
let ntcAFInet6: Int32 = 10
let ntcSockStream: Int32 = 1
let ntcSockNonBlock: Int32 = 0x800
let ntcSockCloexec: Int32 = 0x80000
let ntcSolSocket: Int32 = 1
let ntcSoReuseaddr: Int32 = 2
let ntcSoError: Int32 = 4
let ntcSoKeepalive: Int32 = 9
let ntcSoBindtodevice: Int32 = 25
let ntcSoMark: Int32 = 36
let ntcIpprotoTcp: Int32 = 6
let ntcTcpNodelay: Int32 = 1
let ntcTcpKeepidle: Int32 = 4
let ntcTcpKeepintvl: Int32 = 5
let ntcTcpKeepcnt: Int32 = 6
let ntcMsgNosignal: Int32 = 0x4000

// errno（Linux asm-generic）
let ntcEINTR: Int32 = 4
let ntcEBADF: Int32 = 9
let ntcEAGAIN: Int32 = 11
let ntcENOTCONN: Int32 = 107
let ntcEISCONN: Int32 = 106
let ntcEALREADY: Int32 = 114
let ntcEINPROGRESS: Int32 = 115

public let NtcSolIp: Int32 = 0
public let NtcIpTransparent: Int32 = 19
public let NtcSolIpv6: Int32 = 41
public let NtcIpv6Transparent: Int32 = 75
public let NtcSoMark: Int32 = 36

func ntcNowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func ntcMin64(a: Int64, b: Int64): Int64 {
    if (a < b) {
        return a
    }
    return b
}

func ntcErrno(): Int32 {
    return unsafe { __errno_location().read() }
}

func ntcZero(p: CPointer<UInt8>, off: Int64, len: Int64): Unit {
    var i: Int64 = 0
    while (i < len) {
        unsafe { (p + off + i).write(UInt8(0)) }
        i += 1
    }
}

func ntcWriteU16Le(p: CPointer<UInt8>, off: Int64, v: Int64): Unit {
    unsafe {
        (p + off).write(UInt8(v & 0xff))
        (p + off + 1).write(UInt8((v >> 8) & 0xff))
    }
}

func ntcWriteU16Be(p: CPointer<UInt8>, off: Int64, v: Int64): Unit {
    unsafe {
        (p + off).write(UInt8((v >> 8) & 0xff))
        (p + off + 1).write(UInt8(v & 0xff))
    }
}

func ntcReadU16Le(p: CPointer<UInt8>, off: Int64): Int64 {
    let b0 = Int64(unsafe { (p + off).read() })
    let b1 = Int64(unsafe { (p + off + 1).read() })
    return b0 | (b1 << 8)
}

func ntcReadU16Be(p: CPointer<UInt8>, off: Int64): Int64 {
    let b0 = Int64(unsafe { (p + off).read() })
    let b1 = Int64(unsafe { (p + off + 1).read() })
    return (b0 << 8) | b1
}

func ntcWriteI32Le(p: CPointer<UInt8>, off: Int64, v: Int32): Unit {
    let u = Int64(v)
    unsafe {
        (p + off).write(UInt8(u & 0xff))
        (p + off + 1).write(UInt8((u >> 8) & 0xff))
        (p + off + 2).write(UInt8((u >> 16) & 0xff))
        (p + off + 3).write(UInt8((u >> 24) & 0xff))
    }
}

func ntcReadI32Le(p: CPointer<UInt8>, off: Int64): Int32 {
    let b0 = Int64(unsafe { (p + off).read() })
    let b1 = Int64(unsafe { (p + off + 1).read() })
    let b2 = Int64(unsafe { (p + off + 2).read() })
    let b3 = Int64(unsafe { (p + off + 3).read() })
    return Int32(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
}

func ntcReadU32Le(p: CPointer<UInt8>, off: Int64): Int64 {
    let b0 = Int64(unsafe { (p + off).read() })
    let b1 = Int64(unsafe { (p + off + 1).read() })
    let b2 = Int64(unsafe { (p + off + 2).read() })
    let b3 = Int64(unsafe { (p + off + 3).read() })
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
}

func ntcZeroAddr(): UDPAddr {
    return UDPAddr(netip.IPv4Unspecified(), UInt16(0))
}

func ntcEncodeSockaddr(p: CPointer<UInt8>, ip: netip.Addr, port: UInt16): Int32 {
    let un = ip.Unmap()
    if (!un.IsValid()) {
        return 0
    }
    if (un.Is4()) {
        ntcZero(p, 0, 16)
        ntcWriteU16Le(p, 0, Int64(ntcAFInet))
        ntcWriteU16Be(p, 2, Int64(port))
        let b = un.As4()
        var i: Int64 = 0
        while (i < 4 && i < b.size) {
            unsafe { (p + 4 + i).write(b[i]) }
            i += 1
        }
        return 16
    }
    ntcZero(p, 0, 28)
    ntcWriteU16Le(p, 0, Int64(ntcAFInet6))
    ntcWriteU16Be(p, 2, Int64(port))
    let b = un.As16()
    var i: Int64 = 0
    while (i < 16 && i < b.size) {
        unsafe { (p + 8 + i).write(b[i]) }
        i += 1
    }
    return 28
}

func ntcDecodeSockaddr(p: CPointer<UInt8>, alen: Int64): UDPAddr {
    if (alen < 8) {
        return ntcZeroAddr()
    }
    let fam = ntcReadU16Le(p, 0)
    let port = UInt16(ntcReadU16Be(p, 2))
    if (fam == Int64(ntcAFInet) && alen >= 16) {
        let b = Array<Byte>(4, repeat: 0)
        var i: Int64 = 0
        while (i < 4) {
            b[i] = unsafe { (p + 4 + i).read() }
            i += 1
        }
        return UDPAddr(netip.AddrFrom4(b), port)
    }
    if (fam == Int64(ntcAFInet6) && alen >= 24) {
        let b = Array<Byte>(16, repeat: 0)
        var i: Int64 = 0
        while (i < 16) {
            b[i] = unsafe { (p + 8 + i).read() }
            i += 1
        }
        return UDPAddr(netip.AddrFrom16(b), port)
    }
    return ntcZeroAddr()
}

// ---------------------------------------------------------------------------
// 底层 socket 操作
// ---------------------------------------------------------------------------

public func NtcCreateSocket(ip: netip.Addr): (Int32, Option<Exception>) {
    let un = ip.Unmap()
    if (!un.IsValid()) {
        return (-1, Some(Exception("native tcp: invalid ip")))
    }
    let domain = if (un.Is4()) { ntcAFInet } else { ntcAFInet6 }
    let fd = unsafe { socket(domain, ntcSockStream | ntcSockNonBlock | ntcSockCloexec, 0) }
    if (fd < 0) {
        return (-1, Some(Exception("native tcp: socket failed errno=${ntcErrno()}")))
    }
    return (fd, None)
}

// 仅用于尚未注册 epoll 槽位的失败清理
public func NtcCloseRaw(fd: Int32): Unit {
    if (fd >= 0) {
        let _ = unsafe { close(fd) }
    }
}

func ntcCloseRegistered(fd: Int32, slot: EpollSlot): Unit {
    if (fd >= 0) {
        EpollReactor.shared.Unregister(fd, slot)
        let _ = unsafe { close(fd) }
    }
}

func ntcSetIntRaw(fd: Int32, level: Int32, opt: Int32, value: Int32): Int32 {
    let slab = DefaultRawSlabPool.Borrow()
    try {
        ntcWriteI32Le(slab.ptr, 0, value)
        return unsafe { setsockopt(fd, level, opt, slab.ptr, UInt32(4)) }
    } finally {
        DefaultRawSlabPool.Release(slab)
    }
}

public func NtcSetInt(fd: Int32, level: Int32, opt: Int32, value: Int32): Option<Exception> {
    let rc = ntcSetIntRaw(fd, level, opt, value)
    if (rc != 0) {
        return Some(Exception("native tcp: setsockopt(${level},${opt}) failed errno=${ntcErrno()}"))
    }
    return None
}

func ntcGetIntRaw(fd: Int32, level: Int32, opt: Int32): (Int32, Option<Exception>) {
    let slab = DefaultRawSlabPool.Borrow()
    try {
        ntcZero(slab.ptr, 0, 8)
        ntcWriteI32Le(slab.ptr, 4, 4)
        let rc = unsafe { getsockopt(fd, level, opt, slab.ptr, slab.ptr + 4) }
        let eno = ntcErrno()
        if (rc != 0) {
            return (0, Some(Exception("native tcp: getsockopt(${level},${opt}) failed errno=${eno}")))
        }
        return (ntcReadI32Le(slab.ptr, 0), None)
    } finally {
        DefaultRawSlabPool.Release(slab)
    }
}

public func NtcBindDevice(fd: Int32, name: String): Option<Exception> {
    if (name == "") {
        return None
    }
    let bytes = name.toArray()
    if (Int64(bytes.size) + 1 >= DefaultRawSlabPool.blockSize) {
        return Some(Exception("native tcp: interface name too long"))
    }
    let slab = DefaultRawSlabPool.Borrow()
    try {
        var i: Int64 = 0
        while (i < Int64(bytes.size)) {
            unsafe { (slab.ptr + i).write(bytes[i]) }
            i += 1
        }
        unsafe { (slab.ptr + Int64(bytes.size)).write(UInt8(0)) }
        let rc = unsafe { setsockopt(fd, ntcSolSocket, ntcSoBindtodevice, slab.ptr, UInt32(bytes.size + 1)) }
        if (rc != 0) {
            return Some(Exception("native tcp: bind to device ${name} failed errno=${ntcErrno()}"))
        }
        return None
    } finally {
        DefaultRawSlabPool.Release(slab)
    }
}

public func NtcBind(fd: Int32, ip: netip.Addr, port: UInt16): Option<Exception> {
    let slab = DefaultRawSlabPool.Borrow()
    try {
        let len = ntcEncodeSockaddr(slab.ptr, ip, port)
        if (len <= 0) {
            return Some(Exception("native tcp: cannot encode bind address ${ip.toString()}"))
        }
        let rc = unsafe { bind(fd, slab.ptr, UInt32(len)) }
        if (rc != 0) {
            return Some(Exception("native tcp: bind ${ip.toString()}:${port} failed errno=${ntcErrno()}"))
        }
        return None
    } finally {
        DefaultRawSlabPool.Release(slab)
    }
}

public func NtcListen(fd: Int32, backlog: Int32): Option<Exception> {
    let bl = if (backlog <= 0) { Int32(1024) } else { backlog }
    let rc = unsafe { listen(fd, bl) }
    if (rc != 0) {
        return Some(Exception("native tcp: listen failed errno=${ntcErrno()}"))
    }
    return None
}

func ntcIsConnected(fd: Int32): Bool {
    let slab = DefaultRawSlabPool.Borrow()
    try {
        ntcZero(slab.ptr, 0, 128)
        ntcWriteI32Le(slab.ptr, 128, 128)
        let rc = unsafe { getpeername(fd, slab.ptr, slab.ptr + 128) }
        return rc == 0
    } finally {
        DefaultRawSlabPool.Release(slab)
    }
}

// 连接并返回已注册的 epoll 槽位；失败时 regSlot 为 Some 表示 fd 已注册，
// 调用方需用 ntcCloseRegistered 清理，否则用 NtcCloseRaw。
public func NtcConnect(fd: Int32, ip: netip.Addr, port: UInt16,
    timeoutMs: Int64): (Option<EpollSlot>, Option<Exception>) {
    let slab = DefaultRawSlabPool.Borrow()
    try {
        let len = ntcEncodeSockaddr(slab.ptr, ip, port)
        if (len <= 0) {
            return (None, Some(Exception("native tcp: cannot encode connect address ${ip.toString()}")))
        }
        var deadlineAbs: Int64 = 0
        if (timeoutMs >= 0) {
            deadlineAbs = ntcNowMs() + timeoutMs
        }
        var rc: Int32 = -1
        var eno: Int32 = 0
        while (true) {
            rc = unsafe { connect(fd, slab.ptr, UInt32(len)) }
            eno = ntcErrno()
            if (rc == 0 || eno == ntcEISCONN || eno != ntcEINTR) {
                break
            }
        }
        if (rc == 0 || eno == ntcEISCONN) {
            let (slotOpt, rerr) = EpollReactor.shared.Register(fd)
            if (rerr.isSome()) {
                return (None, rerr)
            }
            return (slotOpt, None)
        }
        if (eno != ntcEINPROGRESS && eno != ntcEALREADY) {
            return (None, Some(Exception("native tcp: connect failed errno=${eno}")))
        }
        let (slotOpt, rerr) = EpollReactor.shared.Register(fd)
        if (rerr.isSome()) {
            return (None, rerr)
        }
        let slot = slotOpt.getOrThrow()
        while (true) {
            let gen = slot.WriteGen()
            if (ntcIsConnected(fd)) {
                return (Some(slot), None)
            }
            let (soerr, gerr) = ntcGetIntRaw(fd, ntcSolSocket, ntcSoError)
            if (gerr.isSome()) {
                return (Some(slot), gerr)
            }
            if (soerr != 0) {
                return (Some(slot), Some(Exception("native tcp: connect failed errno=${soerr}")))
            }
            let werr = EpollWaitChange(slot, gen, true, deadlineAbs)
            if (werr.isSome()) {
                return (Some(slot), werr)
            }
        }
        return (Some(slot), Some(Exception("native tcp: connect loop exited")))
    } finally {
        DefaultRawSlabPool.Release(slab)
    }
}

func ntcAddrFromFd(fd: Int32, peer: Bool): UDPAddr {
    let slab = DefaultRawSlabPool.Borrow()
    try {
        ntcZero(slab.ptr, 0, 64)
        ntcWriteI32Le(slab.ptr, 64, 64)
        let rc = if (peer) {
            unsafe { getpeername(fd, slab.ptr, slab.ptr + 64) }
        } else {
            unsafe { getsockname(fd, slab.ptr, slab.ptr + 64) }
        }
        if (rc != 0) {
            return ntcZeroAddr()
        }
        let alen = ntcReadU32Le(slab.ptr, 64)
        return ntcDecodeSockaddr(slab.ptr, alen)
    } finally {
        DefaultRawSlabPool.Release(slab)
    }
}

public func NtcLocalAddr(fd: Int32): UDPAddr {
    return ntcAddrFromFd(fd, false)
}

public func NtcRemoteAddr(fd: Int32): UDPAddr {
    return ntcAddrFromFd(fd, true)
}

public func NtcGetOriginalDst(fd: Int32): Option<String> {
    let slab = DefaultRawSlabPool.Borrow()
    try {
        ntcZero(slab.ptr, 0, 64)
        ntcWriteI32Le(slab.ptr, 64, 64)
        let rc = unsafe { getsockopt(fd, 0, 80, slab.ptr, slab.ptr + 64) }
        if (rc != 0) {
            return None
        }
        let alen = ntcReadU32Le(slab.ptr, 64)
        let addr = ntcDecodeSockaddr(slab.ptr, alen)
        return Some(JoinHostPort(addr.IP.toString(), addr.Port.toString()))
    } finally {
        DefaultRawSlabPool.Release(slab)
    }
}

public func NtcEnableTransparent(fd: Int32): Unit {
    let _ = ntcSetIntRaw(fd, NtcSolIp, NtcIpTransparent, 1)
    let _ = ntcSetIntRaw(fd, NtcSolIpv6, NtcIpv6Transparent, 1)
}

// ---------------------------------------------------------------------------
// NativeTcpConn <: Conn & WriteCloser
// ---------------------------------------------------------------------------

public class NativeTcpConn <: Conn & WriteCloser & SlabConn {
    private var fd: Int32
    private let slot: EpollSlot
    private let localAddr: UDPAddr
    private let remoteAddr: UDPAddr
    private let stateMu: Mutex = Mutex()
    private let readMu: Mutex = Mutex()
    private let writeMu: Mutex = Mutex()
    private var closed: Bool = false
    private var readDeadlineMs: Int64 = 0
    private var writeDeadlineMs: Int64 = 0

    public init(fd: Int32, slot: EpollSlot) {
        this.fd = fd
        this.slot = slot
        this.localAddr = NtcLocalAddr(fd)
        this.remoteAddr = NtcRemoteAddr(fd)
    }

    public func Fd(): Int32 {
        stateMu.lock()
        let v = fd
        stateMu.unlock()
        return v
    }

    private func readAt(ptr: CPointer<UInt8>, want: Int64): (Int64, Option<Exception>) {
        if (want <= 0) {
            return (0, None)
        }
        while (true) {
            stateMu.lock()
            if (closed || fd < 0) {
                stateMu.unlock()
                return (0, Some(ErrClosedException()))
            }
            let fdNow = fd
            let gen = slot.ReadGen()
            let dl = readDeadlineMs
            let rc = unsafe { recv(fdNow, ptr, UIntNative(want), 0) }
            let eno = if (rc < 0) { ntcErrno() } else { Int32(0) }
            stateMu.unlock()
            if (rc > 0) {
                return (Int64(rc), None)
            }
            if (rc == 0) {
                return (0, Some(EOFException()))
            }
            if (eno == ntcEINTR) {
                continue
            }
            if (eno == ntcEAGAIN) {
                let werr = EpollWaitChange(slot, gen, false, dl)
                if (werr.isSome()) {
                    return (0, werr)
                }
                continue
            }
            stateMu.lock()
            let wasClosed = closed
            stateMu.unlock()
            if (wasClosed || eno == ntcEBADF || eno == ntcENOTCONN) {
                return (0, Some(ErrClosedException()))
            }
            return (0, Some(Exception("native tcp: read failed errno=${eno}")))
        }
        return (0, None)
    }

    private func writeAll(ptr: CPointer<UInt8>, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        var sent: Int64 = 0
        while (sent < length) {
            stateMu.lock()
            if (closed || fd < 0) {
                stateMu.unlock()
                return (sent, Some(ErrClosedException()))
            }
            let fdNow = fd
            let gen = slot.WriteGen()
            let dl = writeDeadlineMs
            let rc = unsafe {
                send(fdNow, ptr + sent, UIntNative(length - sent), ntcMsgNosignal)
            }
            let eno = if (rc < 0) { ntcErrno() } else { Int32(0) }
            stateMu.unlock()
            if (rc > 0) {
                sent += Int64(rc)
                continue
            }
            if (rc == 0) {
                let werr = EpollWaitChange(slot, gen, true, dl)
                if (werr.isSome()) {
                    return (sent, werr)
                }
                continue
            }
            if (eno == ntcEINTR) {
                continue
            }
            if (eno == ntcEAGAIN) {
                let werr = EpollWaitChange(slot, gen, true, dl)
                if (werr.isSome()) {
                    return (sent, werr)
                }
                continue
            }
            stateMu.lock()
            let wasClosed = closed
            stateMu.unlock()
            if (wasClosed || eno == ntcEBADF || eno == ntcENOTCONN) {
                return (sent, Some(ErrClosedException()))
            }
            return (sent, Some(Exception("native tcp: write failed errno=${eno}")))
        }
        return (sent, None)
    }

    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        readMu.lock()
        try {
            return readAt(slab.ptr, slab.size)
        } finally {
            readMu.unlock()
        }
    }

    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        if (length < 0 || length > slab.size) {
            return Some(Exception("native tcp: invalid slab write length ${length}"))
        }
        writeMu.lock()
        try {
            let (n, err) = writeAll(slab.ptr, length)
            if (err.isSome()) {
                return err
            }
            if (n != length) {
                return Some(Exception("native tcp: short slab write ${n}/${length}"))
            }
            return None
        } finally {
            writeMu.unlock()
        }
    }

    // 堆外直读：把至多 maxLen 字节收进 ptr 指向的堆外缓冲区。
    // ptr 必须是调用方持有、且在返回前不被 GC 移动/释放的堆外地址
    // （本仓唯一来源是 RawSlab.ptr，见 pool/slab.cj）。
    // 返回实际读取字节数；EOF 以 Some(EOFException) 表达，与 Read 一致。
    public func ReadRaw(ptr: CPointer<UInt8>, maxLen: Int64): (Int64, Option<Exception>) {
        if (maxLen <= 0) {
            return (0, Some(Exception("native tcp: invalid raw read length ${maxLen}")))
        }
        readMu.lock()
        try {
            return readAt(ptr, maxLen)
        } finally {
            readMu.unlock()
        }
    }

    // 堆外直写：把 len 字节全部发出（内部按 EAGAIN 挂 epoll 续传），
    // 只在整段完成或出错时返回，短写视为错误。
    public func WriteRaw(ptr: CPointer<UInt8>, len: Int64): Option<Exception> {
        if (len < 0) {
            return Some(Exception("native tcp: invalid raw write length ${len}"))
        }
        writeMu.lock()
        try {
            let (n, err) = writeAll(ptr, len)
            if (err.isSome()) {
                return err
            }
            if (n != len) {
                return Some(Exception("native tcp: short raw write ${n}/${len}"))
            }
            return None
        } finally {
            writeMu.unlock()
        }
    }

    // splice 零拷贝搬运：本 conn -> 堆外管道 -> dst，字节全程不进用户态内存，
    // 也不产生托管对象。等待仍然复用本文件已验证的 epoll 协议（读侧等 src 可读、
    // 排空侧等 dst 可写），绝不在 OS 线程上阻塞、绝不 sleep 轮询。
    //
    // 返回 (字节数, 错误, handled)。handled == false 表示前提不成立且**一个字节
    // 都没动**（池已满、splice 不被支持等），调用方必须原样回退堆外 slab 路径。
    public func SpliceInto(dst: NativeTcpConn): (Int64, Option<Exception>, Bool) {
        // splice 没有 MSG_NOSIGNAL：对端已关时内核投 SIGPIPE，而本进程对 SIGPIPE
        // 是默认动作（终止进程）。这一步是硬前提，失败就不启用 splice。
        if (!SpliceIgnoreSigpipe()) {
            return (0, None, false)
        }
        let pOpt = SplicePipes.Take()
        if (pOpt.isNone()) {
            return (0, None, false)
        }
        let p = pOpt.getOrThrow()
        var total: Int64 = 0
        var touched = false
        var eof = false
        var retErr: Option<Exception> = None
        try {
            while (true) {
                // 1) 先把管内残留整段压给 dst：只要 inPipe > 0 就不许留着回池
                var stop = false
                while (p.inPipe > 0) {
                    dst.stateMu.lock()
                    if (dst.closed || dst.fd < 0) {
                        dst.stateMu.unlock()
                        p.dirty = true
                        retErr = Some(ErrClosedException())
                        stop = true
                        break
                    }
                    let dfd = dst.fd
                    let dgen = dst.slot.WriteGen()
                    let ddl = dst.writeDeadlineMs
                    let m = unsafe {
                        splice(p.r, CPointer<Int64>(), dfd, CPointer<Int64>(),
                            UIntNative(p.inPipe), spFlagMove | spFlagNonblock)
                    }
                    let me = if (m < 0) { ntcErrno() } else { Int32(0) }
                    dst.stateMu.unlock()
                    if (m > 0) {
                        p.inPipe -= Int64(m)
                        total += Int64(m)
                        continue
                    }
                    if (me == ntcEINTR) {
                        continue
                    }
                    if (me == ntcEAGAIN) {
                        let werr = EpollWaitChange(dst.slot, dgen, true, ddl)
                        if (werr.isSome()) {
                            retErr = werr
                            stop = true
                            break
                        }
                        continue
                    }
                    p.dirty = true
                    if (me == ntcEBADF || me == ntcENOTCONN) {
                        retErr = Some(ErrClosedException())
                    } else {
                        retErr = Some(Exception("native tcp: splice drain failed errno=${me}"))
                    }
                    stop = true
                }
                if (stop || eof) {
                    break
                }
                // 2) 从 src 灌一批进管道（与 readAt 同序：gen 与 syscall 同处锁内）
                stateMu.lock()
                if (closed || fd < 0) {
                    stateMu.unlock()
                    p.dirty = true
                    retErr = Some(ErrClosedException())
                    break
                }
                let sfd = fd
                let sgen = slot.ReadGen()
                let sdl = readDeadlineMs
                let n = unsafe {
                    splice(sfd, CPointer<Int64>(), p.w, CPointer<Int64>(),
                        UIntNative(spChunk), spFlagMove | spFlagNonblock)
                }
                let ne = if (n < 0) { ntcErrno() } else { Int32(0) }
                stateMu.unlock()
                if (n > 0) {
                    p.inPipe += Int64(n)
                    touched = true
                    continue
                }
                if (n == 0) {
                    // 对端 FIN：数据面到此为止，管内存量由下一轮步骤 1 排空
                    eof = true
                    continue
                }
                if (ne == ntcEINTR) {
                    continue
                }
                if (ne == ntcEAGAIN) {
                    if (p.inPipe > 0) {
                        // 管道满：先排空再灌，避免在"等可读"上空转
                        continue
                    }
                    let werr = EpollWaitChange(slot, sgen, false, sdl)
                    if (werr.isSome()) {
                        retErr = werr
                        break
                    }
                    continue
                }
                p.dirty = true
                if (ne == ntcEBADF || ne == ntcENOTCONN) {
                    retErr = Some(ErrClosedException())
                } else {
                    retErr = Some(Exception("native tcp: splice feed failed errno=${ne}"))
                }
                break
            }
            // 干净收尾：eof 时管内已排空，半关闭交给上层 Relay 的 closeWrite，
            // 这里只报告结果，不碰任何一侧的 fd。
            if (retErr.isNone()) {
                return (total, None, true)
            }
            if (!touched && p.inPipe == 0) {
                // 一字节未动 ⇒ 可以安全回退，且不算错误
                return (0, None, false)
            }
            return (total, retErr, true)
        } finally {
            SplicePipes.Put(p)
        }
    }

    public func NativePeer(): Option<NativeTcpConn> {
        return Some(this)
    }

    // 原生层没有壳内预读，恒 0；接口统一提问，准入判断就不用区分层数。
    public func PendingSlab(slab: RawSlab): (Int64, Option<Exception>) {
        let _ = slab
        return (0, None)
    }

    public func OnSpliced(n: Int64, asRead: Bool): Unit {
        let _ = n
        let _ = asRead
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        if (offset < 0 || length < 0 || offset + length > buffer.size) {
            return (0, Some(Exception("native tcp: read range out of bounds")))
        }
        readMu.lock()
        try {
            let slab = RelaySlabPool.Borrow()
            try {
                let want = if (length > slab.size) { slab.size } else { length }
                let (n, err) = readAt(slab.ptr, want)
                if (n > 0) {
                    CopyRawToArray(slab.ptr, buffer, offset, n)
                }
                return (n, err)
            } finally {
                RelaySlabPool.Release(slab)
            }
        } finally {
            readMu.unlock()
        }
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        if (offset < 0 || length < 0 || offset + length > buffer.size) {
            return (0, Some(Exception("native tcp: write range out of bounds")))
        }
        writeMu.lock()
        try {
            let slab = RelaySlabPool.Borrow()
            try {
                var written: Int64 = 0
                while (written < length) {
                    let chunk = ntcMin64(length - written, slab.size)
                    CopyArrayToRaw(buffer, offset + written, slab.ptr, chunk)
                    let (n, err) = writeAll(slab.ptr, chunk)
                    written += n
                    if (err.isSome()) {
                        return (written, err)
                    }
                    if (n <= 0) {
                        return (written, Some(Exception("native tcp: write made no progress")))
                    }
                }
                return (written, None)
            } finally {
                RelaySlabPool.Release(slab)
            }
        } finally {
            writeMu.unlock()
        }
    }

    public func CloseWrite(): Unit {
        stateMu.lock()
        if (!closed && fd >= 0) {
            let _ = unsafe { shutdown(fd, 1) }
        }
        stateMu.unlock()
    }

    public func Close(): Unit {
        var f: Int32 = -1
        stateMu.lock()
        try {
            if (closed) {
                return
            }
            closed = true
            f = fd
            fd = -1
        } finally {
            stateMu.unlock()
        }
        if (f >= 0) {
            ntcCloseRegistered(f, slot)
        }
    }

    public func LocalAddr(): Addr {
        return localAddr
    }

    public func RemoteAddr(): Addr {
        return remoteAddr
    }

    public func SetDeadline(t: Int64): Unit {
        stateMu.lock()
        readDeadlineMs = t
        writeDeadlineMs = t
        stateMu.unlock()
        slot.WakeAll()
    }

    public func SetReadDeadline(t: Int64): Unit {
        stateMu.lock()
        readDeadlineMs = t
        stateMu.unlock()
        slot.WakeAll()
    }

    public func SetWriteDeadline(t: Int64): Unit {
        stateMu.lock()
        writeDeadlineMs = t
        stateMu.unlock()
        slot.WakeAll()
    }
}

// ---------------------------------------------------------------------------
// NativeTcpListener <: Listener
// ---------------------------------------------------------------------------

public class NativeTcpListener <: Listener {
    private var fd: Int32
    private let slot: EpollSlot
    private let localAddr: UDPAddr
    private let stateMu: Mutex = Mutex()
    private let acceptMu: Mutex = Mutex()
    private var closed: Bool = false

    public init(fd: Int32, slot: EpollSlot) {
        this.fd = fd
        this.slot = slot
        this.localAddr = NtcLocalAddr(fd)
    }

    public func Accept(): Conn {
        acceptMu.lock()
        try {
            let slab = DefaultRawSlabPool.Borrow()
            try {
                while (true) {
                    stateMu.lock()
                    if (closed || fd < 0) {
                        stateMu.unlock()
                        throw ErrClosedException()
                    }
                    let fdNow = fd
                    let gen = slot.ReadGen()
                    ntcZero(slab.ptr, 0, 128)
                    ntcWriteI32Le(slab.ptr, 128, 128)
                    let newFd = unsafe {
                        accept4(fdNow, slab.ptr, slab.ptr + 128,
                            ntcSockNonBlock | ntcSockCloexec)
                    }
                    let eno = if (newFd < 0) { ntcErrno() } else { Int32(0) }
                    stateMu.unlock()
                    if (newFd >= 0) {
                        let (nslotOpt, rerr) = EpollReactor.shared.Register(newFd)
                        if (rerr.isSome()) {
                            let _ = unsafe { close(newFd) }
                            throw rerr.getOrThrow()
                        }
                        let nslot = nslotOpt.getOrThrow()
                        let _ = ntcSetIntRaw(newFd, ntcIpprotoTcp, ntcTcpNodelay, 1)
                        return NativeTcpConn(newFd, nslot)
                    }
                    if (eno == ntcEINTR) {
                        continue
                    }
                    if (eno != ntcEAGAIN) {
                        stateMu.lock()
                        let wasClosed = closed
                        stateMu.unlock()
                        if (wasClosed || eno == ntcEBADF) {
                            throw ErrClosedException()
                        }
                        throw Exception("native tcp: accept failed errno=${eno}")
                    }
                    let werr = EpollWaitChange(slot, gen, false, 0)
                    if (let Some(e) <- werr) {
                        throw e
                    }
                }
            } finally {
                DefaultRawSlabPool.Release(slab)
            }
        } finally {
            acceptMu.unlock()
        }
        throw ErrClosedException()
    }

    public func Addr(): AddrT {
        return localAddr
    }

    public func Close(): Unit {
        var f: Int32 = -1
        stateMu.lock()
        try {
            if (closed) {
                return
            }
            closed = true
            f = fd
            fd = -1
        } finally {
            stateMu.unlock()
        }
        if (f >= 0) {
            ntcCloseRegistered(f, slot)
        }
    }
}

// ---------------------------------------------------------------------------
// 高层入口（dialer 用）
// ---------------------------------------------------------------------------

public class NativeTcp {
    public static func Dial(ip: netip.Addr, port: UInt16, timeoutMs: Int64,
        ifaceName: String, mark: Int32): (Option<NativeTcpConn>, Option<Exception>) {
        let (fdRes, serr) = NtcCreateSocket(ip)
        if (serr.isSome()) {
            return (None, serr)
        }
        let fd = fdRes
        // keepalive 15s/15s/9（对照 Go net.Dialer / mihomo）
        let o1 = NtcSetInt(fd, ntcSolSocket, ntcSoKeepalive, 1)
        if (o1.isSome()) {
            NtcCloseRaw(fd)
            return (None, o1)
        }
        let o2 = NtcSetInt(fd, ntcIpprotoTcp, ntcTcpKeepidle, 15)
        if (o2.isSome()) {
            NtcCloseRaw(fd)
            return (None, o2)
        }
        let o3 = NtcSetInt(fd, ntcIpprotoTcp, ntcTcpKeepintvl, 15)
        if (o3.isSome()) {
            NtcCloseRaw(fd)
            return (None, o3)
        }
        let o4 = NtcSetInt(fd, ntcIpprotoTcp, ntcTcpKeepcnt, 9)
        if (o4.isSome()) {
            NtcCloseRaw(fd)
            return (None, o4)
        }
        let o5 = NtcSetInt(fd, ntcIpprotoTcp, ntcTcpNodelay, 1)
        if (o5.isSome()) {
            NtcCloseRaw(fd)
            return (None, o5)
        }
        if (ifaceName != "") {
            let berr = NtcBindDevice(fd, ifaceName)
            if (berr.isSome()) {
                NtcCloseRaw(fd)
                return (None, berr)
            }
        }
        if (mark != 0) {
            let merr = NtcSetInt(fd, ntcSolSocket, ntcSoMark, mark)
            if (merr.isSome()) {
                NtcCloseRaw(fd)
                return (None, merr)
            }
        }
        let (slotOpt, cerr) = NtcConnect(fd, ip, port, timeoutMs)
        if (cerr.isSome()) {
            match (slotOpt) {
                case Some(s) => ntcCloseRegistered(fd, s)
                case None => NtcCloseRaw(fd)
            }
            return (None, cerr)
        }
        let slot = slotOpt.getOrThrow()
        return (Some(NativeTcpConn(fd, slot)), None)
    }

    public static func Listen(ip: netip.Addr, port: UInt16, reuseAddr: Bool,
        ifaceName: String, mark: Int32, backlog: Int32): (Option<NativeTcpListener>, Option<Exception>) {
        let (fdRes, serr) = NtcCreateSocket(ip)
        if (serr.isSome()) {
            return (None, serr)
        }
        let fd = fdRes
        let _ = reuseAddr
        let rerr = NtcSetInt(fd, ntcSolSocket, ntcSoReuseaddr, 1)
        if (rerr.isSome()) {
            NtcCloseRaw(fd)
            return (None, rerr)
        }
        if (ifaceName != "") {
            let berr = NtcBindDevice(fd, ifaceName)
            if (berr.isSome()) {
                NtcCloseRaw(fd)
                return (None, berr)
            }
        }
        if (mark != 0) {
            let merr = NtcSetInt(fd, ntcSolSocket, ntcSoMark, mark)
            if (merr.isSome()) {
                NtcCloseRaw(fd)
                return (None, merr)
            }
        }
        let berr = NtcBind(fd, ip, port)
        if (berr.isSome()) {
            NtcCloseRaw(fd)
            return (None, berr)
        }
        let lerr = NtcListen(fd, backlog)
        if (lerr.isSome()) {
            NtcCloseRaw(fd)
            return (None, lerr)
        }
        let (slotOpt, regErr) = EpollReactor.shared.Register(fd)
        if (regErr.isSome()) {
            NtcCloseRaw(fd)
            return (None, regErr)
        }
        return (Some(NativeTcpListener(fd, slotOpt.getOrThrow())), None)
    }
}

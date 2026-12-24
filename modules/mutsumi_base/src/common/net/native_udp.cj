package mutsumi_base.common.net

// 原生非阻塞 POSIX UDP（通用数据面：socks/direct/shadowsocks 等 UDP 转发）：
//   - socket 带 SOCK_NONBLOCK|SOCK_CLOEXEC，sendto/recvfrom 永不阻塞 OS 工作线程；
//   - 复用 epoll_reactor.cj（EPOLLET + gen + Condition）等待读写就绪；
//   - 暂存/地址结构全部走堆外 Slab，托管数组只做 CopyArrayToRaw/CopyRawToArray；
//   - 关闭先 EPOLL_CTL_DEL、置 closed，活跃 syscall 归零后再 close(fd)；
//   - 读写各自带绝对 Unix 毫秒 deadline（0 表示无限等待）。

import std.sync.Mutex

import mutsumi_base.common.netip
import mutsumi_base.common.pool.{TinySlabPool, SmallSlabPool, LargeSlabPool,
    SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

@C
foreign func sendto(fd: Int32, buf: CPointer<UInt8>, len: UIntNative, flags: Int32,
    addr: CPointer<UInt8>, alen: UInt32): IntNative

@C
foreign func recvfrom(fd: Int32, buf: CPointer<UInt8>, len: UIntNative, flags: Int32,
    addr: CPointer<UInt8>, alen: CPointer<UInt8>): IntNative

let nudSockDgram: Int32 = 2
let nudAddrOff: Int64 = 65536
let nudLenOff: Int64 = 65600

private func nudZeroAddr(): UDPAddr {
    return UDPAddr(netip.IPv4Unspecified(), UInt16(0))
}

public class NativeUdp <: Conn & PacketConn {
    private var fd: Int32
    private let slot: EpollSlot
    private let stateMu: Mutex = Mutex()
    private let readMu: Mutex = Mutex()
    private var closed: Bool = false
    private var activeIo: Int64 = 0
    private var readDeadlineMs: Int64 = 0
    private var writeDeadlineMs: Int64 = 0
    private var localAddr: UDPAddr
    private var remoteAddr: UDPAddr

    private init(fd: Int32, slot: EpollSlot) {
        this.fd = fd
        this.slot = slot
        this.localAddr = ntcAddrFromFd(fd, false)
        this.remoteAddr = nudZeroAddr()
    }

    public static func Bind(ip: netip.Addr, port: UInt16, reuseAddr: Bool,
        mark: Int32): (Option<NativeUdp>, Option<Exception>) {
        let un = ip.Unmap()
        if (!un.IsValid()) {
            return (None, Some(Exception("native udp: invalid bind ip")))
        }
        let domain = if (un.Is4()) { ntcAFInet } else { ntcAFInet6 }
        let fd = unsafe { socket(domain, nudSockDgram | ntcSockNonBlock | ntcSockCloexec, 0) }
        if (fd < 0) {
            return (None, Some(Exception("native udp: socket failed errno=${ntcErrno()}")))
        }
        if (reuseAddr) {
            if (let Some(e) <- NtcSetInt(fd, ntcSolSocket, ntcSoReuseaddr, 1)) {
                let _ = unsafe { close(fd) }
                return (None, Some(e))
            }
        }
        if (mark != 0) {
            if (let Some(e) <- NtcSetInt(fd, ntcSolSocket, ntcSoMark, mark)) {
                let _ = unsafe { close(fd) }
                return (None, Some(e))
            }
        }
        let tmp = TinySlabPool.Borrow()
        var failMsg = ""
        try {
            let len = ntcEncodeSockaddr(tmp.ptr, un, port)
            if (len <= 0) {
                failMsg = "native udp: cannot encode bind address ${un.toString()}"
            } else {
                let rc = unsafe { bind(fd, tmp.ptr, UInt32(len)) }
                if (rc != 0) {
                    failMsg = "native udp: bind ${un.toString()}:${port} failed errno=${ntcErrno()}"
                }
            }
        } finally {
            TinySlabPool.Release(tmp)
        }
        if (failMsg != "") {
            let _ = unsafe { close(fd) }
            return (None, Some(Exception(failMsg)))
        }
        let (slotOpt, rerr) = EpollReactor.shared.Register(fd)
        if (slotOpt.isNone()) {
            let _ = unsafe { close(fd) }
            return (None, rerr)
        }
        return (Some(NativeUdp(fd, slotOpt.getOrThrow())), None)
    }

    public func Connect(ip: netip.Addr, port: UInt16): Option<Exception> {
        let un = ip.Unmap()
        if (!un.IsValid()) {
            return Some(Exception("native udp: invalid connect ip"))
        }
        let tmp = TinySlabPool.Borrow()
        try {
            let len = ntcEncodeSockaddr(tmp.ptr, un, port)
            if (len <= 0) {
                return Some(Exception("native udp: cannot encode connect address ${un.toString()}"))
            }
            let (fdNow, ok) = beginIo()
            if (!ok) {
                return Some(ErrClosedException())
            }
            let rc = unsafe { connect(fdNow, tmp.ptr, UInt32(len)) }
            let eno = if (rc != 0) { ntcErrno() } else { Int32(0) }
            var outErr: Option<Exception> = None
            if (rc != 0) {
                outErr = Some(Exception("native udp: connect failed errno=${eno}"))
            } else {
                let ra = ntcAddrFromFd(fdNow, true)
                stateMu.lock()
                remoteAddr = ra
                stateMu.unlock()
            }
            endIo()
            return outErr
        } finally {
            TinySlabPool.Release(tmp)
        }
    }

    private func finishCloseLocked(): Unit {
        if (fd >= 0) {
            let _ = unsafe { close(fd) }
            fd = -1
        }
    }

    public func Close(): Unit {
        stateMu.lock()
        try {
            if (closed) {
                return
            }
            let curFd = fd
            EpollReactor.shared.Unregister(curFd, slot)
            closed = true
            if (activeIo == 0) {
                finishCloseLocked()
            }
        } finally {
            stateMu.unlock()
        }
    }

    private func beginIo(): (Int32, Bool) {
        stateMu.lock()
        try {
            if (closed || fd < 0) {
                return (-1, false)
            }
            activeIo += 1
            return (fd, true)
        } finally {
            stateMu.unlock()
        }
    }

    private func endIo(): Unit {
        stateMu.lock()
        try {
            activeIo -= 1
            if (closed && activeIo == 0) {
                finishCloseLocked()
            }
        } finally {
            stateMu.unlock()
        }
    }

    private func getReadDeadline(): Int64 {
        stateMu.lock()
        let v = readDeadlineMs
        stateMu.unlock()
        return v
    }

    private func getWriteDeadline(): Int64 {
        stateMu.lock()
        let v = writeDeadlineMs
        stateMu.unlock()
        return v
    }

    private func isClosedNow(): Bool {
        stateMu.lock()
        let v = closed
        stateMu.unlock()
        return v
    }

    private func recvAt(dataPtr: CPointer<UInt8>, cap: Int64, addrPtr: CPointer<UInt8>,
        alenPtr: CPointer<UInt8>, deadlineMs: Int64): (Int64, UDPAddr, Option<Exception>) {
        while (true) {
            let (fdNow, ok) = beginIo()
            if (!ok) {
                return (0, nudZeroAddr(), Some(ErrClosedException()))
            }
            let gen = slot.ReadGen()
            ntcWriteI32Le(alenPtr, 0, 128)
            let rc = unsafe {
                recvfrom(fdNow, dataPtr, UIntNative(cap), 0, addrPtr, alenPtr)
            }
            let eno = if (rc < 0) { ntcErrno() } else { Int32(0) }
            endIo()
            if (rc >= 0) {
                let alen = ntcReadU32Le(alenPtr, 0)
                return (Int64(rc), ntcDecodeSockaddr(addrPtr, alen), None)
            }
            if (eno == ntcEINTR) {
                continue
            }
            if (eno == ntcEAGAIN) {
                let werr = EpollWaitChange(slot, gen, false, deadlineMs)
                if (werr.isSome()) {
                    return (0, nudZeroAddr(), werr)
                }
                continue
            }
            if (isClosedNow() || eno == ntcEBADF) {
                return (0, nudZeroAddr(), Some(ErrClosedException()))
            }
            return (0, nudZeroAddr(), Some(Exception("native udp: recv failed errno=${eno}")))
        }
        return (0, nudZeroAddr(), Some(Exception("native udp: recv loop exited")))
    }

    private func sendLoop(dataPtr: CPointer<UInt8>, length: Int64, useAddr: Bool,
        addrPtr: CPointer<UInt8>, alen: UInt32, deadlineMs: Int64): Option<Exception> {
        while (true) {
            let (fdNow, ok) = beginIo()
            if (!ok) {
                return Some(ErrClosedException())
            }
            let gen = slot.WriteGen()
            let rc = if (useAddr) {
                unsafe {
                    sendto(fdNow, dataPtr, UIntNative(length), 0, addrPtr, alen)
                }
            } else {
                unsafe {
                    send(fdNow, dataPtr, UIntNative(length), 0)
                }
            }
            let eno = if (rc < 0) { ntcErrno() } else { Int32(0) }
            endIo()
            if (rc >= 0) {
                return None
            }
            if (eno == ntcEINTR) {
                continue
            }
            if (eno == ntcEAGAIN) {
                let werr = EpollWaitChange(slot, gen, true, deadlineMs)
                if (werr.isSome()) {
                    return werr
                }
                continue
            }
            if (isClosedNow() || eno == ntcEBADF) {
                return Some(ErrClosedException())
            }
            return Some(Exception("native udp: send failed errno=${eno}"))
        }
        return Some(Exception("native udp: send loop exited"))
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        if (offset < 0 || length < 0 || offset + length > buffer.size) {
            return (0, Some(Exception("native udp: read range out of bounds")))
        }
        readMu.lock()
        try {
            let slab = LargeSlabPool.Borrow()
            try {
                let cap = if (length > 65535) { 65535 } else { length }
                let addrPtr = unsafe { slab.ptr + nudAddrOff }
                let alenPtr = unsafe { slab.ptr + nudLenOff }
                let (n, _, err) = recvAt(slab.ptr, cap, addrPtr, alenPtr, getReadDeadline())
                if (n > 0) {
                    CopyRawToArray(slab.ptr, buffer, offset, n)
                }
                return (n, err)
            } finally {
                LargeSlabPool.Release(slab)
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
            return (0, Some(Exception("native udp: write range out of bounds")))
        }
        if (length > LargeSlabSize) {
            return (0, Some(Exception("native udp: datagram too large ${length}")))
        }
        let small = length <= SmallSlabSize
        let slab = if (small) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            CopyArrayToRaw(buffer, offset, slab.ptr, length)
            let err = sendLoop(slab.ptr, length, false, slab.ptr, 0, getWriteDeadline())
            if (err.isSome()) {
                return (0, err)
            }
            return (length, None)
        } finally {
            if (small) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
        }
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Addr, Option<Exception>) {
        if (length == 0) {
            return (0, nudZeroAddr(), None)
        }
        if (offset < 0 || length < 0 || offset + length > buffer.size) {
            return (0, nudZeroAddr(), Some(Exception("native udp: readfrom range out of bounds")))
        }
        readMu.lock()
        try {
            let slab = LargeSlabPool.Borrow()
            try {
                let cap = if (length > 65535) { 65535 } else { length }
                let addrPtr = unsafe { slab.ptr + nudAddrOff }
                let alenPtr = unsafe { slab.ptr + nudLenOff }
                let (n, from, err) = recvAt(slab.ptr, cap, addrPtr, alenPtr, getReadDeadline())
                if (n > 0) {
                    CopyRawToArray(slab.ptr, buffer, offset, n)
                }
                return (n, from, err)
            } finally {
                LargeSlabPool.Release(slab)
            }
        } finally {
            readMu.unlock()
        }
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: Addr): (Int64, Option<Exception>) {
        if (offset < 0 || length < 0 || offset + length > buffer.size) {
            return (0, Some(Exception("native udp: writeto range out of bounds")))
        }
        if (length > LargeSlabSize) {
            return (0, Some(Exception("native udp: datagram too large ${length}")))
        }
        let target = match (addr) {
            case ua: UDPAddr => ua
            case _ => return (0, Some(UnsupportedException("net: unsupported address type ${addr.toString()}")))
        }
        let small = length <= SmallSlabSize
        let slab = if (small) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        let tmp = TinySlabPool.Borrow()
        try {
            let alenI = ntcEncodeSockaddr(tmp.ptr, target.IP, target.Port)
            if (alenI <= 0) {
                return (0, Some(Exception("native udp: cannot encode target ${target.toString()}")))
            }
            if (length > 0) {
                CopyArrayToRaw(buffer, offset, slab.ptr, length)
            }
            let err = sendLoop(slab.ptr, length, true, tmp.ptr, UInt32(alenI), getWriteDeadline())
            if (err.isSome()) {
                return (0, err)
            }
            return (length, None)
        } finally {
            TinySlabPool.Release(tmp)
            if (small) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
        }
    }

    public func LocalAddr(): Addr {
        stateMu.lock()
        let a = localAddr
        stateMu.unlock()
        return a
    }

    public func RemoteAddr(): Addr {
        stateMu.lock()
        let a = remoteAddr
        stateMu.unlock()
        return a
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

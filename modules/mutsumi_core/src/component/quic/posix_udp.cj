package mutsumi_core.component.quic

// POSIX 非阻塞 UDP（Linux 与 OHOS musl 共用原语）：
//   - socket 直接带 SOCK_NONBLOCK|SOCK_CLOEXEC，recvfrom/sendto 永不阻塞 OS 线程；
//   - 复用 epoll_reactor.cj（EPOLLET + gen + Condition），无 poll/pipe/sleep 轮询；
//   - 关闭顺序：EPOLL_CTL_DEL → closed → 两方向 gen 递增 + notifyAll → close(fd)；
//   - 地址结构、长度槽与收发缓冲全部走堆外 Slab（Tiny/Small/Large 分片池），
//     托管数组接口只做 CopyArrayToRaw/CopyRawToArray 宽拷贝，零 acquireArrayRawData；
//   - PATH 另提供 CPointer<UInt8> 直通接口，供 QUIC 层堆外缓冲直接收发。

import std.net.{IPAddress, IPSocketAddress}
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.net.{EpollReactor, EpollSlot, EpollWaitChange}
import mutsumi_base.common.pool.{RawSlab, TinySlabPool, SmallSlabPool, LargeSlabPool,
    SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

@C
foreign func socket(domain: Int32, kind: Int32, protocol: Int32): Int32

@C
foreign func bind(fd: Int32, addr: CPointer<UInt8>, len: UInt32): Int32

@C
foreign func sendto(fd: Int32, buf: CPointer<UInt8>, len: UIntNative, flags: Int32,
    addr: CPointer<UInt8>, alen: UInt32): IntNative

@C
foreign func recvfrom(fd: Int32, buf: CPointer<UInt8>, len: UIntNative, flags: Int32,
    addr: CPointer<UInt8>, alen: CPointer<UInt32>): IntNative

@C
foreign func setsockopt(fd: Int32, level: Int32, opt: Int32, val: CPointer<UInt8>,
    len: UInt32): Int32

@C
foreign func getsockname(fd: Int32, addr: CPointer<UInt8>, len: CPointer<UInt32>): Int32

@C
foreign func close(fd: Int32): Int32

@C
foreign func inet_pton(af: Int32, src: CString, dst: CPointer<UInt8>): Int32

@C
foreign func inet_ntop(af: Int32, src: CPointer<UInt8>, dst: CPointer<UInt8>,
    size: UInt32): CPointer<UInt8>

@C
foreign func __errno_location(): CPointer<Int32>

let afInet: Int32 = 2
let afInet6: Int32 = 10
let sockDgram: Int32 = 2
let sockNonBlock: Int32 = 0x800
let sockCloexec: Int32 = 0x80000
let solSocket: Int32 = 1
let soRcvbuf: Int32 = 8
let soSndbuf: Int32 = 7
let msgDontWait: Int32 = 0x40
let udpEINTR: Int32 = 4
let udpEAGAIN: Int32 = 11

// rxScratch 布局（1024B）
let rxAddrOff: Int64 = 0
let rxLenOff: Int64 = 32
let rxTextOff: Int64 = 64
let rxLastFromOff: Int64 = 160
// txScratch 布局（1024B）
let txAddrOff: Int64 = 128
let txOptOff: Int64 = 192

func udpNowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func udpErrno(): Int32 {
    return unsafe { __errno_location().read() }
}

func zeroRaw(p: CPointer<UInt8>, n: Int64): Unit {
    var i: Int64 = 0
    while (i < n) {
        unsafe { (p + i).write(UInt8(0)) }
        i += 1
    }
}

func writeI32Raw(p: CPointer<UInt8>, v: Int32): Unit {
    let u = Int64(v)
    unsafe {
        (p + 0).write(UInt8(u & 0xff))
        (p + 1).write(UInt8((u >> 8) & 0xff))
        (p + 2).write(UInt8((u >> 16) & 0xff))
        (p + 3).write(UInt8((u >> 24) & 0xff))
    }
}

func encodeSockaddrRaw(host: String, port: Int64, out: CPointer<UInt8>): UInt32 {
    let isV6 = host.contains(":")
    let af = if (isV6) { afInet6 } else { afInet }
    zeroRaw(out, 28)
    unsafe {
        (out + 0).write(UInt8(af & 0xff))
        (out + 1).write(UInt8((af >> 8) & 0xff))
        (out + 2).write(UInt8((port >> 8) & 0xff))
        (out + 3).write(UInt8(port & 0xff))
    }
    let off: Int64 = if (isV6) { 8 } else { 4 }
    let cs = unsafe { LibC.mallocCString(host) }
    let rc = unsafe { inet_pton(af, cs, out + off) }
    unsafe { free(cs) }
    if (rc != 1) {
        return 0
    }
    return if (isV6) { UInt32(28) } else { UInt32(16) }
}

public class PosixUdp {
    private var fd: Int32 = -1
    private var closed: Bool = false
    private var activeReaders: Int64 = 0
    private var boundPort: UInt16 = 0
    private let slot: EpollSlot
    private let stateLock: Mutex = Mutex()
    private let rxLock: Mutex = Mutex()
    private let txScratch: RawSlab
    private let rxScratch: RawSlab
    private var released: Bool = false
    // stateLock 下复用：最近一次发送目标
    private var lastTargetHost: String = ""
    private var lastTargetPort: Int64 = -1
    private var lastTargetAlen: UInt32 = 0
    private var lastTargetReady: Bool = false
    // rxLock 下复用：最近一次来源地址缓存
    private var lastFromAddr: Option<IPSocketAddress> = None
    private var lastFromLen: UInt32 = 0

    private init(fd: Int32, slot: EpollSlot) {
        this.fd = fd
        this.slot = slot
        this.txScratch = TinySlabPool.Borrow()
        this.rxScratch = TinySlabPool.Borrow()
    }

    public static func Bind(bindAddr: IPSocketAddress): (Option<PosixUdp>, Option<Exception>) {
        let host = bindAddr.address.toString()
        let port = Int64(bindAddr.port)
        let isV6 = host.contains(":")
        let domain = if (isV6) { afInet6 } else { afInet }
        let fd = unsafe { socket(domain, sockDgram | sockNonBlock | sockCloexec, 0) }
        if (fd < 0) {
            return (None, Some(Exception("posix udp: socket failed errno=${udpErrno()}")))
        }
        let tmp = TinySlabPool.Borrow()
        var localPort: UInt16 = UInt16(port & 0xffff)
        var failMsg = ""
        try {
            let opt = unsafe { tmp.ptr + txOptOff }
            writeI32Raw(opt, Int32(4 * 1024 * 1024))
            let _ = unsafe { setsockopt(fd, solSocket, soRcvbuf, opt, 4) }
            let _ = unsafe { setsockopt(fd, solSocket, soSndbuf, opt, 4) }
            let alen = encodeSockaddrRaw(host, port, tmp.ptr)
            if (alen == 0) {
                failMsg = "posix udp: bad bind address ${host}"
            } else if (unsafe { bind(fd, tmp.ptr, alen) } != 0) {
                failMsg = "posix udp: bind ${host}:${port} failed errno=${udpErrno()}"
            } else if (port == 0) {
                zeroRaw(tmp.ptr, 28)
                let plen = unsafe { CPointer<UInt32>(tmp.ptr + rxLenOff) }
                unsafe { plen.write(UInt32(28)) }
                if (unsafe { getsockname(fd, tmp.ptr, plen) } == 0) {
                    let hi = Int64(unsafe { (tmp.ptr + 2).read() })
                    let lo = Int64(unsafe { (tmp.ptr + 3).read() })
                    localPort = UInt16((hi << 8) | lo)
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
        let p = PosixUdp(fd, slotOpt.getOrThrow())
        p.boundPort = localPort
        return (Some(p), None)
    }

    public func Port(): UInt16 {
        return boundPort
    }

    private func finishCloseLocked(): Unit {
        if (fd >= 0) {
            let _ = unsafe { close(fd) }
            fd = -1
        }
        if (!released) {
            released = true
            TinySlabPool.Release(txScratch)
            TinySlabPool.Release(rxScratch)
        }
    }

    public func Close(): Unit {
        stateLock.lock()
        try {
            if (closed) {
                return
            }
            let curFd = fd
            // EPOLL_CTL_DEL → markClosed（置 closed、两方向 gen++、notifyAll）
            EpollReactor.shared.Unregister(curFd, slot)
            closed = true
            if (activeReaders == 0) {
                finishCloseLocked()
            }
        } finally {
            stateLock.unlock()
        }
    }

    // 堆外直通发送：data 指向调用方堆外缓冲，sendto 同步复制后即可复用。
    public func SendToRaw(addr: IPSocketAddress, data: CPointer<UInt8>, len: Int64): Bool {
        if (len < 0 || len > LargeSlabSize) {
            return false
        }
        let host = addr.address.toString()
        let port = Int64(addr.port)
        var deadline: Int64 = 0
        while (true) {
            var needWait = false
            var waitGen: Int64 = 0
            var retry = false
            stateLock.lock()
            try {
                if (closed || fd < 0) {
                    return false
                }
                if (!lastTargetReady || lastTargetHost != host || lastTargetPort != port) {
                    let alen = encodeSockaddrRaw(host, port, unsafe { txScratch.ptr + txAddrOff })
                    if (alen == 0) {
                        return false
                    }
                    lastTargetAlen = alen
                    lastTargetHost = host
                    lastTargetPort = port
                    lastTargetReady = true
                }
                let gen = slot.WriteGen()
                let n = unsafe {
                    sendto(fd, data, UIntNative(len), 0, txScratch.ptr + txAddrOff, lastTargetAlen)
                }
                if (n >= 0) {
                    return true
                }
                let eno = udpErrno()
                if (eno == udpEINTR) {
                    retry = true
                } else if (eno == udpEAGAIN) {
                    needWait = true
                    waitGen = gen
                } else {
                    return false
                }
            } finally {
                stateLock.unlock()
            }
            if (retry) {
                continue
            }
            if (!needWait) {
                return false
            }
            if (deadline == 0) {
                deadline = udpNowMs() + 2000
            }
            if (udpNowMs() >= deadline) {
                return false
            }
            let werr = EpollWaitChange(slot, waitGen, true, deadline)
            if (werr.isSome()) {
                return false
            }
        }
        return false
    }

    public func SendTo(addr: IPSocketAddress, data: Array<Byte>): Bool {
        return SendToRange(addr, data, Int64(data.size))
    }

    // 只发送 data 的前 len 字节；托管数组版本经堆外 Slab 拷贝后走 SendToRaw。
    public func SendToRange(addr: IPSocketAddress, data: Array<Byte>, len: Int64): Bool {
        if (len < 0 || len > Int64(data.size) || len > LargeSlabSize) {
            return false
        }
        let small = len <= SmallSlabSize
        let slab = if (small) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            if (len > 0) {
                CopyArrayToRaw(data, 0, slab.ptr, len)
            }
            return SendToRaw(addr, slab.ptr, len)
        } finally {
            if (small) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
        }
    }

    private func rawToAddr(alen: UInt32): Option<IPSocketAddress> {
        if (alen < 8 || alen > 28) {
            return None
        }
        let raw = unsafe { rxScratch.ptr + rxAddrOff }
        let fam = Int64(unsafe { (raw + 0).read() }) | (Int64(unsafe { (raw + 1).read() }) << 8)
        let port = (Int64(unsafe { (raw + 2).read() }) << 8) | Int64(unsafe { (raw + 3).read() })
        var af: Int32 = 0
        var srcOff: Int64 = 0
        if (fam == Int64(afInet) && alen >= 16) {
            af = afInet
            srcOff = 4
        } else if (fam == Int64(afInet6) && alen >= 28) {
            af = afInet6
            srcOff = 8
        } else {
            return None
        }
        if (lastFromLen == alen && lastFromAddr.isSome()) {
            var same = true
            var i: Int64 = 0
            while (i < Int64(alen)) {
                let a = unsafe { (raw + i).read() }
                let b = unsafe { (rxScratch.ptr + rxLastFromOff + i).read() }
                if (a != b) {
                    same = false
                    break
                }
                i += 1
            }
            if (same) {
                return lastFromAddr
            }
        }
        let text = unsafe { rxScratch.ptr + rxTextOff }
        zeroRaw(text, 64)
        let _ = unsafe { inet_ntop(af, raw + srcOff, text, 64) }
        var n: Int64 = 0
        while (n < 64 && unsafe { (text + n).read() } != 0) {
            n += 1
        }
        if (n == 0) {
            return None
        }
        let hostBytes = Array<Byte>(n, repeat: 0)
        var i: Int64 = 0
        while (i < n) {
            hostBytes[i] = unsafe { (text + i).read() }
            i += 1
        }
        let host = String.fromUtf8(hostBytes)
        var out: Option<IPSocketAddress> = None
        try {
            let ip = IPAddress.parse(host)
            out = Some(IPSocketAddress(ip, UInt16(port)))
        } catch (_: Exception) {
            return None
        }
        var k: Int64 = 0
        while (k < Int64(alen)) {
            let b = unsafe { (raw + k).read() }
            unsafe { (rxScratch.ptr + rxLastFromOff + k).write(b) }
            k += 1
        }
        lastFromLen = alen
        lastFromAddr = out
        return out
    }

    private func beginRead(): (Int32, Bool) {
        stateLock.lock()
        try {
            if (closed || fd < 0) {
                return (-1, false)
            }
            activeReaders += 1
            return (fd, true)
        } finally {
            stateLock.unlock()
        }
    }

    private func endRead(): Unit {
        stateLock.lock()
        try {
            activeReaders -= 1
            if (closed && activeReaders == 0) {
                finishCloseLocked()
            }
        } finally {
            stateLock.unlock()
        }
    }

    // 堆外直通接收：成功返回字节数；None 表示超时/关闭/无包。
    public func ReceiveRaw(buf: CPointer<UInt8>, cap: Int64, timeoutMs: Int64): Option<Int64> {
        if (cap <= 0 || cap > LargeSlabSize) {
            return None
        }
        rxLock.lock()
        try {
            let (fdNow, ok) = beginRead()
            if (!ok) {
                return None
            }
            try {
                let noWait = timeoutMs == 0
                let deadline = if (timeoutMs > 0) { udpNowMs() + timeoutMs } else { Int64(0) }
                let alenPtr = unsafe { CPointer<UInt32>(rxScratch.ptr + rxLenOff) }
                while (true) {
                    let gen = slot.ReadGen()
                    unsafe { alenPtr.write(UInt32(28)) }
                    let n = unsafe {
                        recvfrom(fdNow, buf, UIntNative(cap), msgDontWait,
                            rxScratch.ptr + rxAddrOff, alenPtr)
                    }
                    if (n >= 0) {
                        return Some(Int64(n))
                    }
                    let eno = udpErrno()
                    if (eno == udpEINTR) {
                        continue
                    }
                    if (eno != udpEAGAIN || noWait) {
                        return None
                    }
                    if (deadline > 0 && udpNowMs() >= deadline) {
                        return None
                    }
                    let werr = EpollWaitChange(slot, gen, false, deadline)
                    if (werr.isSome()) {
                        return None
                    }
                }
            } finally {
                endRead()
            }
        } finally {
            rxLock.unlock()
        }
        return None
    }

    public func ReceiveFromRaw(buf: CPointer<UInt8>, cap: Int64,
        timeoutMs: Int64): Option<(IPSocketAddress, Int64)> {
        if (cap <= 0 || cap > LargeSlabSize) {
            return None
        }
        rxLock.lock()
        try {
            let (fdNow, ok) = beginRead()
            if (!ok) {
                return None
            }
            try {
                let noWait = timeoutMs == 0
                let deadline = if (timeoutMs > 0) { udpNowMs() + timeoutMs } else { Int64(0) }
                let alenPtr = unsafe { CPointer<UInt32>(rxScratch.ptr + rxLenOff) }
                while (true) {
                    let gen = slot.ReadGen()
                    unsafe { alenPtr.write(UInt32(28)) }
                    let n = unsafe {
                        recvfrom(fdNow, buf, UIntNative(cap), msgDontWait,
                            rxScratch.ptr + rxAddrOff, alenPtr)
                    }
                    if (n >= 0) {
                        let alen = unsafe { alenPtr.read() }
                        if (let Some(a) <- rawToAddr(alen)) {
                            return Some((a, Int64(n)))
                        }
                        return None
                    }
                    let eno = udpErrno()
                    if (eno == udpEINTR) {
                        continue
                    }
                    if (eno != udpEAGAIN || noWait) {
                        return None
                    }
                    if (deadline > 0 && udpNowMs() >= deadline) {
                        return None
                    }
                    let werr = EpollWaitChange(slot, gen, false, deadline)
                    if (werr.isSome()) {
                        return None
                    }
                }
            } finally {
                endRead()
            }
        } finally {
            rxLock.unlock()
        }
        return None
    }

    public func ReceiveFrom(buf: Array<Byte>, timeoutMs: Int64): Option<(IPSocketAddress, Int64)> {
        if (buf.size == 0 || Int64(buf.size) > LargeSlabSize) {
            return None
        }
        let cap = Int64(buf.size)
        let small = cap <= SmallSlabSize
        let slab = if (small) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            match (ReceiveFromRaw(slab.ptr, cap, timeoutMs)) {
                case Some(rec) =>
                    let (addr, n) = rec
                    if (n > 0) {
                        CopyRawToArray(slab.ptr, buf, 0, n)
                    }
                    return Some((addr, n))
                case None => return None
            }
        } finally {
            if (small) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
        }
    }

    public func Receive(buf: Array<Byte>, timeoutMs: Int64): Option<Int64> {
        if (buf.size == 0 || Int64(buf.size) > LargeSlabSize) {
            return None
        }
        let cap = Int64(buf.size)
        let small = cap <= SmallSlabSize
        let slab = if (small) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            match (ReceiveRaw(slab.ptr, cap, timeoutMs)) {
                case Some(n) =>
                    if (n > 0) {
                        CopyRawToArray(slab.ptr, buf, 0, n)
                    }
                    return Some(n)
                case None => return None
            }
        } finally {
            if (small) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
        }
    }
}

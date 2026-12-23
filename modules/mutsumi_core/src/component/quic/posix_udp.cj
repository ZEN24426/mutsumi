package mutsumi_core.component.quic

// POSIX UDP 收发（Linux 与 OHOS musl 共用原语）：poll + 自唤醒管道取代
// std.net 短 receiveTimeout 轮询；所有收发均走标准 libc 符号。
// 收侧用 MSG_DONTWAIT 先取包，仅无可读时进入 poll（同时等 UDP fd 与唤醒管道），
// Close 写唤醒字节即可让阻塞中的 poll 毫秒级返回，fd 延迟到最后一个读者退出再关。

import std.collection.ArrayList
import std.net.{IPAddress, IPSocketAddress}
import std.sync.Mutex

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
foreign func pipe(fds: CPointer<UInt8>): Int32

@C
foreign func read(fd: Int32, buf: CPointer<UInt8>, count: IntNative): IntNative

@C
foreign func write(fd: Int32, buf: CPointer<UInt8>, count: IntNative): IntNative

@C
foreign func poll(fds: CPointer<UInt8>, nfds: Int32, timeout: Int32): Int32

@C
foreign func inet_pton(af: Int32, src: CString, dst: CPointer<UInt8>): Int32

@C
foreign func inet_ntop(af: Int32, src: CPointer<UInt8>, dst: CPointer<UInt8>,
    size: UInt32): CPointer<UInt8>

let afInet: Int32 = 2
let afInet6: Int32 = 10
let sockDgram: Int32 = 2
let solSocket: Int32 = 1
let soRcvbuf: Int32 = 8
let soSndbuf: Int32 = 7
let msgDontWait: Int32 = 0x40
let pollFdSize: Int64 = 8
let pollIn: Int64 = 0x0001
let pollErr: Int64 = 0x0008
let pollHup: Int64 = 0x0010
let pollNval: Int64 = 0x0020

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

func writeWakeByte(w: Int32): Unit {
    let b = Array<Byte>(1, repeat: 1)
    let h = unsafe { acquireArrayRawData(b) }
    let _ = unsafe { write(w, h.pointer, 1) }
    unsafe { releaseArrayRawData(h) }
}

func openWakePipe(): (Int32, Int32) {
    let buf = Array<Byte>(pollFdSize, repeat: 0)
    let h = unsafe { acquireArrayRawData(buf) }
    let rc = unsafe { pipe(h.pointer) }
    unsafe { releaseArrayRawData(h) }
    if (rc != 0) {
        return (-1, -1)
    }
    (readI32Le(buf, 0), readI32Le(buf, 4))
}

func encodeV4(host: String, port: Int64): Array<Byte> {
    let sa = Array<Byte>(16, repeat: 0)
    sa[0] = UInt8(afInet & 0xff)
    sa[1] = UInt8((afInet >> 8) & 0xff)
    sa[2] = UInt8((port >> 8) & 0xff)
    sa[3] = UInt8(port & 0xff)
    let cs = unsafe { LibC.mallocCString(host) }
    let h = unsafe { acquireArrayRawData(sa) }
    let rc = unsafe { inet_pton(afInet, cs, h.pointer + 4) }
    unsafe { releaseArrayRawData(h) }
    unsafe { free(cs) }
    if (rc != 1) {
        return Array<Byte>(0, repeat: 0)
    }
    return sa
}

func encodeV6(host: String, port: Int64): Array<Byte> {
    let sa = Array<Byte>(28, repeat: 0)
    sa[0] = UInt8(afInet6 & 0xff)
    sa[1] = UInt8((afInet6 >> 8) & 0xff)
    sa[2] = UInt8((port >> 8) & 0xff)
    sa[3] = UInt8(port & 0xff)
    let cs = unsafe { LibC.mallocCString(host) }
    let h = unsafe { acquireArrayRawData(sa) }
    let rc = unsafe { inet_pton(afInet6, cs, h.pointer + 8) }
    unsafe { releaseArrayRawData(h) }
    unsafe { free(cs) }
    if (rc != 1) {
        return Array<Byte>(0, repeat: 0)
    }
    return sa
}

public class PosixUdp {
    private var fd: Int32 = -1
    private var wakeR: Int32 = -1
    private var wakeW: Int32 = -1
    private var closed: Bool = false
    private var activeReaders: Int64 = 0
    private var boundPort: UInt16 = 0
    private let stateLock: Mutex = Mutex()
    private let rxLock: Mutex = Mutex()
    // 仅 rxLock 下复用：收包地址、pollfd 与地址文本临时区。
    private let srcAddrBuf = Array<Byte>(28, repeat: 0)
    private let srcLenBuf = Array<UInt32>(1, repeat: 0)
    private let pollBuf = Array<Byte>(pollFdSize * 2, repeat: 0)
    private let textBuf = Array<Byte>(64, repeat: 0)
    private var lastFromRaw = Array<Byte>(0, repeat: 0)
    private var lastFromAddr: Option<IPSocketAddress> = None
    // stateLock 下复用：最近一次发送目标，避免每包重复字符串解析。
    private var lastTargetHost: String = ""
    private var lastTargetPort: Int64 = -1
    private var lastTargetRaw = Array<Byte>(0, repeat: 0)
    private var lastTargetAlen: UInt32 = 0

    private init(fd: Int32, wakeR: Int32, wakeW: Int32) {
        this.fd = fd
        this.wakeR = wakeR
        this.wakeW = wakeW
    }

    public static func Bind(bindAddr: IPSocketAddress): (Option<PosixUdp>, Option<Exception>) {
        let host = bindAddr.address.toString()
        let port = Int64(bindAddr.port)
        let isV6 = host.contains(":")
        let domain = if (isV6) { afInet6 } else { afInet }
        let fd = unsafe { socket(domain, sockDgram, 0) }
        if (fd < 0) {
            return (None, Some(Exception("posix udp: socket failed")))
        }
        let bufSize = Array<Byte>(4, repeat: 0)
        putI32Le(bufSize, 0, Int32(4 * 1024 * 1024))
        let hb = unsafe { acquireArrayRawData(bufSize) }
        let _ = unsafe { setsockopt(fd, solSocket, soRcvbuf, hb.pointer, 4) }
        let _ = unsafe { setsockopt(fd, solSocket, soSndbuf, hb.pointer, 4) }
        unsafe { releaseArrayRawData(hb) }
        let sa = if (isV6) { encodeV6(host, port) } else { encodeV4(host, port) }
        if (sa.size == 0) {
            let _ = unsafe { close(fd) }
            return (None, Some(Exception("posix udp: bad bind address ${host}")))
        }
        let hsa = unsafe { acquireArrayRawData(sa) }
        let brc = unsafe { bind(fd, hsa.pointer, UInt32(sa.size)) }
        unsafe { releaseArrayRawData(hsa) }
        if (brc != 0) {
            let _ = unsafe { close(fd) }
            return (None, Some(Exception("posix udp: bind ${host}:${port} failed")))
        }
        var localPort: UInt16 = UInt16(port & 0xffff)
        if (port == 0) {
            let gsa = Array<Byte>(28, repeat: 0)
            let glen = Array<UInt32>(1, repeat: 0)
            glen[0] = 28
            let hg = unsafe { acquireArrayRawData(gsa) }
            let hl = unsafe { acquireArrayRawData(glen) }
            let grc = unsafe { getsockname(fd, hg.pointer, hl.pointer) }
            unsafe { releaseArrayRawData(hl) }
            unsafe { releaseArrayRawData(hg) }
            if (grc == 0) {
                localPort = UInt16((Int64(gsa[2]) << 8) | Int64(gsa[3]))
            }
        }
        let (wr, ww) = openWakePipe()
        if (wr < 0) {
            let _ = unsafe { close(fd) }
            return (None, Some(Exception("posix udp: wake pipe failed")))
        }
        let p = PosixUdp(fd, wr, ww)
        p.boundPort = localPort
        return (Some(p), None)
    }

    public func Port(): UInt16 {
        return boundPort
    }

    private func closeFdsLocked(): Unit {
        if (this.fd >= 0) {
            let _ = unsafe { close(this.fd) }
            this.fd = -1
        }
        if (this.wakeR >= 0) {
            let _ = unsafe { close(this.wakeR) }
            this.wakeR = -1
        }
        if (this.wakeW >= 0) {
            let _ = unsafe { close(this.wakeW) }
            this.wakeW = -1
        }
    }

    public func Close(): Unit {
        stateLock.lock()
        try {
            if (closed) { return }
            closed = true
            if (wakeW >= 0) {
                writeWakeByte(wakeW)
            }
            if (activeReaders == 0) {
                closeFdsLocked()
            }
        } finally {
            stateLock.unlock()
        }
    }

    public func SendTo(addr: IPSocketAddress, data: Array<Byte>): Bool {
        return SendToRange(addr, data, Int64(data.size))
    }

    // 只发送 data 的前 len 字节，避免调用方为复用缓冲做切片。
    public func SendToRange(addr: IPSocketAddress, data: Array<Byte>, len: Int64): Bool {
        let host = addr.address.toString()
        let port = Int64(addr.port)
        stateLock.lock()
        try {
            if (closed || fd < 0) { return false }
            if (lastTargetHost != host || lastTargetPort != port || lastTargetRaw.size == 0) {
                let isV6 = host.contains(":")
                let raw = if (isV6) { encodeV6(host, port) } else { encodeV4(host, port) }
                if (raw.size == 0) { return false }
                lastTargetRaw = raw
                lastTargetAlen = UInt32(raw.size)
                lastTargetHost = host
                lastTargetPort = port
            }
            let hb = unsafe { acquireArrayRawData(data) }
            let ha = unsafe { acquireArrayRawData(lastTargetRaw) }
            let n = unsafe {
                sendto(fd, hb.pointer, UIntNative(len), 0, ha.pointer, lastTargetAlen)
            }
            unsafe { releaseArrayRawData(ha) }
            unsafe { releaseArrayRawData(hb) }
            return n >= 0
        } finally {
            stateLock.unlock()
        }
    }

    private func rawToAddr(raw: Array<Byte>, alen: UInt32): Option<IPSocketAddress> {
        if (alen < 8) { return None }
        let fam = UInt16(raw[0]) | (UInt16(raw[1]) << 8)
        let port = UInt16((Int64(raw[2]) << 8) | Int64(raw[3]))
        var af: Int32 = 0
        var srcOff: Int64 = 0
        if (fam == UInt16(afInet) && alen >= 16) {
            af = afInet
            srcOff = 4
        } else if (fam == UInt16(afInet6) && alen >= 28) {
            af = afInet6
            srcOff = 8
        } else {
            return None
        }
        let rawLen = Int64(alen)
        if (lastFromRaw.size == rawLen && lastFromAddr.isSome()) {
            var same = true
            var i: Int64 = 0
            while (i < rawLen) {
                if (lastFromRaw[i] != raw[i]) {
                    same = false
                    break
                }
                i += 1
            }
            if (same) {
                return lastFromAddr
            }
        }
        textBuf[0] = 0
        let hr = unsafe { acquireArrayRawData(raw) }
        let ht = unsafe { acquireArrayRawData(textBuf) }
        let _ = unsafe { inet_ntop(af, hr.pointer + srcOff, ht.pointer, 64) }
        unsafe { releaseArrayRawData(ht) }
        unsafe { releaseArrayRawData(hr) }
        var n: Int64 = 0
        while (n < 64 && textBuf[n] != 0) {
            n += 1
        }
        if (n == 0) { return None }
        let host = String.fromUtf8(textBuf[0..n])
        let ip = IPAddress.parse(host)
        let out = IPSocketAddress(ip, port)
        lastFromRaw = Array<Byte>(rawLen, repeat: 0)
        lastFromRaw[0..rawLen] = raw[0..rawLen]
        lastFromAddr = Some(out)
        return Some(out)
    }

    // 返回 (来源地址, 字节数)；None 表示超时/关闭/无包。
    public func ReceiveFrom(buf: Array<Byte>, timeoutMs: Int64): Option<(IPSocketAddress, Int64)> {
        rxLock.lock()
        try {
            if (buf.size == 0) { return None }
            stateLock.lock()
            let fdNow = fd
            let wrNow = wakeR
            let isClosed = closed
            if (!isClosed && fdNow >= 0) {
                activeReaders += 1
            }
            stateLock.unlock()
            if (isClosed || fdNow < 0) {
                return None
            }
            try {
                let n0 = recvOnce(fdNow, buf)
                if (n0 >= 0) {
                    let alen = srcLenBuf[0]
                    if (let Some(a) <- rawToAddr(srcAddrBuf, alen)) {
                        return Some((a, n0))
                    }
                    return None
                }
                if (timeoutMs == 0) {
                    return None
                }
                putI32Le(pollBuf, 0, fdNow)
                putI32Le(pollBuf, 4, Int32(pollIn))
                putI32Le(pollBuf, pollFdSize, wrNow)
                putI32Le(pollBuf, pollFdSize + 4, Int32(pollIn))
                let timeout: Int32 = if (timeoutMs < 0) { -1 } else { Int32(timeoutMs) }
                let hp = unsafe { acquireArrayRawData(pollBuf) }
                let rc = unsafe { poll(hp.pointer, 2, timeout) }
                unsafe { releaseArrayRawData(hp) }
                if (rc <= 0) {
                    return None
                }
                let revWake = readU16Le(pollBuf, pollFdSize + 6)
                if ((revWake & pollIn) != 0) {
                    return None
                }
                let revFd = readU16Le(pollBuf, 6)
                if ((revFd & (pollErr | pollHup | pollNval)) != 0) {
                    return None
                }
                if ((revFd & pollIn) == 0) {
                    return None
                }
                let n = recvOnce(fdNow, buf)
                if (n < 0) {
                    return None
                }
                let alen = srcLenBuf[0]
                if (let Some(a) <- rawToAddr(srcAddrBuf, alen)) {
                    return Some((a, n))
                }
                return None
            } finally {
                stateLock.lock()
                activeReaders -= 1
                if (closed && activeReaders == 0) {
                    closeFdsLocked()
                }
                stateLock.unlock()
            }
        } finally {
            rxLock.unlock()
        }
    }

    public func Receive(buf: Array<Byte>, timeoutMs: Int64): Option<Int64> {
        rxLock.lock()
        try {
            if (buf.size == 0) { return None }
            stateLock.lock()
            let fdNow = fd
            let wrNow = wakeR
            let isClosed = closed
            if (!isClosed && fdNow >= 0) {
                activeReaders += 1
            }
            stateLock.unlock()
            if (isClosed || fdNow < 0) {
                return None
            }
            try {
                let n0 = recvOnce(fdNow, buf)
                if (n0 >= 0) {
                    return Some(n0)
                }
                if (timeoutMs == 0) {
                    return None
                }
                putI32Le(pollBuf, 0, fdNow)
                putI32Le(pollBuf, 4, Int32(pollIn))
                putI32Le(pollBuf, pollFdSize, wrNow)
                putI32Le(pollBuf, pollFdSize + 4, Int32(pollIn))
                let timeout: Int32 = if (timeoutMs < 0) { -1 } else { Int32(timeoutMs) }
                let hp = unsafe { acquireArrayRawData(pollBuf) }
                let rc = unsafe { poll(hp.pointer, 2, timeout) }
                unsafe { releaseArrayRawData(hp) }
                if (rc <= 0) {
                    return None
                }
                let revWake = readU16Le(pollBuf, pollFdSize + 6)
                if ((revWake & pollIn) != 0) {
                    return None
                }
                let revFd = readU16Le(pollBuf, 6)
                if ((revFd & (pollErr | pollHup | pollNval)) != 0) {
                    return None
                }
                if ((revFd & pollIn) == 0) {
                    return None
                }
                let n = recvOnce(fdNow, buf)
                if (n < 0) {
                    return None
                }
                return Some(n)
            } finally {
                stateLock.lock()
                activeReaders -= 1
                if (closed && activeReaders == 0) {
                    closeFdsLocked()
                }
                stateLock.unlock()
            }
        } finally {
            rxLock.unlock()
        }
    }

    private func recvOnce(fdNow: Int32, buf: Array<Byte>): Int64 {
        srcLenBuf[0] = 28
        let hb = unsafe { acquireArrayRawData(buf) }
        let ha = unsafe { acquireArrayRawData(srcAddrBuf) }
        let hl = unsafe { acquireArrayRawData(srcLenBuf) }
        let n = unsafe {
            recvfrom(fdNow, hb.pointer, UIntNative(buf.size), msgDontWait, ha.pointer, hl.pointer)
        }
        unsafe { releaseArrayRawData(hl) }
        unsafe { releaseArrayRawData(ha) }
        unsafe { releaseArrayRawData(hb) }
        return Int64(n)
    }
}

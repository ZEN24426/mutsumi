package mutsumi_inbound.listener.redir

// Linux TPROXY UDP 入站（IPv4）：std.net 不暴露 recvmsg ancillary data，
// 这里直接用 libc FFI：
//   - 监听 socket: IP_TRANSPARENT + IP_RECVORIGDSTADDR(20)；
//   - recvmsg 取 IP_ORIGDSTADDR cmsg 作为原始目的地址；
//   - 回包 socket 以 IP_TRANSPARENT bind 到原目的地址，从该地址发给客户端。
// 仅 IPv4；IPv6 透明 UDP 暂未实现。

import std.collection.{HashMap}
import std.convert.*
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.pool.{TinySlabPool, SmallSlabPool, LargeSlabPool, SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}
import mutsumi_contract.constant

// ===== libc FFI =====

@C
struct IovecRec {
    var base: CPointer<UInt8>
    var len: UIntNative

    init() {
        base = CPointer<UInt8>()
        len = 0
    }
}

@C
struct MsgHdrRec {
    var name: CPointer<UInt8>
    var namelen: UInt32
    var iov: CPointer<IovecRec>
    var iovlen: UIntNative
    var control: CPointer<UInt8>
    var controllen: UIntNative
    var flags: Int32

    init() {
        name = CPointer<UInt8>()
        namelen = 0
        iov = CPointer<IovecRec>()
        iovlen = 0
        control = CPointer<UInt8>()
        controllen = 0
        flags = 0
    }
}

@C
foreign func socket(domain: Int32, kind: Int32, protocol: Int32): Int32

@C
foreign func bind(fd: Int32, addr: CPointer<UInt8>, len: UInt32): Int32

@C
foreign func setsockopt(fd: Int32, level: Int32, opt: Int32, val: CPointer<UInt8>, len: UInt32): Int32

@C
foreign func recvmsg(fd: Int32, msg: CPointer<MsgHdrRec>, flags: Int32): IntNative

@C
foreign func sendto(fd: Int32, buf: CPointer<UInt8>, len: UIntNative, flags: Int32,
    addr: CPointer<UInt8>, alen: UInt32): IntNative

@C
foreign func close(fd: Int32): Int32

@C
foreign func __errno_location(): CPointer<Int32>

// ===== 常量 =====

let afInet: Int32 = 2
let sockDgram: Int32 = 2
let sockNonBlock: Int32 = 0x800
let sockCloexec: Int32 = 0x80000
let msgDontWait: Int32 = 0x40
let errEINTR: Int32 = 4
let errEAGAIN: Int32 = 11
let solSocket: Int32 = 1
let soReuseaddr: Int32 = 2
let soRcvbuf: Int32 = 8
let solIp: Int32 = 0
let ipTransparent: Int32 = 19
let ipRecvOrigDstAddr: Int32 = 20
let ipOrigDstAddr: Int32 = 20

func ipv4Bytes(host: String): Array<UInt8> {
    let out = Array<UInt8>(4, repeat: 0)
    if (host == "" || host == "0.0.0.0" || host == "*") {
        return out
    }
    let parts = host.split(".")
    if (parts.size == 4) {
        var i = 0
        for (p in parts) {
            if (let Some(v) <- Int64.tryParse(p)) {
                out[i] = UInt8(v & 0xff)
            }
            i += 1
        }
    }
    return out
}

func sockaddrV4(ip: Array<UInt8>, port: Int64): Array<UInt8> {
    let sa = Array<UInt8>(16, repeat: 0)
    sa[0] = UInt8(afInet & 0xff)
    sa[1] = UInt8((afInet >> 8) & 0xff)
    sa[2] = UInt8((port >> 8) & 0xff)
    sa[3] = UInt8(port & 0xff)
    for (i in 0..4) {
        if (i < ip.size) { sa[4 + i] = ip[i] }
    }
    return sa
}

func saIp(sa: Array<UInt8>): Array<UInt8> {
    let ip = Array<UInt8>(4, repeat: 0)
    for (i in 0..4) {
        if (4 + i < sa.size) { ip[i] = sa[4 + i] }
    }
    return ip
}

func saPort(sa: Array<UInt8>): Int64 {
    if (sa.size < 4) { return 0 }
    return (Int64(sa[2]) << 8) | Int64(sa[3])
}

func ipText(ip: Array<UInt8>): String {
    return "${Int64(ip[0])}.${Int64(ip[1])}.${Int64(ip[2])}.${Int64(ip[3])}"
}

func redirErrno(): Int32 {
    return unsafe { __errno_location().read() }
}

func readU32LERaw(p: CPointer<UInt8>, off: Int64): Int64 {
    let b0 = Int64(unsafe { (p + off).read() })
    let b1 = Int64(unsafe { (p + off + 1).read() })
    let b2 = Int64(unsafe { (p + off + 2).read() })
    let b3 = Int64(unsafe { (p + off + 3).read() })
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
}

func readU64LERaw(p: CPointer<UInt8>, off: Int64, total: Int64): Int64 {
    var v: Int64 = 0
    var i: Int64 = 0
    while (i < 8 && off + i < total) {
        v = v | (Int64(unsafe { (p + off + i).read() }) << (i * 8))
        i += 1
    }
    return v
}

func writeU32LERaw(p: CPointer<UInt8>, off: Int64, v: Int64): Unit {
    unsafe {
        (p + off).write(UInt8(v & 0xff))
        (p + off + 1).write(UInt8((v >> 8) & 0xff))
        (p + off + 2).write(UInt8((v >> 16) & 0xff))
        (p + off + 3).write(UInt8((v >> 24) & 0xff))
    }
}

func writeSockaddrV4Raw(ip: Array<UInt8>, port: Int64, out: CPointer<UInt8>): Unit {
    var i: Int64 = 0
    while (i < 16) {
        unsafe { (out + i).write(UInt8(0)) }
        i += 1
    }
    unsafe {
        (out + 0).write(UInt8(afInet & 0xff))
        (out + 1).write(UInt8((afInet >> 8) & 0xff))
        (out + 2).write(UInt8((port >> 8) & 0xff))
        (out + 3).write(UInt8(port & 0xff))
    }
    var k: Int64 = 0
    while (k < 4) {
        if (k < ip.size) {
            unsafe { (out + 4 + k).write(UInt8(ip[k])) }
        }
        k += 1
    }
}

func saIpRaw(p: CPointer<UInt8>): Array<UInt8> {
    let ip = Array<UInt8>(4, repeat: 0)
    var i: Int64 = 0
    while (i < 4) {
        ip[i] = unsafe { (p + 4 + i).read() }
        i += 1
    }
    return ip
}

func saPortRaw(p: CPointer<UInt8>): Int64 {
    let hi = Int64(unsafe { (p + 2).read() })
    let lo = Int64(unsafe { (p + 3).read() })
    return (hi << 8) | lo
}

// 从 cmsg 控制缓冲区解析 IP_ORIGDSTADDR（IPv4），直接读堆外指针。
func parseOrigDstRaw(ctrl: CPointer<UInt8>, len: Int64): Option<(Array<UInt8>, Int64)> {
    var off: Int64 = 0
    while (off + 16 <= len) {
        let clen = readU64LERaw(ctrl, off, len)
        if (clen < 16 || off + clen > len) {
            break
        }
        let level = readU32LERaw(ctrl, off + 8)
        let typ = readU32LERaw(ctrl, off + 12)
        if (level == Int64(solIp) && typ == Int64(ipOrigDstAddr) && clen >= 32) {
            let sa = Array<UInt8>(16, repeat: 0)
            var i: Int64 = 0
            while (i < 16) {
                sa[i] = unsafe { (ctrl + off + 16 + i).read() }
                i += 1
            }
            return Some((saIp(sa), saPort(sa)))
        }
        off += ((clen + 7) / 8) * 8
    }
    return None
}

// ===== UDPPacket =====

class TproxyUdpPacket <: constant.UDPPacket {
    private let payload: Array<Byte>
    private let reply: (Array<Byte>) -> Unit
    private let src: net.Addr

    init(payload: Array<Byte>, reply: (Array<Byte>) -> Unit, src: net.Addr) {
        this.payload = payload
        this.reply = reply
        this.src = src
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    public func WriteBack(b: Array<Byte>, _: net.Addr): (Int64, Option<Exception>) {
        if (b.size == 0) {
            return (0, None)
        }
        if (b.size < 0 || Int64(b.size) > LargeSlabSize) {
            return (0, Some(Exception("tproxy udp: reply payload too large")))
        }
        this.reply(b)
        return (b.size, None)
    }

    public func Drop(): Unit {
    }

    public func LocalAddr(): net.Addr {
        return this.src
    }
}

// ===== Listener =====

public class UdpListener <: constant.Listener {
    private let bindText: String
    private let tunnel: constant.Tunnel
    private let additions: Array<inbound.Addition>
    private let lock: Mutex = Mutex()
    private let replyLock: Mutex = Mutex()
    private let replyFds: HashMap<String, Int32> = HashMap<String, Int32>()
    private var replyClosed: Bool = false
    private var fd: Int32 = -1
    private var running: Bool = true
    private var epSlot: Option<net.EpollSlot> = None

    init(listen: String, host: String, port: Int64, tunnel: constant.Tunnel,
        additions: Array<inbound.Addition>) {
        this.bindText = listen
        this.tunnel = tunnel
        this.additions = additions
        let s = unsafe { socket(afInet, sockDgram | sockNonBlock | sockCloexec, 0) }
        if (s < 0) {
            throw Exception("tproxy udp: socket() failed")
        }
        this.fd = s
        let meta = TinySlabPool.Borrow()
        var br: Int32 = -1
        try {
            writeU32LERaw(meta.ptr, 0, 1)
            let _ = unsafe { setsockopt(s, solSocket, soReuseaddr, meta.ptr, 4) }
            let _ = unsafe { setsockopt(s, solIp, ipTransparent, meta.ptr, 4) }
            let _ = unsafe { setsockopt(s, solIp, ipRecvOrigDstAddr, meta.ptr, 4) }
            writeU32LERaw(meta.ptr, 16, 4 * 1024 * 1024)
            let rcvPtr = unsafe { meta.ptr + 16 }
            let _ = unsafe { setsockopt(s, solSocket, soRcvbuf, rcvPtr, 4) }
            let saPtr = unsafe { meta.ptr + 32 }
            writeSockaddrV4Raw(ipv4Bytes(host), port, saPtr)
            br = unsafe { bind(s, saPtr, 16) }
        } finally {
            TinySlabPool.Release(meta)
        }
        if (br != 0) {
            let _ = unsafe { close(s) }
            this.fd = -1
            throw Exception("tproxy udp: bind ${listen} failed")
        }
        let (slotOpt, _) = net.EpollReactor.shared.Register(s)
        if (slotOpt.isNone()) {
            let _ = unsafe { close(s) }
            this.fd = -1
            throw Exception("tproxy udp: epoll register failed")
        }
        this.epSlot = Some(slotOpt.getOrThrow())
    }

    public func Start(): Unit {
        spawn { recvLoop() }
    }

    public func RawAddress(): String {
        return this.bindText
    }

    public func Address(): String {
        return this.bindText
    }

    public func Close(): Unit {
        lock.lock()
        try {
            running = false
            if (fd >= 0) {
                let curFd = fd
                fd = -1
                if (let Some(sl) <- epSlot) {
                    net.EpollReactor.shared.Unregister(curFd, sl)
                    epSlot = None
                }
                let _ = unsafe { close(curFd) }
            }
        } finally {
            lock.unlock()
        }
        replyLock.lock()
        try {
            replyClosed = true
            for ((_, f) in replyFds) {
                let _ = unsafe { close(f) }
            }
            replyFds.clear()
        } finally {
            replyLock.unlock()
        }
    }

    // replyFdLocked：调用方必须持有 replyLock。返回的 fd 在整个临界区外仍可能
    // 被 sendto 使用，因此 sendReply 会把 sendto 一并放在同一把锁内，
    // 避免 Close/淘汰并发关闭正在发送的 socket。
    private func replyFdLocked(key: String, dstIp: Array<UInt8>, dstPort: Int64): Int32 {
        if (replyClosed) {
            return -1
        }
        if (let Some(f) <- replyFds.get(key)) {
            return f
        }
        let s = unsafe { socket(afInet, sockDgram | sockNonBlock | sockCloexec, 0) }
        if (s < 0) {
            return -1
        }
        let meta = TinySlabPool.Borrow()
        var br: Int32 = -1
        try {
            writeU32LERaw(meta.ptr, 0, 1)
            let _ = unsafe { setsockopt(s, solIp, ipTransparent, meta.ptr, 4) }
            let saPtr = unsafe { meta.ptr + 32 }
            writeSockaddrV4Raw(dstIp, dstPort, saPtr)
            br = unsafe { bind(s, saPtr, 16) }
        } finally {
            TinySlabPool.Release(meta)
        }
        if (br != 0) {
            let _ = unsafe { close(s) }
            return -1
        }
        if (replyFds.size >= 512) {
            // 简单上限：逐出任意一条，避免无界增长。
            var victim = ""
            for ((k, _) in replyFds) {
                victim = k
                break
            }
            if (victim != "") {
                if (let Some(vf) <- replyFds.get(victim)) {
                    let _ = unsafe { close(vf) }
                }
                let _ = replyFds.remove(victim)
            }
        }
        replyFds.add(key, s)
        return s
    }

    private func sendReply(key: String, dstIp: Array<UInt8>, dstPort: Int64,
        clientSa: Array<UInt8>, b: Array<Byte>): Unit {
        if (b.size <= 0 || Int64(b.size) > LargeSlabSize) {
            return
        }
        replyLock.lock()
        try {
            let f = replyFdLocked(key, dstIp, dstPort)
            if (f < 0) {
                return
            }
            let bSmall = Int64(b.size) <= SmallSlabSize
            let bSlab = if (bSmall) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
            let t = TinySlabPool.Borrow()
            try {
                CopyArrayToRaw(b, 0, bSlab.ptr, Int64(b.size))
                var i: Int64 = 0
                while (i < 16) {
                    if (i < clientSa.size) {
                        unsafe { (t.ptr + i).write(UInt8(clientSa[i])) }
                    } else {
                        unsafe { (t.ptr + i).write(UInt8(0)) }
                    }
                    i += 1
                }
                let _ = unsafe { sendto(f, bSlab.ptr, UIntNative(b.size), 0, t.ptr, 16) }
            } finally {
                TinySlabPool.Release(t)
                if (bSmall) { SmallSlabPool.Release(bSlab) } else { LargeSlabPool.Release(bSlab) }
            }
        } finally {
            replyLock.unlock()
        }
    }

    private func recvLoop(): Unit {
        let dataSlab = LargeSlabPool.Borrow()
        let meta = TinySlabPool.Borrow()
        try {
            let namePtr = meta.ptr
            let ctrlPtr = unsafe { meta.ptr + 32 }
            let iovPtr = unsafe { CPointer<IovecRec>(meta.ptr + 320) }
            let msgPtr = unsafe { CPointer<MsgHdrRec>(meta.ptr + 352) }
            var iv = IovecRec()
            iv.base = dataSlab.ptr
            iv.len = UIntNative(65535)
            unsafe { iovPtr.write(iv) }
            while (true) {
                lock.lock()
                let alive = running
                let curFd = fd
                if (!alive || curFd < 0) {
                    lock.unlock()
                    break
                }
                let slOpt = epSlot
                var m = MsgHdrRec()
                m.name = namePtr
                m.namelen = UInt32(16)
                m.iov = iovPtr
                m.iovlen = UIntNative(1)
                m.control = ctrlPtr
                m.controllen = UIntNative(256)
                m.flags = 0
                unsafe { msgPtr.write(m) }
                let gen = if (let Some(sl) <- slOpt) { sl.ReadGen() } else { Int64(0) }
                let n = unsafe { recvmsg(curFd, msgPtr, msgDontWait) }
                lock.unlock()
                if (n < 0) {
                    let eno = redirErrno()
                    if (eno == errEINTR) {
                        continue
                    }
                    if (eno == errEAGAIN) {
                        if (let Some(sl) <- slOpt) {
                            let werr = net.EpollWaitChange(sl, gen, false, 0)
                            if (werr.isSome()) {
                                break
                            }
                        } else {
                            break
                        }
                        continue
                    }
                    continue
                }
                if (n <= 0) {
                    continue
                }
                let got = unsafe { msgPtr.read() }
                let clen = Int64(got.controllen)
                let dstOpt = parseOrigDstRaw(ctrlPtr, clen)
                if (dstOpt.isNone()) {
                    continue
                }
                let (dstIp, dstPort) = dstOpt.getOrThrow()
                let clientIp = saIpRaw(namePtr)
                let clientPort = saPortRaw(namePtr)
                let dstKey = "${ipText(dstIp)}:${dstPort}"
                let size = Int64(n)
                let payload = Array<Byte>(size, repeat: 0)
                CopyRawToArray(dataSlab.ptr, payload, 0, size)
                let clientSa = sockaddrV4(clientIp, clientPort)
                let dIp = dstIp
                let dPort = dstPort
                let dKey = dstKey
                let self = this
                let reply = { b: Array<Byte> =>
                    self.sendReply(dKey, dIp, dPort, clientSa, b)
                }
                let clientAddr = net.UDPAddr(netip.AddrFromSlice(clientIp).getOrThrow(), UInt16(clientPort))
                let pkt = TproxyUdpPacket(payload, reply, clientAddr)
                let md = constant.Metadata()
                md.NetWork = constant.NetWork.UDP
                md.Type = constant.Type.TPROXY
                md.SetRemoteAddress(dstKey)
                inbound.ApplyAdditions(md, this.additions)
                inbound.ApplyAdditions(md, [inbound.WithSrcAddr(clientAddr)])
                this.tunnel.HandleUDPPacket(pkt, md)
            }
        } finally {
            TinySlabPool.Release(meta)
            LargeSlabPool.Release(dataSlab)
        }
    }
}

public func NewTproxyUdp(listen: String, host: String, port: Int64, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Option<UdpListener>, Option<Exception>) {
    try {
        let l = UdpListener(listen, host, port, tunnel, additions)
        l.Start()
        return (Some(l), None)
    } catch (e: Exception) {
        return (None, Some(e))
    }
}
package mutsumi_inbound.listener.redir

// Linux TPROXY UDP 入站（IPv4）：std.net 不暴露 recvmsg ancillary data，
// 这里直接用 libc FFI：
//   - 监听 socket: IP_TRANSPARENT + IP_RECVORIGDSTADDR(20)；
//   - recvmsg 取 IP_ORIGDSTADDR cmsg 作为原始目的地址；
//   - 回包 socket 以 IP_TRANSPARENT bind 到原目的地址，从该地址发给客户端。
// 仅 IPv4；IPv6 透明 UDP 暂未实现。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.net
import mutsumi_base.common.netip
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

// ===== 常量 =====

let afInet: Int32 = 2
let sockDgram: Int32 = 2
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

func readU64LE(buf: Array<UInt8>, off: Int64): Int64 {
    var v: Int64 = 0
    var i: Int64 = 0
    while (i < 8 && off + i < buf.size) {
        v = v | (Int64(buf[off + i]) << (i * 8))
        i += 1
    }
    return v
}

// 从 cmsg 控制缓冲区解析 IP_ORIGDSTADDR（IPv4）。
func parseOrigDst(ctrl: Array<UInt8>, len: Int64): Option<(Array<UInt8>, Int64)> {
    var off: Int64 = 0
    while (off + 16 <= len) {
        let clen = readU64LE(ctrl, off)
        if (clen < 16 || off + clen > len) {
            break
        }
        let level = Int64(ctrl[off + 8]) | (Int64(ctrl[off + 9]) << 8) |
            (Int64(ctrl[off + 10]) << 16) | (Int64(ctrl[off + 11]) << 24)
        let typ = Int64(ctrl[off + 12]) | (Int64(ctrl[off + 13]) << 8) |
            (Int64(ctrl[off + 14]) << 16) | (Int64(ctrl[off + 15]) << 24)
        if (level == Int64(solIp) && typ == Int64(ipOrigDstAddr) && clen >= 32) {
            let sa = Array<UInt8>(16, repeat: 0)
            for (i in 0..16) {
                sa[i] = ctrl[off + 16 + i]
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

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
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
    private var fd: Int32 = -1
    private var running: Bool = true

    init(listen: String, host: String, port: Int64, tunnel: constant.Tunnel,
        additions: Array<inbound.Addition>) {
        this.bindText = listen
        this.tunnel = tunnel
        this.additions = additions
        let s = unsafe { socket(afInet, sockDgram, 0) }
        if (s < 0) {
            throw Exception("tproxy udp: socket() failed")
        }
        this.fd = s
        let one = Array<UInt8>(4, repeat: 0)
        one[0] = 1
        let hOne = unsafe { acquireArrayRawData(one) }
        let _ = unsafe { setsockopt(s, solSocket, soReuseaddr, hOne.pointer, 4) }
        let _ = unsafe { setsockopt(s, solIp, ipTransparent, hOne.pointer, 4) }
        let _ = unsafe { setsockopt(s, solIp, ipRecvOrigDstAddr, hOne.pointer, 4) }
        let rcv = Array<UInt8>(4, repeat: 0)
        let rv: Int64 = 4 * 1024 * 1024
        rcv[0] = UInt8(rv & 0xff)
        rcv[1] = UInt8((rv >> 8) & 0xff)
        rcv[2] = UInt8((rv >> 16) & 0xff)
        rcv[3] = UInt8((rv >> 24) & 0xff)
        let hRcv = unsafe { acquireArrayRawData(rcv) }
        let _ = unsafe { setsockopt(s, solSocket, soRcvbuf, hRcv.pointer, 4) }
        unsafe {
            releaseArrayRawData(hRcv)
            releaseArrayRawData(hOne)
        }
        let sa = sockaddrV4(ipv4Bytes(host), port)
        let hSa = unsafe { acquireArrayRawData(sa) }
        let br = unsafe { bind(s, hSa.pointer, 16) }
        unsafe { releaseArrayRawData(hSa) }
        if (br != 0) {
            let _ = unsafe { close(s) }
            this.fd = -1
            throw Exception("tproxy udp: bind ${listen} failed")
        }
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
                let _ = unsafe { close(fd) }
                fd = -1
            }
        } finally {
            lock.unlock()
        }
        replyLock.lock()
        try {
            for ((_, f) in replyFds) {
                let _ = unsafe { close(f) }
            }
            replyFds.clear()
        } finally {
            replyLock.unlock()
        }
    }

    private func replyFd(key: String, dstIp: Array<UInt8>, dstPort: Int64): Int32 {
        replyLock.lock()
        try {
            if (let Some(f) <- replyFds.get(key)) {
                return f
            }
            let s = unsafe { socket(afInet, sockDgram, 0) }
            if (s < 0) {
                return -1
            }
            let one = Array<UInt8>(4, repeat: 0)
            one[0] = 1
            let hOne = unsafe { acquireArrayRawData(one) }
            let _ = unsafe { setsockopt(s, solIp, ipTransparent, hOne.pointer, 4) }
            unsafe { releaseArrayRawData(hOne) }
            let sa = sockaddrV4(dstIp, dstPort)
            let hSa = unsafe { acquireArrayRawData(sa) }
            let br = unsafe { bind(s, hSa.pointer, 16) }
            unsafe { releaseArrayRawData(hSa) }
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
        } finally {
            replyLock.unlock()
        }
    }

    private func recvLoop(): Unit {
        let data = Array<UInt8>(65535, repeat: 0)
        let name = Array<UInt8>(16, repeat: 0)
        let ctrl = Array<UInt8>(256, repeat: 0)
        let iovArr = Array<IovecRec>(1, { _ => IovecRec() })
        let msgArr = Array<MsgHdrRec>(1, { _ => MsgHdrRec() })
        let hData = unsafe { acquireArrayRawData(data) }
        let hName = unsafe { acquireArrayRawData(name) }
        let hCtrl = unsafe { acquireArrayRawData(ctrl) }
        let hIov = unsafe { acquireArrayRawData(iovArr) }
        let hMsg = unsafe { acquireArrayRawData(msgArr) }
        var iv = unsafe { hIov.pointer.read() }
        iv.base = hData.pointer
        iv.len = UIntNative(data.size)
        unsafe { hIov.pointer.write(iv) }
        while (true) {
            lock.lock()
            let alive = running
            let curFd = fd
            lock.unlock()
            if (!alive || curFd < 0) {
                break
            }
            var m = unsafe { hMsg.pointer.read() }
            m.name = hName.pointer
            m.namelen = UInt32(16)
            m.iov = hIov.pointer
            m.iovlen = UIntNative(1)
            m.control = hCtrl.pointer
            m.controllen = UIntNative(ctrl.size)
            m.flags = 0
            unsafe { hMsg.pointer.write(m) }
            let n = unsafe { recvmsg(curFd, hMsg.pointer, 0) }
            if (n <= 0) {
                continue
            }
            let got = unsafe { hMsg.pointer.read() }
            let clen = Int64(got.controllen)
            let dstOpt = parseOrigDst(ctrl, clen)
            if (dstOpt.isNone()) {
                continue
            }
            let (dstIp, dstPort) = dstOpt.getOrThrow()
            let clientIp = saIp(name)
            let clientPort = saPort(name)
            let clientKey = "${ipText(clientIp)}:${clientPort}"
            let dstKey = "${ipText(dstIp)}:${dstPort}"
            let size = Int64(n)
            let payload = Array<Byte>(size, repeat: 0)
            for (i in 0..size) {
                payload[i] = data[i]
            }
            let clientSa = sockaddrV4(clientIp, clientPort)
            let dIp = dstIp
            let dPort = dstPort
            let dKey = dstKey
            let self = this
            let reply = { b: Array<Byte> =>
                let f = self.replyFd(dKey, dIp, dPort)
                if (f < 0 || b.size == 0) {
                    return
                }
                let hb = unsafe { acquireArrayRawData(b) }
                let hsa = unsafe { acquireArrayRawData(clientSa) }
                let _ = unsafe { sendto(f, hb.pointer, UIntNative(b.size),
                    0, hsa.pointer, 16) }
                unsafe {
                    releaseArrayRawData(hsa)
                    releaseArrayRawData(hb)
                }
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
        unsafe {
            releaseArrayRawData(hMsg)
            releaseArrayRawData(hIov)
            releaseArrayRawData(hCtrl)
            releaseArrayRawData(hName)
            releaseArrayRawData(hData)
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
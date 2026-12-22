package mutsumi_inbound.listener.redir

// Linux REDIRECT / TPROXY TCP 入站（对齐 mihomo listener/redir）：
//   - redir：getsockopt(SOL_IP, SO_ORIGINAL_DST=80) 取 NAT 前目标；
//   - tproxy：监听 socket 设 IP_TRANSPARENT 后 bind，accept 后 localAddress 即原目标。
// UDP 版本需要 recvmsg ancillary data，std.net 未暴露 [-]。

import std.collection.ArrayList
import std.convert.*
import std.net.{IPAddress, IPSocketAddress, TcpServerSocket, TcpSocket}
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_log.log

func parseSockaddr(buf: Array<Byte>): Option<String> {
    if (buf.size < 8) {
        return None
    }
    let fam = Int64(buf[0]) | (Int64(buf[1]) << 8)
    if (fam == 2) {
        let port = Int64(buf[2]) * 256 + Int64(buf[3])
        let ip = "${Int64(buf[4])}.${Int64(buf[5])}.${Int64(buf[6])}.${Int64(buf[7])}"
        return Some(net.JoinHostPort(ip, "${port}"))
    }
    if (fam == 10) {
        if (buf.size < 24) {
            return None
        }
        match (netip.AddrFromSlice(buf[8..24])) {
            case Some(addr) =>
                let port = Int64(buf[2]) * 256 + Int64(buf[3])
                return Some(net.JoinHostPort(addr.toString(), "${port}"))
            case None =>
                return None
        }
    }
    return None
}

func originalDst(sock: TcpSocket): Option<String> {
    let buf = Array<Byte>(128, repeat: 0)
    let len = Array<UIntNative>(1, { _ => UIntNative(128) })
    let hb = unsafe { acquireArrayRawData(buf) }
    let hl = unsafe { acquireArrayRawData(len) }
    var ok = false
    try {
        sock.getSocketOption(0, 80, unsafe { CPointer<Unit>(hb.pointer) }, hl.pointer)
        ok = true
    } catch (_: Exception) {
        ok = false
    }
    unsafe {
        releaseArrayRawData(hb)
        releaseArrayRawData(hl)
    }
    if (!ok) {
        return None
    }
    return parseSockaddr(buf)
}

public class Listener <: constant.Listener {
    private let srv: TcpServerSocket
    private let bindText: String
    private let tunnel: constant.Tunnel
    private let additions: Array<inbound.Addition>
    private let tproxy: Bool
    private let lock: Mutex = Mutex()
    private var running: Bool = true

    init(bind: IPSocketAddress, text: String, tunnel: constant.Tunnel,
        additions: Array<inbound.Addition>, tproxy: Bool) {
        this.srv = TcpServerSocket(bindAt: bind)
        this.bindText = text
        this.tunnel = tunnel
        this.additions = additions
        this.tproxy = tproxy
    }

    func Start(): Option<Exception> {
        try {
            this.srv.reuseAddress = true
        } catch (_: Exception) {}
        if (this.tproxy) {
            try {
                // IP_TRANSPARENT=19（SOL_IP=0）；IPv6 的 IPV6_TRANSPARENT=75（SOL_IPV6=41）
                this.srv.setSocketOptionIntNative(0, 19, IntNative(1))
            } catch (_: Exception) {}
            try {
                this.srv.setSocketOptionIntNative(41, 75, IntNative(1))
            } catch (_: Exception) {}
        }
        try {
            this.srv.bind()
        } catch (e: Exception) {
            return Some(e)
        }
        spawn { acceptLoop() }
        return None
    }

    private func acceptLoop(): Unit {
        while (true) {
            lock.lock()
            let alive = running
            lock.unlock()
            if (!alive) {
                break
            }
            var accepted: Option<TcpSocket> = None
            try {
                accepted = Some(this.srv.accept())
            } catch (_: Exception) {
                if (!running) {
                    break
                }
                continue
            }
            match (accepted) {
                case Some(sock) =>
                    spawn { handle(sock) }
                case None =>
                    ()
            }
        }
    }

    private func handle(sock: TcpSocket): Unit {
        var dst: Option<String> = None
        if (this.tproxy) {
            match (sock.localAddress as IPSocketAddress) {
                case Some(a) => dst = Some(a.toString())
                case None => dst = None
            }
        } else {
            dst = originalDst(sock)
        }
        if (dst.isNone()) {
            try { sock.close() } catch (_: Exception) {}
            return
        }
        let target = dst.getOrThrow()
        if (this.tproxy && target == this.Address()) {
            try { sock.close() } catch (_: Exception) {}
            return
        }
        let md = constant.Metadata()
        md.NetWork = constant.NetWork.TCP
        md.Type = if (this.tproxy) { constant.Type.TPROXY } else { constant.Type.REDIR }
        md.SetRemoteAddress(target)
        inbound.ApplyAdditions(md, this.additions)
        let wrapped = net.SysTCPConn(sock)
        inbound.ApplyAdditions(md, [inbound.WithSrcAddr(wrapped.RemoteAddr())])
        this.tunnel.HandleTCPConn(wrapped, md)
    }

    public func RawAddress(): String {
        return this.bindText
    }

    public func Address(): String {
        match (this.srv.localAddress as IPSocketAddress) {
            case Some(a) => return a.toString()
            case None => return this.bindText
        }
    }

    public func Close(): Unit {
        lock.lock()
        try {
            running = false
            try { this.srv.close() } catch (_: Exception) {}
        } finally {
            lock.unlock()
        }
    }
}

public func NewRedir(listen: String, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    return newAt(listen, tunnel, additions, false)
}

public func NewTproxy(listen: String, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    return newAt(listen, tunnel, additions, true)
}

func newAt(listen: String, tunnel: constant.Tunnel, additions: Array<inbound.Addition>,
    tproxy: Bool): (Option<Listener>, Option<Exception>) {
    let hp = try { net.SplitHostPort(listen) } catch (e: Exception) {
        return (None, Some(e))
    }
    var host = hp.Host
    if (host == "") {
        host = "0.0.0.0"
    }
    let portOpt = Int64.tryParse(hp.Port)
    if (portOpt.isNone()) {
        return (None, Some(Exception("invalid listen port: ${listen}")))
    }
    let l = Listener(IPSocketAddress(IPAddress.parse(host), UInt16(portOpt.getOrThrow())),
        listen, tunnel, additions, tproxy)
    if (let Some(e) <- l.Start()) {
        return (None, Some(e))
    }
    log.Infoln("${if (tproxy) { "TPROXY" } else { "REDIR" }} listening at: ${l.Address()}")
    return (Some(l), None)
}
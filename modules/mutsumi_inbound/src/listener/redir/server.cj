package mutsumi_inbound.listener.redir

// Linux REDIRECT / TPROXY TCP 入站（对齐 mihomo listener/redir）：
//   - redir：getsockopt(SOL_IP, SO_ORIGINAL_DST=80) 取 NAT 前目标；
//   - tproxy：监听 socket 设 IP_TRANSPARENT 后 bind，accept 后 localAddress 即原目标。
// 数据面走原生非阻塞 POSIX TCP（mutsumi_base.common.net.NativeTcp*），
// 不经 std.net TcpSocket，避免 MCC_AcquireRawData 崩溃。
// UDP 版本需要 recvmsg ancillary data，std.net 未暴露 [-]。
//
import std.convert.*
import std.net.{IPAddress, IPSocketAddress}
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_log.log

public class Listener <: constant.Listener {
    private let bindAddr: IPSocketAddress
    private let bindText: String
    private let tunnel: constant.Tunnel
    private let additions: Array<inbound.Addition>
    private let tproxy: Bool
    private let lock: Mutex = Mutex()
    private var running: Bool = true
    private var srv: Option<net.NativeTcpListener> = None

    init(bind: IPSocketAddress, text: String, tunnel: constant.Tunnel,
        additions: Array<inbound.Addition>, tproxy: Bool) {
        this.bindAddr = bind
        this.bindText = text
        this.tunnel = tunnel
        this.additions = additions
        this.tproxy = tproxy
    }

    func Start(): Option<Exception> {
        let ip = netip.MustParseAddr(this.bindAddr.address.toString())
        let port = this.bindAddr.port
        let (fdRes, serr) = net.NtcCreateSocket(ip)
        if (serr.isSome()) {
            return serr
        }
        let fd = fdRes
        let _ = net.NtcSetInt(fd, 1, 2, 1) // SO_REUSEADDR
        if (this.tproxy) {
            net.NtcEnableTransparent(fd)
        }
        if (let Some(e) <- net.NtcBind(fd, ip, port)) {
            net.NtcCloseRaw(fd)
            return Some(e)
        }
        if (let Some(e) <- net.NtcListen(fd, 1024)) {
            net.NtcCloseRaw(fd)
            return Some(e)
        }
        let (slotOpt, rerr) = net.EpollReactor.shared.Register(fd)
        if (rerr.isSome()) {
            net.NtcCloseRaw(fd)
            return rerr
        }
        this.srv = Some(net.NativeTcpListener(fd, slotOpt.getOrThrow()))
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
            let ln = match (this.srv) {
                case Some(s) => s
                case None => break
            }
            var accepted: Option<net.Conn> = None
            try {
                accepted = Some(ln.Accept())
            } catch (_: Exception) {
                lock.lock()
                let stillAlive = running
                lock.unlock()
                if (!stillAlive) {
                    break
                }
                continue
            }
            let sock = accepted.getOrThrow()
            spawn { handle(sock) }
        }
    }

    private func handle(sock: net.Conn): Unit {
        var dst: Option<String> = None
        if (this.tproxy) {
            dst = Some(sock.LocalAddr().toString())
        } else {
            match (sock as net.NativeTcpConn) {
                case Some(nc) =>
                    dst = net.NtcGetOriginalDst(nc.Fd())
                case None =>
                    dst = None
            }
        }
        if (dst.isNone()) {
            try { sock.Close() } catch (_: Exception) {}
            return
        }
        let target = dst.getOrThrow()
        if (this.tproxy && target == this.Address()) {
            try { sock.Close() } catch (_: Exception) {}
            return
        }
        let md = constant.Metadata()
        md.NetWork = constant.NetWork.TCP
        md.Type = if (this.tproxy) { constant.Type.TPROXY } else { constant.Type.REDIR }
        md.SetRemoteAddress(target)
        inbound.ApplyAdditions(md, this.additions)
        inbound.ApplyAdditions(md, [inbound.WithSrcAddr(sock.RemoteAddr())])
        this.tunnel.HandleTCPConn(sock, md)
    }

    public func RawAddress(): String {
        return this.bindText
    }

    public func Address(): String {
        match (this.srv) {
            case Some(s) => return s.Addr().toString()
            case None => return this.bindText
        }
    }

    public func Close(): Unit {
        lock.lock()
        try {
            running = false
            match (this.srv) {
                case Some(s) =>
                    try { s.Close() } catch (_: Exception) {}
                case None =>
                    ()
            }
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

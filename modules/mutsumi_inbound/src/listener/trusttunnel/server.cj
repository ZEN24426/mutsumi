package mutsumi_inbound.listener.trusttunnel

// TrustTunnel 服务端（HTTP/2 CONNECT over TLS）：
// :authority = 目标地址，proxy-authorization = Basic user:password；
// 200 之后同一 h2 流双向承载 TCP 字节流。UDP `_udp2`/ICMP 未实现。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.net.{IPAddress, IPSocketAddress}
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.base64
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.http2
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_log.log

func parseBasicAuth(auth: String): Option<(String, String)> {
    if (!auth.startsWith("Basic ")) {
        return None
    }
    let b = auth[6..auth.size].toArray()
    let decoded = try { base64.StdEncoding.decode(String.fromUtf8(b)) } catch (_: Exception) {
        return None
    }
    let text = String.fromUtf8(decoded)
    let idxOpt = text.indexOf(":")
    if (idxOpt.isNone()) {
        return None
    }
    let idx = idxOpt.getOrThrow()
    return Some((text[0..idx], text[idx + 1..text.size]))
}

public class Listener <: constant.Listener {
    private let bindAddr: IPSocketAddress
    private let text: String
    private let tunnel: constant.Tunnel
    private let additions: Array<inbound.Addition>
    private let users: HashMap<String, String>
    private let tlsCfg: tls.TLSConfig
    private let lock: Mutex = Mutex()
    private var running: Bool = true
    private var srv: Option<net.NativeTcpListener> = None

    init(bind: IPSocketAddress, text: String, tunnel: constant.Tunnel,
        additions: Array<inbound.Addition>, users: HashMap<String, String>,
        tlsCfg: tls.TLSConfig) {
        this.bindAddr = bind
        this.text = text
        this.tunnel = tunnel
        this.additions = additions
        this.users = users
        this.tlsCfg = tlsCfg
    }

    func Start(): Option<Exception> {
        let ip = netip.MustParseAddr(this.bindAddr.address.toString())
        let (lnOpt, lerr) = net.NativeTcp.Listen(ip, this.bindAddr.port, true, "", 0, 1024)
        match (lnOpt) {
            case Some(ln) =>
                this.srv = Some(ln)
            case None =>
                return lerr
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
            let ln = match (this.srv) {
                case Some(s) => s
                case None => break
            }
            var sockOpt: Option<net.Conn> = None
            try {
                sockOpt = Some(ln.Accept())
            } catch (_: Exception) {
                lock.lock()
                let stillAlive = running
                lock.unlock()
                if (!stillAlive) { break }
                continue
            }
            let sock = sockOpt.getOrThrow()
            spawn { handleConn(sock) }
        }
    }

    private func handleConn(wrapped: net.Conn): Unit {
        let (tlsOpt, terr) = tls.Server(wrapped, this.tlsCfg)
        if (terr.isSome()) {
            try { wrapped.Close() } catch (_: Exception) {}
            return
        }
        let tc = tlsOpt.getOrThrow()
        let (srvOpt, e) = http2.NewH2ServerEx(tc, { info: http2.H2RequestInfo, st: net.Conn =>
            handleStream(info, st)
        })
        if (e.isSome()) {
            try { tc.Close() } catch (_: Exception) {}
        }
        let _ = srvOpt
    }

    private func handleStream(info: http2.H2RequestInfo, st: net.Conn): Unit {
        if (info.method != "CONNECT") {
            try { st.Close() } catch (_: Exception) {}
            return
        }
        var user = ""
        match (parseBasicAuth(info.authorization)) {
            case Some((u, p)) =>
                let want = this.users.get(u)
                if (want.isNone() || want.getOrThrow() != p) {
                    try { st.Close() } catch (_: Exception) {}
                    return
                }
                user = u
            case None =>
                try { st.Close() } catch (_: Exception) {}
                return
        }
        if (info.authority == "_udp2" || info.authority == "") {
            try { st.Close() } catch (_: Exception) {}
            return
        }
        if (let Some(ss) <- (st as http2.ServerStream)) {
            ss.SendStatus(200)
        }
        let md = constant.Metadata()
        md.NetWork = constant.NetWork.TCP
        md.Type = constant.Type.TRUSTTUNNEL
        md.SetRemoteAddress(info.authority)
        md.InUser = user
        inbound.ApplyAdditions(md, this.additions)
        inbound.ApplyAdditions(md, [inbound.WithSrcAddr(st.RemoteAddr())])
        this.tunnel.HandleTCPConn(st, md)
    }

    public func RawAddress(): String {
        return this.text
    }

    public func Address(): String {
        match (this.srv) {
            case Some(s) => return s.Addr().toString()
            case None => return this.text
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

public func New(config: LC.TrustTunnelServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    let _ = lc
    let hp = try { net.SplitHostPort(config.Listen) } catch (e: Exception) {
        return (None, Some(e))
    }
    var host = hp.Host
    if (host == "") { host = "0.0.0.0" }
    let portOpt = Int64.tryParse(hp.Port)
    if (portOpt.isNone()) {
        return (None, Some(Exception("invalid trusttunnel listen port: ${config.Listen}")))
    }
    let tcfg = tls.TLSConfig()
    tcfg.CertificatePem = config.Certificate
    tcfg.KeyPem = config.PrivateKey
    if (config.ALPN.size > 0) {
        for (a in config.ALPN) {
            tcfg.NextProtos.add(a)
        }
    } else {
        tcfg.NextProtos.add("h2")
    }
    if (config.ClientAuthType != "" && config.ClientAuthType != "no-client-cert" &&
        config.ClientAuthCert != "") {
        tcfg.ClientCaPem = config.ClientAuthCert
    }
    let users = HashMap<String, String>()
    for ((u, p) in config.Users) {
        users.add(u, p)
    }
    let l = Listener(IPSocketAddress(IPAddress.parse(host), UInt16(portOpt.getOrThrow())),
        config.Listen, tunnel, additions, users, tcfg)
    if (let Some(e) <- l.Start()) {
        return (None, Some(e))
    }
    log.Infoln("TrustTunnel server listening at: ${config.Listen}")
    return (Some(l), None)
}
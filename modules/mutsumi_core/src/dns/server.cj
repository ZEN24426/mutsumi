// DNS 服务器（对照 mihomo dns/server.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.sockopt
import mutsumi_core.component.resolver
import mutsumi_contract.constant
import mutsumi_log.log

// dnsDefaultTTL Fake-IP/hosts 应答默认 TTL
let dnsDefaultTTL: UInt32 = 600

// serveDNS 统一应答处理（对照 serverHandler.ServeDNS）：
// 错误回 SERVFAIL；UDP 按 RequestUDPSize 截断（RFC 6891）；开启压缩
func serveDNS(service: resolver.Service, isUDP: Bool, r: dnsmsg.Msg): Option<dnsmsg.Msg> {
    let (msgOpt, err) = service.ServeMsg(context.Background(), r)
    if (err.isSome()) {
        let m = dnsmsg.Msg()
        m.SetRcode(r, dnsmsg.RcodeServerFailure)
        return Some(m)
    }
    match (msgOpt) {
        case Some(msg) =>
            if (isUDP) {
                // RFC 6891：适配客户端宣告的缓冲区大小，必要时置 TC 位；无 OPT 时 512
                msg.Truncate(resolver.RequestUDPSize(r))
            }
            msg.Compress = true
        case None =>
            ()
    }
    return msgOpt
}

// DnsUDPServer UDP DNS 服务器（对照 miekg D.Server{PacketConn}）
public class DnsUDPServer {
    private let pc: net.PacketConn
    private let service: resolver.Service

    public init(pc: net.PacketConn, service: resolver.Service) {
        this.pc = pc
        this.service = service
    }

    // ActivateAndServe 服务循环：读包 → 解包 → 处理 → 回写
    public func ActivateAndServe(): Unit {
        while (true) {
            let buf = Array<Byte>(65535, repeat: 0)
            let (n, addr, err) = pc.ReadFrom(buf, 0, 65535)
            if (err.isSome()) {
                return
            }
            if (n == 0) {
                continue
            }
            let data = buf[0..n].toArray()
            let svc = service
            let pcRef = pc
            spawn {
                serveUDPPacket(svc, pcRef, addr, data)
            }
        }
    }

    public func Shutdown(): Unit {
        pc.Close()
    }
}

// serveUDPPacket 处理单个 UDP 数据报
func serveUDPPacket(service: resolver.Service, pc: net.PacketConn, addr: net.Addr, data: Array<Byte>): Unit {
    let req = dnsmsg.Msg()
    try {
        req.Unpack(data)
    } catch (e: Exception) {
        return
    }
    let respOpt = serveDNS(service, true, req)
    match (respOpt) {
        case Some(resp) =>
            let out = resp.Pack()
            pc.WriteTo(out, 0, out.size, addr)
        case None =>
            ()
    }
}

// DnsTCPServer TCP DNS 服务器（对照 miekg D.Server{Listener}）
public class DnsTCPServer {
    private let l: net.Listener
    private let service: resolver.Service

    public init(l: net.Listener, service: resolver.Service) {
        this.l = l
        this.service = service
    }

    // ActivateAndServe 服务循环：Accept → 每连接一个线程
    public func ActivateAndServe(): Unit {
        while (true) {
            let conn: net.Conn
            try {
                conn = l.Accept()
            } catch (e: Exception) {
                return
            }
            let svc = service
            spawn {
                handleTCPConn(svc, conn)
            }
        }
    }

    public func Shutdown(): Unit {
        l.Close()
    }
}

// handleTCPConn 处理一条 TCP 连接（RFC 1035：2 字节长度前缀帧循环）
func handleTCPConn(service: resolver.Service, conn: net.Conn): Unit {
    try {
        handleTCPConnLoop(service, conn)
    } finally {
        conn.Close()
    }
}

func handleTCPConnLoop(service: resolver.Service, conn: net.Conn): Unit {
    while (true) {
        let lenBuf = Array<Byte>(2, repeat: 0)
        let (_, err) = io.ReadFull(conn, lenBuf, 0, 2)
        if (err.isSome()) {
            return
        }
        let length = (Int64(lenBuf[0]) << 8) | Int64(lenBuf[1])
        if (length == 0) {
            return
        }
        let msgBuf = Array<Byte>(length, repeat: 0)
        let (_, err2) = io.ReadFull(conn, msgBuf, 0, length)
        if (err2.isSome()) {
            return
        }

        let req = dnsmsg.Msg()
        try {
            req.Unpack(msgBuf)
        } catch (e: Exception) {
            return
        }

        let respOpt = serveDNS(service, false, req)
        match (respOpt) {
            case Some(resp) =>
                let out = resp.Pack()
                // 2 字节长度前缀 + payload
                let framed = Array<Byte>(out.size + 2, repeat: 0)
                framed[0] = UInt8((out.size >> 8) & 0xFF)
                framed[1] = UInt8(out.size & 0xFF)
                for (i in 0..out.size) {
                    framed[i + 2] = out[i]
                }
                let (_, werr) = conn.Write(framed, 0, framed.size)
                if (werr.isSome()) {
                    return
                }
            case None =>
                ()
        }
    }
}

// Server DNS 服务器组合（对照 Go Server）
public class Server {
    public var service: Option<resolver.Service> = None
    public var tcpServer: Option<DnsTCPServer> = None
    public var udpServer: Option<DnsUDPServer> = None

    public init() {}

    public func SetService(service: resolver.Service): Unit {
        this.service = Some(service)
    }
}

// 包级状态（对照 Go package var address/server）
public var address: String = ""
public var server: Server = Server()

// ReCreateServer 重建 DNS 服务器（对照 Go ReCreateServer）
public func ReCreateServer(addr: String, lc: Option<constant.InboundListenConfig>, service: Option<resolver.Service>): Unit {
    if (addr == address && service.isSome()) {
        server.SetService(service.getOrThrow())
        return
    }

    match (server.tcpServer) {
        case Some(t) =>
            t.Shutdown()
        case None =>
            ()
    }
    server.tcpServer = None

    match (server.udpServer) {
        case Some(u) =>
            u.Shutdown()
        case None =>
            ()
    }
    server.udpServer = None

    server.service = None
    address = ""
    // 即使未配置 dns.listen，也要保留 service 供 TUN DNS（如 OHOS 172.19.0.2）使用。
    if (let Some(svc0) <- service) {
        server.SetService(svc0)
    }

    if (addr == "" || lc.isNone() || service.isNone()) {
        return
    }

    var port = ""
    try {
        let hp = net.SplitHostPort(addr)
        port = hp.Port
    } catch (e: Exception) {
        return
    }
    if (port == "0" || port == "") {
        return
    }

    address = addr
    let svc = service.getOrThrow()
    let lcVal = lc.getOrThrow()
    server = Server()
    server.service = Some(svc)

    spawn {
        let p: net.PacketConn
        try {
            p = lcVal.ListenPacket(context.Background(), "udp", addr)
        } catch (e: Exception) {
            log.Errorln("Start DNS server(UDP) error: ${e.toString()}")
            return
        }

        match (sockopt.UDPReuseaddr(p)) {
            case Some(err) =>
                log.Warnln("Failed to Reuse UDP Address: ${err.toString()}")
            case None =>
                ()
        }

        log.Infoln("DNS server(UDP) listening at: ${p.LocalAddr().toString()}")
        let udpSrv = DnsUDPServer(p, svc)
        server.udpServer = Some(udpSrv)
        udpSrv.ActivateAndServe()
    }

    spawn {
        let l: net.Listener
        try {
            l = lcVal.Listen(context.Background(), "tcp", addr)
        } catch (e: Exception) {
            log.Errorln("Start DNS server(TCP) error: ${e.toString()}")
            return
        }

        log.Infoln("DNS server(TCP) listening at: ${l.Addr().toString()}")
        let tcpSrv = DnsTCPServer(l, svc)
        server.tcpServer = Some(tcpSrv)
        tcpSrv.ActivateAndServe()
    }
}


// ServeTunDNS：TUN DNS 劫持入口（OHOS 172.19.0.2 / Linux tun 地址）。
// 返回打包后的 DNS 响应；无可用 service 或报文非法时返回 None。
public func ServeTunDNS(payload: Array<Byte>): Option<Array<Byte>> {
    let svcOpt = server.service
    if (svcOpt.isNone()) {
        return None
    }
    let req = dnsmsg.Msg()
    try {
        req.Unpack(payload)
    } catch (_: Exception) {
        return None
    }
    match (serveDNS(svcOpt.getOrThrow(), true, req)) {
        case Some(resp) =>
            let out = resp.Pack()
            if (out.size == 0) { return None }
            return Some(out)
        case None =>
            return None
    }
}

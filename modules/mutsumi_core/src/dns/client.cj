// UDP/TCP DNS 客户端（对照 mihomo dns/client.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_core.component.resolver
import mutsumi_contract.constant
import mutsumi_log.log
import mutsumi_core.tunnel
import std.collection.HashMap

// 对照 Go dns/dialer.go：RespectRules 常量转发 tunnel.DnsRespectRules
// （保持 config.cj / verify 对 dns.DnsRespectRules 的引用不变）
public const DnsRespectRules: String = tunnel.DnsRespectRules

// Client 裸 UDP/TCP 传输客户端
public class Client <: DnsClient {
    let port: String
    let host: String
    let dialer: tunnel.DNSDialer
    let schema: String

    public init(host!: String, port!: String, dialer!: tunnel.DNSDialer, schema!: String) {
        this.port = port
        this.host = host
        this.dialer = dialer
        this.schema = schema
    }

    // Address implements DnsClient
    public func Address(): String {
        return "${schema}://" + net.JoinHostPort(host, port)
    }

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        var network = "udp"
        if (schema != "udp") {
            network = "tcp"
        }

        let addr = net.JoinHostPort(host, port)
        let (connOpt, derr) = dialer.DialContext(ctx, network, addr)
        if (derr.isSome()) {
            return (None, derr)
        }
        let conn = connOpt.getOrThrow()

        // miekg/dns ExchangeContext 不响应 ctx cancel；对照 Go 用 AsyncResult 模拟 chan + select
        let ch = AsyncResult<ExchangeResult>()
        let c = this
        let net0 = network
        spawn {
            // D.Client{UDPSize: 4096, Timeout: 5s}
            let (msg0, err0) = c.exchangeOnce(conn, m, net0, 4096, 5000)

            // Resolvers MUST resend queries over TCP if they receive a truncated
            // UDP response (with TC=1 set)!
            var finalMsg = msg0
            var finalErr = err0
            match (msg0) {
                case Some(mm) =>
                    if (mm.Truncated && net0 == "udp") {
                        log.Debugln("[DNS] Truncated reply from ${c.host}:${c.port} for ${m.Question[0].toString()} over UDP, retrying over TCP")
                        let (tcpConnOpt, terr) = c.dialer.DialContext(ctx, "tcp", addr)
                        match (tcpConnOpt) {
                            case Some(tcpConn) =>
                                let (mm2, err2) = c.exchangeOnce(tcpConn, m, "tcp", 4096, 5000)
                                tcpConn.Close()
                                finalMsg = mm2
                                finalErr = err2
                            case None =>
                                finalErr = terr
                        }
                    }
                case None =>
                    ()
            }
            conn.Close()
            ch.set(ExchangeResult(finalMsg, finalErr))
        }

        // 对照 Go select{<-ctx.Done(), <-ch}
        while (true) {
            if (ctx.Done()) {
                return (None, ctx.Err())
            }
            let (v, ended) = ch.waitTimeout(Duration.millisecond * 100)
            if (ended) {
                match (v) {
                    case Some(ret) =>
                        return (ret.Msg, ret.Err)
                    case None =>
                        return (None, None)
                }
            }
        }
        return (None, None)
    }

    public func ResetConnection(): Unit {}

    // exchangeOnce 对照 miekg D.Client.ExchangeWithConn（UDPSize/Timeout 语义）
    func exchangeOnce(conn: net.Conn, m: dnsmsg.Msg, network: String, udpSize: Int64, timeoutMs: Int64): (Option<dnsmsg.Msg>, Option<Exception>) {
        let out = m.Pack()
        var buf = out
        if (network != "udp") {
            // TCP：2 字节长度前缀
            let l = UInt16(out.size)
            buf = Array<UInt8>(out.size + 2, { i =>
                if (i == 0) {
                    UInt8((l >> 8) & 0xFF)
                } else if (i == 1) {
                    UInt8(l & 0xFF)
                } else {
                    out[i - 2]
                }
            })
        }
        let (_, werr) = conn.Write(buf, 0, buf.size)
        if (werr.isSome()) {
            return (None, werr)
        }

        conn.SetReadDeadline(nowMs() + timeoutMs)
        if (network == "udp") {
            // UDP：裸读 udpSize；ID 不匹配继续读（对照 miekg readTimeout 循环）
            let rbuf = Array<UInt8>(udpSize, repeat: 0)
            while (true) {
                let (n, rerr) = conn.Read(rbuf, 0, udpSize)
                if (rerr.isSome()) {
                    return (None, rerr)
                }
                let resp = dnsmsg.Msg()
                var unpackErr: Option<Exception> = None
                try {
                    resp.Unpack(rbuf[0..n])
                } catch (e: Exception) {
                    unpackErr = Some(e)
                }
                match (unpackErr) {
                    case Some(e) =>
                        return (None, Some(e))
                    case None =>
                        ()
                }
                if (resp.Id == m.Id) {
                    return (Some(resp), None)
                }
                // ID 不匹配：可能是迟到响应，丢弃后继续读
            }
        } else {
            return exchangeTcpStreamRead(conn, m)
        }
        return (None, None) // 不可达：UDP 分支为无限读循环
    }
}

// exchangeTcpStreamRead TCP 侧读回半程（帧已写出后）：2 字节长度帧 + Unpack。
// Client（tcp schema）与 dnsOverTLS（连接复用）共用（第三十四批提取）。
func exchangeTcpStreamRead(conn: net.Conn, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
    // TCP：2 字节长度帧
    let lbuf = Array<UInt8>(2, repeat: 0)
    let (_, ferr) = io.ReadFull(conn, lbuf, 0, 2)
    if (ferr.isSome()) {
        return (None, ferr)
    }
    let length = Int64(lbuf[0]) * 256 + Int64(lbuf[1])
    if (length <= 0) {
        return (None, Some(Exception("dns: invalid tcp frame length")))
    }
    let mbuf = Array<UInt8>(length, repeat: 0)
    let (_, merr) = io.ReadFull(conn, mbuf, 0, length)
    if (merr.isSome()) {
        return (None, merr)
    }
    let resp = dnsmsg.Msg()
    try {
        resp.Unpack(mbuf)
    } catch (e: Exception) {
        return (None, Some(e))
    }
    return (Some(resp), None)
}

// NewClient 对照 Go newClient（netType tcp* → schema tcp，其余 udp）
public func NewClient(
    addr: String,
    r: Option<resolver.Resolver>,
    netType: String,
    params: HashMap<String, String>,
    proxyAdapter: Option<constant.ProxyAdapter>,
    proxyName: String,
): Client {
    let hp = net.SplitHostPort(addr)
    let schema = if (netType.startsWith("tcp")) {
        "tcp"
    } else {
        "udp"
    }
    return Client(host: hp.Host, port: hp.Port, dialer: tunnel.NewDNSDialer(r, proxyAdapter, proxyName), schema: schema)
}

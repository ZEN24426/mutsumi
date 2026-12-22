// DNS over TLS 客户端（对照 mihomo dns/dot.go，第三十四批复活）。
//
// 实现要点：
//   - RFC 7858：TCP 长度帧 + TLS 包装；连接 LIFO 池复用（maxOldDotConns=8），
//     旧连接交换失败自动重拨一次（对照 dot.go ExchangeContext retry loop）
//   - ctx 取消语义：AsyncResult + 轮询（与 client.cj 同模式）
//   - TLS：mutsumi_core.component.tls.Client（批 32 上线），SNI=host
//
// 差异（[-]）：
//   - ca.GetTLSConfig 未移植：直接构造 TLSConfig（ServerName/SkipCertVerify/NameCertVerify）；
//     name-cert-verify（批 106：tls.TLSConfig.NameCertVerify）
//   - 无 runtime finalizer：Close 显式调用清池
//   - 连接池用 ArrayList + std.sync.Mutex 替代 deque.Deque（未移植，行为等价）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.net
import mutsumi_core.component.resolver
import mutsumi_core.component.tls
import mutsumi_contract.constant
import mutsumi_core.tunnel
import std.collection.{ArrayList, HashMap}
import std.sync.Mutex

const maxOldDotConns = 8

// dnsOverTLS RFC 7858 DNS over TLS 客户端。
public class dnsOverTLS <: DnsClient {
    let port: String
    let host: String
    let dialer: tunnel.DNSDialer
    var skipCertVerify: Bool = false
    var nameCertVerify: String = ""
    var disableReuse: Bool = false

    let access: Mutex
    let connections: ArrayList<net.Conn> // LIFO 复用池（队尾 PopBack）

    init(host!: String, port!: String, dialer!: tunnel.DNSDialer) {
        this.host = host
        this.port = port
        this.dialer = dialer
        this.access = Mutex()
        this.connections = ArrayList<net.Conn>()
    }

    // Address implements DnsClient
    public func Address(): String {
        return "tls://" + net.JoinHostPort(host, port)
    }

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        // miekg/dns ExchangeContext 不响应 ctx cancel；对照 Go 用 AsyncResult 模拟 chan + select
        let ch = AsyncResult<ExchangeResult>()
        let c = this
        spawn {
            var msg: Option<dnsmsg.Msg> = None
            var err: Option<Exception> = None
            while (true) { // retry loop；仅旧连接失败时重试
                if (ctx.Done()) {
                    err = ctx.Err()
                    break
                }

                var connOpt: Option<net.Conn> = None
                var isOldConn = true
                if (!c.disableReuse) {
                    c.access.lock()
                    if (c.connections.size > 0) {
                        connOpt = c.connections.remove(at: c.connections.size - 1)
                    }
                    c.access.unlock()
                }

                match (connOpt) {
                    case None =>
                        let (dc, de) = c.dialTLS(ctx)
                        if (de.isSome()) {
                            err = de
                            break
                        }
                        connOpt = dc
                        isOldConn = false
                    case Some(_) =>
                        ()
                }
                let conn = connOpt.getOrThrow()

                let (m0, e0) = c.exchangeConn(conn, m)
                match (e0) {
                    case Some(e) =>
                        conn.Close()
                        if (isOldConn) { // 旧连接失败：重拨重试
                            continue
                        }
                        msg = None
                        err = Some(e)
                        break
                    case None =>
                        msg = m0
                        if (!c.disableReuse) {
                            c.access.lock()
                            if (c.connections.size >= maxOldDotConns) {
                                let old = c.connections.remove(at: 0)
                                spawn { old.Close() } // 异步关闭不阻塞当前任务
                            }
                            c.connections.add(conn)
                            c.access.unlock()
                        } else {
                            conn.Close()
                        }
                        break
                }
            }
            ch.set(ExchangeResult(msg, err))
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

    // exchangeConn 单次帧交换（TCP 2 字节长度帧，UDPSize=4096/Timeout=5s 语义同 client.cj）
    func exchangeConn(conn: net.Conn, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        let out = m.Pack()
        let l = UInt16(out.size)
        let buf = Array<UInt8>(out.size + 2, { i =>
            if (i == 0) {
                UInt8((l >> 8) & 0xFF)
            } else if (i == 1) {
                UInt8(l & 0xFF)
            } else {
                out[i - 2]
            }
        })
        let (_, werr) = conn.Write(buf, 0, buf.size)
        if (werr.isSome()) {
            return (None, werr)
        }
        conn.SetReadDeadline(nowMs() + 5000)
        return exchangeTcpStreamRead(conn, m)
    }

    // dialTLS TCP 拨号 + TLS 包装（对照 dot.go dialContext；tls.Client 内完成握手）
    func dialTLS(ctx: context.Context): (Option<net.Conn>, Option<Exception>) {
        let (connOpt, derr) = dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
        if (derr.isSome()) {
            return (None, derr)
        }
        let conn = connOpt.getOrThrow()
        let cfg = tls.TLSConfig()
        // 上游 tls.Client 不看 ctx，DoT 握手本身没有截止；本端沿用调用方 ctx 上
        // 已有的截止时间（dns/resolver.cj 每次 exchange 都挂 DefaultDNSTimeout），
        // 只截"握手挂死"这一种情况，不去发明上游没有的新超时值。
        if (let Some(dl) <- ctx.Deadline()) {
            let left = dl.toMilliseconds() - nowMs()
            if (left > 0) {
                cfg.HandshakeTimeoutMs = left
            }
        }
        cfg.ServerName = host
        cfg.InsecureSkipVerify = skipCertVerify
        cfg.NameCertVerify = nameCertVerify
        let (tlsOpt, terr) = tls.Client(conn, cfg)
        if (terr.isSome()) {
            conn.Close()
            return (None, terr)
        }
        return (Some(tlsOpt.getOrThrow()), None)
    }

    public func ResetConnection(): Unit {
        if (!disableReuse) {
            access.lock()
            while (connections.size > 0) {
                let old = connections.remove(at: 0)
                spawn { old.Close() }
            }
            access.unlock()
        }
    }

    public func Close(): Unit {
        ResetConnection()
    }
}

// NewDoTClient 对照 Go newDoTClient（params：skip-cert-verify/disable-reuse）。
public func NewDoTClient(
    addr: String,
    r: Option<resolver.Resolver>,
    params: HashMap<String, String>,
    proxyAdapter: Option<constant.ProxyAdapter>,
    proxyName: String,
): dnsOverTLS {
    let hp = net.SplitHostPort(addr)
    let c = dnsOverTLS(host: hp.Host, port: hp.Port, dialer: tunnel.NewDNSDialer(r, proxyAdapter, proxyName))
    if (params.get("skip-cert-verify") == "true") {
        c.skipCertVerify = true
    }
    if (let Some(ncv) <- params.get("name-cert-verify")) {
        c.nameCertVerify = ncv
    }
    if (params.get("disable-reuse") == "true") {
        c.disableReuse = true
    }
    return c
}

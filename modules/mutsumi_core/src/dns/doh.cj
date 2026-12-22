// DNS over HTTPS 客户端（对照 mihomo dns/doh.go，第三十四批复活）。
//
// 实现要点：
//   - RFC 8484：HTTP GET + "?dns=" base64url(RawURLEncoding 无填充) 查询参数；
//     wire 层 DNS ID 置 0（缓存友好），应答 Id 校验后恢复原值
//   - 手写 HTTP/1.1 客户端（Connection: close，单次连接不复用）
//   - TLS：mutsumi_core.component.tls.Client（批 32 上线），SNI=URL hostname
//
// 差异（[-]）：
//   - 上游 net/http + HTTP/2 连接复用/HTTP/3(QUIC) 未移植：本实现固定
//     HTTP/1.1 + Connection: close，preferH3/h3 参数解析后忽略
//   - ca.GetTLSConfig 未移植：直接构造 TLSConfig（含批 106 name-cert-verify）
//   - 上游 dialTimeout=10s 同时喂给拨号 ctx 与 http.Transport.TLSHandshakeTimeout；
//     本端拨号 ctx 侧沿用调用方，握手侧用同名常量 DoHDialTimeoutMs（批 153）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.url
import mutsumi_base.common.base64
import mutsumi_core.component.resolver
import mutsumi_core.component.http2
import mutsumi_core.component.quic
import mutsumi_core.component.tls
import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_core.tunnel
import std.collection.{ArrayList, HashMap}
import std.net.{IPAddress, IPSocketAddress}
import std.sync.Mutex
import std.convert.*

// 对齐上游 dns/doh.go:39 dialTimeout = 10 * time.Second（同文件 :396 用作
// TLSHandshakeTimeout）。对端只 accept 不回 TLS 记录时，没有这个截止会让
// DNS 解析协程永久挂住。
let DoHDialTimeoutMs: Int64 = 10000

// dnsOverHTTPS RFC 8484 DNS over HTTPS 客户端（HTTP/1.1 over TLS）。
public class dnsOverHTTPS <: DnsClient {
    // 完整 URL（Address() 返回；对照 Go doh.addr = u.String()）
    let addr: String
    // 拨号目标 host:port（http 默认 80 / https 默认 443）
    let dialHost: String
    // 请求路径（空 → "/"）
    let urlPath: String
    // SNI（hostname，无端口）
    let sniHost: String
    let useTLS: Bool
    let dialer: tunnel.DNSDialer
    var skipCertVerify: Bool = false
    var nameCertVerify: String = ""
    // HTTP/2 连接复用（DoH h2）
    var h2Session: Option<http2.H2Client> = None
    let h2Lock: Mutex = Mutex()
    // HTTP/3（QUIC）连接复用
    var preferH3: Bool = false
    var h3Session: Option<quic.QuicClient> = None
    var h3Client: Option<quic.H3Client> = None
    let h3Lock: Mutex = Mutex()

    init(addr!: String, dialHost!: String, urlPath!: String, sniHost!: String,
        useTLS!: Bool, dialer!: tunnel.DNSDialer) {
        this.addr = addr
        this.dialHost = dialHost
        this.urlPath = urlPath
        this.sniHost = sniHost
        this.useTLS = useTLS
        this.dialer = dialer
    }

    // Address implements DnsClient
    public func Address(): String {
        return addr
    }

    private func ensureH3(ctx: context.Context): Bool {
        match (this.h3Session) {
            case Some(q) =>
                if (!q.IsClosed()) {
                    return true
                }
            case None => ()
        }
        this.h3Session = None
        this.h3Client = None
        let hp = net.SplitHostPort(this.dialHost)
        var ipText = hp.Host
        match (netip.ParseAddr(hp.Host)) {
            case Some(ip) => ipText = ip.toString()
            case None =>
                let (ip, err) = resolver.ResolveIPWithResolver(ctx, hp.Host, None)
                if (err.isSome() || !ip.IsValid()) {
                    return false
                }
                ipText = ip.toString()
        }
        let portOpt = Int64.tryParse(hp.Port)
        if (portOpt.isNone()) {
            return false
        }
        let qopts = quic.QuicClientOptions()
        qopts.serverName = this.sniHost
        qopts.alpn = "h3"
        qopts.verify = !this.skipCertVerify
        let q = quic.QuicClient(qopts)
        if (let Some(_) <- q.Dial(IPSocketAddress(IPAddress.parse(ipText),
            UInt16(portOpt.getOrThrow())))) {
            return false
        }
        this.h3Client = Some(quic.H3Client(q))
        this.h3Session = Some(q)
        return true
    }

    private func exchangeH3(ctx: context.Context, wire: Array<UInt8>,
        id: UInt16): Option<dnsmsg.Msg> {
        this.h3Lock.lock()
        try {
            if (!ensureH3(ctx)) {
                return None
            }
            let client = this.h3Client.getOrThrow()
            let q = base64.RawURLEncoding.encode(wire)
            let path = if (urlPath == "") { "/" } else { urlPath }
            let reqPath = "${path}?dns=${q}"
            let hs = [
                quic.H3Header(":method", "GET"),
                quic.H3Header(":scheme", "https"),
                quic.H3Header(":authority", this.dialHost),
                quic.H3Header(":path", reqPath),
                quic.H3Header("accept", "application/dns-message")
            ]
            match (client.Request(hs)) {
                case Some(sid) =>
                    match (client.ReadResponse(sid, 5000)) {
                        case Some(r) =>
                            if (r.status != 200) {
                                return None
                            }
                            let resp = dnsmsg.Msg()
                            try {
                                resp.Unpack(r.body)
                            } catch (_: Exception) {
                                return None
                            }
                            resp.Id = id
                            return Some(resp)
                        case None =>
                            return None
                    }
                case None =>
                    return None
            }
        } finally {
            this.h3Lock.unlock()
        }
    }

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        // RFC 8484：DNS ID 置 0 最大化 HTTP 缓存友好；应答恢复原值
        // （上游 m.Copy() 防篡改调用方消息；本实现 pack 后立即恢复，等价且免拷贝）
        let id = m.Id
        m.Id = 0
        let wire = m.Pack()
        m.Id = id

        if (preferH3) {
            if (let Some(resp) <- exchangeH3(ctx, wire, id)) {
                return (Some(resp), None)
            }
        }

        let q = base64.RawURLEncoding.encode(wire)
        let path = if (urlPath == "") { "/" } else { urlPath }
        let reqPath = "${path}?dns=${q}"
        let reqLine = "GET ${reqPath} HTTP/1.1\r\n" +
            "Host: ${dialHost}\r\n" +
            "Accept: application/dns-message\r\n" +
            "User-Agent: \r\n" +
            "Connection: close\r\n" +
            "\r\n"

        // h2 连接复用：优先使用既有会话（多流）；失败则关闭并重建
        if (useTLS) {
            h2Lock.lock()
            let sessOpt = h2Session
            h2Lock.unlock()
            if (let Some(sess) <- sessOpt) {
                if (!sess.IsClosed()) {
                    let (stOpt, body, herr) = sess.Request(dialHost, reqPath, 5000)
                    if (herr.isNone()) {
                        let st = stOpt.getOrThrow()
                        if (st != 200) {
                            return (None, Some(Exception("doh: expected status 200, got ${st} from ${addr}")))
                        }
                        return unpackDoHResponse(body, id, addr)
                    }
                }
                h2Lock.lock()
                if (h2Session.isSome()) {
                    let cur = h2Session.getOrThrow()
                    if (cur.IsClosed() || true) {
                        h2Session = None
                    }
                }
                h2Lock.unlock()
                sess.Close()
            }
        }

        // 拨号（http 裸 TCP / https TLS 包装）。上游在 RoundTripper 的 DialContext 里
        // 用 context.WithTimeout(ctx, dialTimeout) 兜住连接阶段（dns/doh.go:391），
        // 握手截止则由 http.Transport.TLSHandshakeTimeout 负责（:396）。
        let (dialCtx, dialCancel) = context.WithTimeout(ctx, Duration.millisecond * DoHDialTimeoutMs)
        let (connOpt, derr) = dialer.DialContext(dialCtx, "tcp", dialHost)
        dialCancel()
        if (derr.isSome()) {
            return (None, derr)
        }
        var conn = connOpt.getOrThrow()
        if (useTLS) {
            let cfg = tls.TLSConfig()
            cfg.HandshakeTimeoutMs = DoHDialTimeoutMs
            cfg.ServerName = sniHost
            cfg.InsecureSkipVerify = skipCertVerify
            cfg.NameCertVerify = nameCertVerify
            cfg.NextProtos.add("h2")
            cfg.NextProtos.add("http/1.1")
            let (tlsOpt, terr) = tls.Client(conn, cfg)
            if (terr.isSome()) {
                conn.Close()
                return (None, terr)
            }
            conn = tlsOpt.getOrThrow()
            var proto = ""
            if (let Some(tc) <- (conn as tls.TlsConn)) {
                proto = tc.NegotiatedProtocol()
            }
            if (proto == "h2") {
                let sess = http2.H2Client(conn)
                h2Lock.lock()
                h2Session = Some(sess)
                h2Lock.unlock()
                let (stOpt, body, herr) = sess.Request(dialHost, reqPath, 5000)
                if (herr.isSome()) {
                    sess.Close()
                    h2Lock.lock()
                    h2Session = None
                    h2Lock.unlock()
                    return (None, herr)
                }
                let st = stOpt.getOrThrow()
                if (st != 200) {
                    return (None, Some(Exception("doh: expected status 200, got ${st} from ${addr}")))
                }
                return unpackDoHResponse(body, id, addr)
            }
        }

        let reqBytes = reqLine.toArray()
        let (_, werr) = conn.Write(reqBytes, 0, reqBytes.size)
        if (werr.isSome()) {
            conn.Close()
            return (None, werr)
        }

        // 读响应头至 \r\n\r\n（逐字节精确停止，body 不预读）
        conn.SetReadDeadline(nowMs() + 5000)
        let acc = ArrayList<Byte>()
        let one = Array<Byte>(1, repeat: 0)
        var headEnded = false
        while (acc.size < 8192) {
            let (n, rerr) = conn.Read(one, 0, 1)
            if (rerr.isSome() || n <= 0) {
                break
            }
            acc.add(one[0])
            let sz = acc.size
            if (sz >= 4 && acc[sz - 4] == 13 && acc[sz - 3] == 10 && acc[sz - 2] == 13 && acc[sz - 1] == 10) {
                headEnded = true
                break
            }
        }
        if (!headEnded) {
            conn.Close()
            return (None, Some(Exception("doh: malformed http response from ${addr}")))
        }
        let head = String.fromUtf8(acc.toArray())
        let lines = head.split("\r\n")
        if (lines.size < 1) {
            conn.Close()
            return (None, Some(Exception("doh: empty http response from ${addr}")))
        }

        // 状态行：HTTP/1.1 <code> <reason>
        let statusParts = lines[0].split(" ")
        if (statusParts.size < 2 || !statusParts[0].startsWith("HTTP/")) {
            conn.Close()
            return (None, Some(Exception("doh: malformed http status line from ${addr}: ${lines[0]}")))
        }
        var code: Int64 = -1
        try {
            code = Int64.parse(statusParts[1])
        } catch (e: Exception) {
            conn.Close()
            return (None, Some(Exception("doh: invalid http status code from ${addr}: ${statusParts[1]}")))
        }

        // Content-Length（缺省 0）
        var contentLength: Int64 = 0
        for (i in 1..lines.size) {
            let idx = lines[i].indexOf(":")
            if (idx.isNone()) {
                continue
            }
            let name = lines[i][0..idx.getOrThrow()].toAsciiLower()
            if (name == "content-length") {
                try {
                    contentLength = Int64.parse(lines[i][(idx.getOrThrow() + 1)..lines[i].size].trimAscii())
                } catch (e: Exception) {
                    conn.Close()
                    return (None, Some(Exception("doh: invalid content-length from ${addr}")))
                }
            }
        }

        if (code != 200) {
            conn.Close()
            return (None, Some(Exception("doh: expected status 200, got ${code} from ${addr}")))
        }

        // 读 body（Content-Length 定长；Connection: close 下服务端一次性写出）
        var body = Array<Byte>(0, repeat: 0)
        if (contentLength > 0) {
            body = Array<Byte>(contentLength, repeat: 0)
            let (_, berr) = io.ReadFull(conn, body, 0, contentLength)
            if (berr.isSome()) {
                conn.Close()
                return (None, Some(Exception("doh: short body from ${addr}: ${berr.getOrThrow().message}")))
            }
        }
        conn.Close()

        return unpackDoHResponse(body, id, addr)
    }

    public func ResetConnection(): Unit {
        h2Lock.lock()
        let sess = h2Session
        h2Session = None
        h2Lock.unlock()
        if (let Some(s) <- sess) {
            s.Close()
        }
    }

    public func Close(): Unit {
        ResetConnection()
    }
}

// unpackDoHResponse：wire Id 必须为 0，成功后恢复原 Id。
func unpackDoHResponse(body: Array<Byte>, id: UInt16,
    addr: String): (Option<dnsmsg.Msg>, Option<Exception>) {
    let resp = dnsmsg.Msg()
    try {
        resp.Unpack(body)
    } catch (e: Exception) {
        return (None, Some(Exception("doh: unpacking response from ${addr}: ${e.message}")))
    }
    if (resp.Id != 0) {
        return (None, Some(Exception("doh: response id mismatch from ${addr}")))
    }
    resp.Id = id
    return (Some(resp), None)
}

// NewDoHClient 对照 Go newDoHClient（params：skip-cert-verify；preferH3/h3 解析后忽略 [-]）。
public func NewDoHClient(
    addr: String,
    r: Option<resolver.Resolver>,
    preferH3: Bool,
    params: HashMap<String, String>,
    proxyAdapter: Option<constant.ProxyAdapter>,
    proxyName: String,
): dnsOverHTTPS {
    let u = url.Parse(addr)
    var port = "443"
    if (u.scheme == "http") {
        port = "80"
    }
    // host 默认端口补全（Go url.Parse 不补，http.Transport 按 scheme 补）
    var dialHost = u.host
    if (!u.host.contains(":") || (u.host.startsWith("[") && !u.host.contains("]:"))) {
        dialHost = net.JoinHostPort(u.Hostname(), port)
    }
    let sni = u.Hostname()
    let useTLS = u.scheme != "http"
    let c = dnsOverHTTPS(
        addr: addr,
        dialHost: dialHost,
        urlPath: u.path,
        sniHost: sni,
        useTLS: useTLS,
        dialer: tunnel.NewDNSDialer(r, proxyAdapter, proxyName),
    )
    c.preferH3 = preferH3 || params.get("h3") == "true"
    if (params.get("skip-cert-verify") == "true") {
        c.skipCertVerify = true
    }
    if (let Some(ncv) <- params.get("name-cert-verify")) {
        c.nameCertVerify = ncv
    }
    return c
}

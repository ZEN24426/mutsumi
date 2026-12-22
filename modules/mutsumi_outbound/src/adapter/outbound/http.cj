package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/http.go。
// 差异：
//   - TLS：StreamConnContext 已接 mutsumi_core.component.tls（批 33）：
//     SNI 空兜底 Server、SkipCertVerify 直映射、无 ALPN（上游
//     tls.Config 零值无 NextProtos）；[-] fingerprint/name-cert-verify/
//     certificate/private-key 字段保留解码不消费；
//   - [-] http.ReadResponse：标准库 HTTP 响应解析未移植。CONNECT 响应
//     逐字节读到 \r\n\r\n 为止（恰好停在响应头边界，后续目标数据仍由
//     原连接按序提供，等价 WarpConnWithBioReader 的正确性，牺牲少量
//     握手期吞吐），仅解析状态行状态码——CONNECT 隧道语义下响应体
//     不参与协议；
//   - Headers 解码经 structure.Decoder 的 HashMap 支持；
//   - shakeHandContext 的 N.SetupContextForConn [-]（direct.cj 先例）。

import std.collection.{ArrayList, HashMap}
import std.convert.*

import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_base.common.utils
import mutsumi_core.component.dialer
import mutsumi_contract.constant

public class Http <: Base {
    private let user: String
    private let pass: String
    private let option: HttpOption
    private let dialerV: constant.Dialer

    init(baseOpt: BaseOption, option: HttpOption, dOpts: Array<dialer.DialOption>) {
        super(baseOpt)
        this.user = option.UserName
        this.pass = option.Password
        this.option = option
        this.dialerV = option.Basic.NewDialer(dOpts)
    }

    // StreamConnContext implements C.ProxyAdapter
    public func StreamConnContext(ctx: context.Context, c: net.Conn, metadata: constant.Metadata): (net.Conn, Option<Exception>) {
        // 对照上游：tlsConfig 非空时先 tls.Client 握手再 CONNECT
        if (option.TLS) {
            var sni = option.Server
            if (option.SNI != "") {
                sni = option.SNI
            }
            let (conn, terr) = wrapTLSClient(c, sni, option.SkipCertVerify, emptyAlpn(),
                nameCertVerify: option.NameCertVerify,
                certPem: option.Certificate, keyPem: option.PrivateKey,
                fingerprint: option.Fingerprint)
            if (terr.isSome()) {
                return (c, terr)
            }
            let err = shakeHand(ctx, conn, metadata)
            if (err.isSome()) {
                return (conn, err)
            }
            return (conn, None)
        }
        let err = shakeHand(ctx, c, metadata)
        if (err.isSome()) {
            return (c, err)
        }
        return (c, None)
    }

    // DialContext implements C.ProxyAdapter
    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addrV)
        } catch (e: Exception) {
            throw Exception("${addrV} connect error: ${e.message}")
        }

        let (_, err) = StreamConnContext(ctx, c, metadata)
        if (err.isSome()) {
            safeConnClose(c, err)
            throw err.getOrThrow()
        }
        return NewConn(c, this)
    }

    // ProxyInfo implements C.ProxyAdapter
    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }

    // shakeHand：发 CONNECT + 读响应状态行（对照 Go shakeHandContext）。
    private func shakeHand(ctx: context.Context, c: net.Conn, metadata: constant.Metadata): Option<Exception> {
        let addr = metadata.RemoteAddress()
        var headerString = "CONNECT ${addr} HTTP/1.1\r\n"
        // tempHeaders：ArrayList 保序（Go map 迭代序随机，此处稳定序便于测试断言）
        let tempHeaders = ArrayList<(String, String)>()
        tempHeaders.add(("Host", addr))
        tempHeaders.add(("User-Agent", "Go-http-client/1.1"))
        tempHeaders.add(("Proxy-Connection", "Keep-Alive"))
        if (option.Headers.isSome()) {
            for ((k, v) in option.Headers.getOrThrow()) {
                tempHeaders.add((k, v))
            }
        }
        if (user != "" && pass != "") {
            tempHeaders.add(("Proxy-Authorization", "Basic ${StdEncoding.encode("${user}:${pass}".toArray())}"))
        }
        for ((k, v) in tempHeaders) {
            headerString += "${k}: ${v}\r\n"
        }
        headerString += "\r\n"

        let (_, werr) = c.Write(headerString.toArray(), 0, headerString.toArray().size)
        if (werr.isSome()) {
            return werr
        }

        return readConnectResponse(c)
    }

    // readConnectResponse：逐字节读响应头至 \r\n\r\n，解析状态行。
    // 8KB 上限防御恶意/异常服务端（Go bufio.Reader 默认 4KB 头上限）。
    private func readConnectResponse(c: net.Conn): Option<Exception> {
        let acc = ArrayList<Byte>()
        let one = Array<Byte>(1, repeat: 0)
        while (acc.size < 8192) {
            let (n, e) = c.Read(one, 0, 1)
            if (e.isSome()) {
                return e
            }
            if (n <= 0) {
                return Some(Exception("read connect response: connection closed"))
            }
            acc.add(one[0])
            let sz = acc.size
            if (sz >= 4 && acc[sz - 4] == 13 && acc[sz - 3] == 10 && acc[sz - 2] == 13 && acc[sz - 1] == 10) {
                break
            }
        }
        if (acc.size >= 8192) {
            return Some(Exception("read connect response: response header too long"))
        }

        // 状态行：HTTP/1.x <code> <reason>
        var lineEnd = acc.size
        for (i in 0..acc.size) {
            if (acc[i] == 13) { // \r
                lineEnd = i
                break
            }
        }
        let statusLine = utils.SafeFromUtf8(acc.toArray()[0..lineEnd])
        let parts = statusLine.split(" ")
        if (parts.size < 2) {
            return Some(Exception("malformed HTTP response: ${statusLine}"))
        }
        let codeOpt = Int64.tryParse(parts[1])
        if (codeOpt.isNone()) {
            return Some(Exception("malformed HTTP status: ${statusLine}"))
        }
        let code = codeOpt.getOrThrow()

        if (code == 200) { // http.StatusOK
            return None
        }
        if (code == 407) { // http.StatusProxyAuthRequired
            return Some(Exception("HTTP need auth"))
        }
        if (code == 405) { // http.StatusMethodNotAllowed
            return Some(Exception("CONNECT method not allowed by proxy"))
        }
        if (code >= 500) { // http.StatusInternalServerError
            return Some(Exception(statusLine))
        }
        return Some(Exception("can not connect remote err code: ${code}"))
    }
}

public func NewHttp(option: HttpOption): (Http, Option<Exception>) {
    // TLS 已接（批 33，StreamConnContext 运行时分支）
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.Http
    opt.ProviderName = option.Basic.ProviderName
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    // DialOptions 依赖 Base 字段：临时 Base 复用同一推导逻辑（socks5.cj 同款）
    let dOpts = Base(opt).DialOptions()
    return (Http(opt, option, dOpts), None)
}

public class HttpOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["username,omitempty"]
    public var UserName: String = ""
    @Tag["password,omitempty"]
    public var Password: String = ""
    @Tag["tls,omitempty"]
    public var TLS: Bool = false
    @Tag["sni,omitempty"]
    public var SNI: String = ""
    @Tag["skip-cert-verify,omitempty"]
    public var SkipCertVerify: Bool = false
    @Tag["name-cert-verify,omitempty"]
    public var NameCertVerify: String = ""
    @Tag["fingerprint,omitempty"]
    public var Fingerprint: String = ""
    @Tag["certificate,omitempty"]
    public var Certificate: String = ""
    @Tag["private-key,omitempty"]
    public var PrivateKey: String = ""
    @Tag["headers,omitempty"]
    public var Headers: Option<HashMap<String, String>> = None

    public init() {
    }
}

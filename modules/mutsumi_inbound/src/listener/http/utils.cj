package mutsumi_inbound.listener.http

// 对齐 mihomo listener/http/utils.go。

import mutsumi_base.common.base64
import mutsumi_base.common.net
import mutsumi_base.common.netip

// removeProxyHeaders remove Proxy-* headers
func removeProxyHeaders(header: Headers): Unit {
    header.Del("Proxy-Connection")
    header.Del("Proxy-Authenticate")
    header.Del("Proxy-Authorization")
}

// removeHopByHopHeaders remove hop-by-hop header
// http://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html#sec13.5.1
// https://www.mnot.net/blog/2011/07/11/what_proxies_must_do
func removeHopByHopHeaders(header: Headers): Unit {
    removeProxyHeaders(header)

    header.Del("TE")
    header.Del("Trailers")
    header.Del("Transfer-Encoding")
    header.Del("Upgrade")

    let connections = header.Get("Connection")
    header.Del("Connection")
    if (connections.size == 0) {
        return
    }
    for (h in connections.split(",")) {
        header.Del(trimASCIISpaces(h))
    }
}

// removeExtraHTTPHostPort remove extra host port (example.com:80 --> example.com)
// It resolves the behavior of some HTTP servers that do not handle host:80 (e.g. baidu.com)
func removeExtraHTTPHostPort(req: Request): Unit {
    var host = req.Host

    try {
        let hp = net.SplitHostPort(host)
        if (hp.Port == "80") {
            host = hp.Host
            let ipOpt = netip.ParseAddr(hp.Host)
            if (ipOpt.isSome() && (ipOpt.getOrThrow()).Is6()) {
                // RFC 2617 Sec 3.2.2, for IPv6 literal
                // addresses the Host header needs to follow the RFC 2732 grammar for "host"
                host = "[${host}]"
            }
        }
    } catch (e: Exception) {
        // 无端口或非法 host：保持原样
    }

    req.Host = host
}

// parseBasicProxyAuthorization parse header Proxy-Authorization and return base64-encoded credential
func parseBasicProxyAuthorization(request: Request): String {
    let value = request.Header.Get("Proxy-Authorization")
    let prefix = "Basic "
    // According to RFC7617, the scheme should be case-insensitive.
    if (value.size < prefix.size) {
        return ""
    }
    if ((value[0..prefix.size]).toAsciiLower() != "basic ") {
        return ""
    }

    return value[6..value.size] // value[len("Basic "):]
}

// decodeBasicProxyAuthorization decode base64-encoded credential
func decodeBasicProxyAuthorization(credential: String): (String, String, Option<Exception>) {
    let plainBytes = try {
        base64.StdEncoding.decode(credential)
    } catch (e: Exception) {
        return ("", "", Some(e))
    }
    let plain = String.fromUtf8(plainBytes)

    let colonOpt = plain.indexOf(":")
    if (colonOpt.isNone()) {
        return ("", "", Some(Exception("invalid login")))
    }
    let colon = colonOpt.getOrThrow()

    return (plain[0..colon], plain[(colon + 1)..plain.size], None)
}

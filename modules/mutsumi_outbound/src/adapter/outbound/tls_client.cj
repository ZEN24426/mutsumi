package mutsumi_outbound.adapter.outbound

// 出站 TLS 接线共享 helper（批 33）。
// 对照上游各出站的 tls.Client(c, tlsConfig) / vmess.StreamTLSConn 调用
// （ca.GetTLSConfig 的 utls 伪装层 [-]，统一走 mutsumi_core.component.tls
// OpenSSL 后端，批 32 trojan 先例）。
// name-cert-verify（批 106）/ certificate+private-key（批 107 mTLS）/
// fingerprint（批 108 证书 SHA-256 pin）；[-] client-fingerprint（utls 指纹伪装）。

import std.collection.ArrayList

import mutsumi_base.common.net
import mutsumi_core.component.tls

// wrapTLSClient：在已建立的 TCP 连接上发起 TLS 客户端握手。
// serverName 空则不设 SNI（tls.Client 语义——自签/无域名场景）；
// alpn 空列表则不协商 ALPN（http/socks5 上游语义——Go tls.Config 零值
// 无 NextProtos）。
// 返回 (包装后的 TlsConn, None) 或 (原 conn, err)——失败时内层连接
// 归调用方处置（tls.Client 失败只释放 OpenSSL 资源不动 inner conn）。
func wrapTLSClient(c: net.Conn, serverName: String, skipVerify: Bool,
    alpn: ArrayList<String>, nameCertVerify!: String = "", certPem!: String = "",
    keyPem!: String = "", fingerprint!: String = "",
    maxVersion!: Int64 = 0): (net.Conn, Option<Exception>) {
    let cfg = tls.TLSConfig()
    cfg.ServerName = serverName
    cfg.InsecureSkipVerify = skipVerify
    cfg.NameCertVerify = nameCertVerify
    cfg.CertificatePem = certPem
    cfg.KeyPem = keyPem
    cfg.Fingerprint = fingerprint
    cfg.MaxVersion = maxVersion
    for (p in alpn) {
        cfg.NextProtos.add(p)
    }
    let (tcOpt, te) = tls.Client(c, cfg)
    if (te.isSome()) {
        return (c, te)
    }
    return (tcOpt.getOrThrow(), None)
}

// emptyAlpn：http/socks5 出站的零 ALPN（每次调用新实例防共享污染）。
func emptyAlpn(): ArrayList<String> {
    return ArrayList<String>()
}

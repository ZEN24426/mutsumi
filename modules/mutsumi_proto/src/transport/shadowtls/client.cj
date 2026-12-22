package mutsumi_proto.transport.shadowtls

// 批 154-H：ShadowTLS **v3 客户端**（对照 transport/shadowtls/client.go @ af0c8cd6）。
//
// 上游 client.go:104-139 的 v3 分支只有五步：
//   1. `stream := newStreamWrapper(conn, password)`；
//   2. `tlsHandshake(ctx, stream, generateSessionID(password))`——把
//      uTLS 的 `tls.Config.SessionIDGenerator` 钩子（metacubex/utls
//      handshake_client.go:292-304：先把 sessionId 置成 32 字节 0、marshal、
//      回调改写、再置 `hello.original = nil` 重 marshal）交给状态机；
//      本仓纯仓颉 TLS1.3 客户端的等价口子就是 `HandshakeConfig.mangle`
//      （它同样在 transcript 计入之前就地改写 helloRaw，见 handshake13.cj:429-434）；
//   3. `isTLS13, authorized, serverRandom, readHMAC := stream.Authorized()`；
//   4. `strictMode && !isTLS13` -> `shadow-tls: TLS 1.3 is not supported`；
//      `!authorized` -> `shadow-tls: traffic hijacked`；
//   5. `newVerifiedConn(conn, hmacAdd, hmacVerify, readHMAC)`——**注意是原始
//      conn 而不是 stream**：数据面回到裸 socket 上的"明文假 TLS 记录 + 4 字节
//      HMAC 链"，TLS 会话只用于握手，握手完即丢弃。
//
// v1/v2 的客户端半边在 shadowtls.cj（HashReadConn + ShadowTLSClientConn），
// 本文件只管 v3。

import mutsumi_base.common.net
import mutsumi_core.component.tls

// StlsClientOption：上游 ShadowTLSOption（client.go:33-45）里 v3 会用到的部分。
// `Fingerprint` 在本仓语义是**证书 SHA-256 pin**（对齐 TLSConfig.Fingerprint），
// uTLS 的 CH 指纹走 `ClientFingerprint`（proxy 级 client-fingerprint）。
public class StlsClientOption {
    public var Password: String = ""

    // 即 TLS ServerName（伪装站点域名）；空则不设 SNI。
    public var Host: String = ""

    public var ClientFingerprint: String = ""

    // 上游 ShadowTLSOption.ALPN（client.go:45）→ tls.Config.NextProtos（client.go:151）。
    // 由调用方补 shadowtls.DefaultALPN，语义与上游一致。
    public var ALPN: Array<String> = Array<String>(0, repeat: "")

    // 上游 client.go:69 的 StrictMode 由调用方给；ss 的 shadowTLSOption
    // （shadowsocks.go:95-105）**没有 strict-mode 键**，所以 ss 出站恒为 false。
    // 保留该分支只为与上游/DialContextConn 行为同构。
    public var StrictMode: Bool = false

    public var SkipCertVerify: Bool = false

    public init() {
    }
}

// 上游 client.go:23-24 的两个包级默认值。
public let stlsDefaultAlpn: Array<String> = ["h2", "http/1.1"]
public let stlsWsAlpn: Array<String> = ["http/1.1"]

// v3.go:17-36 的 generateSessionID 在 ClientHello 消息里的落点：
// 1(type)+3(len)+2(legacy_version)+32(random)+1(sidLen) = 39，共 32 字节。
// 注意握手消息**含 4 字节握手头**（handshake13.cj:401 起 helloRaw 即此形态），
// 与上游 hello.marshal() 的入参口径一致。
let stlsSidOffsetInHello: Int64 = 1 + 3 + 2 + stlsTlsRandomSize + 1

// mangle 是普通函数字段、由状态机间接调用，仓颉不允许这种闭包捕获可变局部变量
// （"lambda capturing mutable variables needs to be called directly"），
// 所以 sessionID 生成失败的原因放进引用型载体——与 REALITY 的 st.mangleError 同法。
class StlsSidGenState {
    public var error: Option<Exception> = None

    public init() {
    }
}

// StlsClientV3：client.go:104-139。成功返回可直接读写内层协议的裸连接包装。
public func StlsClientV3(conn: net.Conn, option: StlsClientOption): (Option<net.Conn>, Option<Exception>) {
    let verr = CheckVersion(3)
    if (verr.isSome()) {
        return (None, verr)
    }
    if (option.Password == "") {
        return (None, Some(Exception("shadow-tls: password is required")))
    }
    let stream = StlsStreamWrapper(conn, option.Password)
    let hc = tls.HandshakeConfig()
    hc.serverName = option.Host
    // 上游 client.go:186 的 GetFingerprint 命不中（空 / "none" / 未知，会打
    // "wrong clientFingerprint" 警告）时 ok=false，函数直接落到
    // client.go:199 的 tlsC.Client(conn, tlsConfig)——Go 标准库自己的 ClientHello。
    // 批 154-K 起本栈有这一形状（component/tls/hello_native.cj，金标准机器抽取），
    // 名字原样透传，由 handshake13 兜到 native 预设，不再假装成 chrome。
    hc.fingerprint = tls.resolveFingerprint(option.ClientFingerprint)
    // 本栈无根证书库（x509mini 只解 DER、无 chain build），而 v3 的对端是**真实站点**
    // 的证书（RSA/ECDSA 为主）。Ed25519 仍会在 onCertVerify 里真验签；其余放行，
    // 与 skip-cert-verify 的净效果一致。
    hc.allowUnverifiableCertVerify = true
    hc.verifyPeer = { _, _ => true }
    // 上游 client.go:193 只对 **v2** 调 BuildRemovedX25519MLKEM768HandshakeState
    // （"ShadowTLS v2 not work with X25519MLKEM768"）；v3 保留混合组，于是 CH 里带
    // 1216 字节的 0x11ec key_share（MLKEM768 ek(1184) || x25519 pub(32)）。
    hc.supportMlkem = true
    // ALPN 与 X25519MLKEM768 剥离都跟着上游的分支走（client.go:186-199）：
    //  * uTLS 命中：模板值**覆盖** config.NextProtos（metacubex/utls
    //    u_tls_extensions.go:614-617），只有 NextProtos 恰等于 WsALPN 时才由
    //    BuildWebsocketHandshakeState（component/tls/utls.go:257-280）换成单条 http/1.1；
    //    剥离则只对 v2 做（"ShadowTLS v2 not work with X25519MLKEM768"）。
    //  * 命不中（原生）：crypto/tls 直接写 config.NextProtos，空列表就没这条扩展；
    //    也没有剥离这一步，Go 1.24+ 的 KeyShares 恒带 0x11ec。
    let utlsHit = tls.helloPresetByName(hc.fingerprint).isSome()
    hc.nativeHelloShape = !utlsHit
    if (!utlsHit || (option.ALPN.size == stlsWsAlpn.size && option.ALPN.size > 0 &&
        option.ALPN[0] == stlsWsAlpn[0])) {
        hc.alpn = option.ALPN
    }
    let st = StlsSidGenState()
    hc.mangle = { raw, _, _ =>
        let sid = Array<Byte>(stlsTlsSessionIDSize, repeat: 0)
        let e = StlsGenerateSessionID(option.Password, raw, sid)
        if (e.isSome()) {
            st.error = e
        } else {
            raw[stlsSidOffsetInHello..(stlsSidOffsetInHello + stlsTlsSessionIDSize)] = sid
        }
        Array<Byte>(0, repeat: 0)
    }

    let u = tls.Tls13Conn(stream, hc)
    // 先单独构造 ClientHello，好把 sessionID 生成失败（上游会包成
    // "tls: generate session id failed: …" 由握手返回）在本层如实上抛。
    if (!u.buildHello()) {
        let err = u.lastError()
        stream.Close()
        return (None, Some(Exception("shadow-tls: ${err}")))
    }
    if (let Some(e) <- st.error) {
        stream.Close()
        return (None, Some(Exception("tls: generate session id failed: ${e.message}")))
    }
    if (!u.handshake()) {
        let err = u.lastError()
        stream.Close()
        return (None, Some(Exception("shadow-tls: ${err}")))
    }
    let (isTLS13, authorized) = stream.Authorized()
    if (option.StrictMode && !isTLS13) {
        stream.Close()
        return (None, Some(Exception("shadow-tls: TLS 1.3 is not supported")))
    }
    if (!authorized) {
        stream.Close()
        return (None, Some(Exception("shadow-tls: traffic hijacked")))
    }
    let serverRandom = stream.ServerRandom()
    let readHMAC = stream.ReadHMAC()
    // 交接：丢弃 TLS 会话（**不能 Close**，Close 会关掉内层裸 conn），
    // 数据面换成原始 conn 上的逐记录 HMAC 链。
    let hmacAdd = StlsHmacSeed(option.Password, serverRandom, Some(stlsSideByteClient))
    let hmacVerify = StlsHmacSeed(option.Password, serverRandom, Some(stlsSideByteServer))
    return (Some(StlsVerifiedConn(conn, hmacAdd, hmacVerify, readHMAC)), None)
}

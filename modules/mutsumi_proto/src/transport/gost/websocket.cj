package mutsumi_proto.transport.gost

// 对照 mihomo transport/gost/websocket.go 的 NewGostWebsocket + 它调用的
// transport/vmess/websocket.go StreamWebsocketConn（gost 直接复用 vmess 的 WS 传输，
// 含 ?ed=<n> 早期数据那一套）。
// 批 154-B：WS 拨号整体改走 transport/vmess 的 StreamWebsocketConn——握手字节已在
//   批 154-D 用 Go 1.27 真库逐条对拍，gost 侧再维护一套 DialWebsocket 只会漂移；
//   ?ed= 早期数据由 StreamWebsocketConn 内部的 applyEdQuery 处理，故删掉本包原有的
//   ParseGostEarlyData / GostEarlyConn（与上游"两处共用同一实现"的形态一致）。
// 差异：
//   - TLS 由调用方在握手前套好（上游把 TLS 放在 NewGostWebsocket 内部、与 WS 请求同一
//     函数里做）。次序仍是"先 TLS 再 GET"，互通无差；唯一区别是带 ?ed= 时上游把
//     ClientHello 推迟到首次 Write，本端提前发出。
//   - ECH / uTLS 指纹走调用方的 wrapTLSClient 统一入口（批 151-D 补 ECH）；
//   - 上游 WebsocketConfig.Port 只参与 uri.Host（TLS SNI/URL），从不进入线上字节，
//     故本端 Option 不带 Port。

import std.collection.HashMap

import mutsumi_base.common.net
import mutsumi_proto.transport.vmess as vmess

// GostWsOption：上游 gost.Option 中与 WS 相关的字段（TLS 侧在 outbound 处理）。
public class GostWsOption {
    public var host: String = ""
    public var path: String = ""
    public var headers: HashMap<String, String> = HashMap<String, String>()
    public var mux: Bool = false
    // muxKeepAliveDisabled：上游 config.KeepAliveDisabled = option.MuxKeepAliveDisabled。
    // gost-plugin 传 true；gost-relay 的 WS 分支不传（默认 false=发 NOP）。
    public var muxKeepAliveDisabled: Bool = false
    // sni：上游 option.SNI——TLS 段最后覆盖 ServerName。
    public var sni: String = ""
}

// hostHeader：上游 config.Headers.Get("Host")——头里的 Host 值（键名按 MIME 规范化匹配）。
func hostHeader(headers: HashMap<String, String>): String {
    var out = ""
    for (k in headers.keys()) {
        if (k.toAsciiLower() == "host") {
            out = headers.get(k).getOrThrow()
        }
    }
    return out
}

// GostWsServerName：上游 ca.GetTLSConfig(ServerName: option.Host)，之后
// headers["Host"]（若存在）覆盖，最后 option.SNI（若存在）再覆盖。
public func GostWsServerName(option: GostWsOption): String {
    var name = option.host
    let hdrHost = hostHeader(option.headers)
    if (hdrHost != "") {
        name = hdrHost
    }
    if (option.sni != "") {
        name = option.sni
    }
    return name
}

// StreamGostWebsocket：上游 NewGostWebsocket 的 WS+mux 部分（TLS 已由调用方套好）。
public func StreamGostWebsocket(conn: net.Conn,
    option: GostWsOption): (net.Conn, Option<Exception>) {
    let cfg = vmess.WebsocketConfig()
    cfg.Host = option.host
    cfg.Path = option.path
    cfg.Headers = option.headers
    // 上游把整个 conn 换成 StreamWebsocketConn 的返回值，失败即返回错误；
    // 本端沿用 (conn, err) 形态，连接关闭归调用方。
    let (ws, e) = vmess.StreamWebsocketConn(conn, cfg)
    if (e.isSome()) {
        return (conn, e)
    }
    if (option.mux) {
        return OpenGostMux(ws, keepAliveDisabled: option.muxKeepAliveDisabled)
    }
    return (ws, None)
}

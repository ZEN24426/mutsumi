package mutsumi_inbound.adapter.inbound

// 对齐 mihomo adapter/inbound/http.go + https.go。
// 差异：上游 NewHTTP/NewHTTPS 收 *http.Request 并以 parseHTTPAddr(request)
// 取目标；MiaoMeng 无 http 栈 [-]，改为收 socks5.Addr（调用侧已把请求行
// 目标解析为 SOCKS 地址）；RawSrcAddr/RawDstAddr 与字段语义一致。

import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

// NewHTTP：普通 http 请求入站（改写+中继路径用）。
public func NewHTTP(target: socks5.Addr, srcConn: net.Conn, conn: net.Conn,
    additions: Array<Addition>): (net.Conn, constant.Metadata) {
    let metadata = socks5.parseSocksAddr(target)
    metadata.NetWork = constant.NetWork.TCP
    metadata.Type = constant.Type.HTTP
    metadata.RawSrcAddr = srcConn.RemoteAddr()
    metadata.RawDstAddr = srcConn.LocalAddr()
    ApplyAdditions(metadata, [WithSrcAddr(srcConn.RemoteAddr()), WithInAddr(srcConn.LocalAddr())])
    ApplyAdditions(metadata, additions)
    return (conn, metadata)
}

// NewHTTPS：CONNECT 请求入站。
public func NewHTTPS(target: socks5.Addr, conn: net.Conn,
    additions: Array<Addition>): (net.Conn, constant.Metadata) {
    let metadata = socks5.parseSocksAddr(target)
    metadata.NetWork = constant.NetWork.TCP
    metadata.Type = constant.Type.HTTPS
    metadata.RawSrcAddr = conn.RemoteAddr()
    metadata.RawDstAddr = conn.LocalAddr()
    ApplyAdditions(metadata, [WithSrcAddr(conn.RemoteAddr()), WithInAddr(conn.LocalAddr())])
    ApplyAdditions(metadata, additions)
    return (conn, metadata)
}

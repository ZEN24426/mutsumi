package mutsumi_core.component.resolver

// 对照 mihomo component/resolver/relay.go。
// 差异：
//   - 超时一律毫秒 Int64（Go time.Duration）。
//   - RelayDnsConn 中 Go 依赖切片共享底层数组做就地打包
//     （&msg[0] == &outBuff[0] 恒真判定）；Cangjie 切片为值拷贝、
//     PackBuffer 总是返回独立数组，改为每包 pool.Get(len+2) 组装
//     长度前缀后写出，行为等价（多一次池化分配）。
//   - relayDnsPacket 末尾的“拷回 target”同理省略。

import std.time.DateTime

import mutsumi_base.common.context.{Context, WithTimeout}
import mutsumi_base.common.dnsmsg
import mutsumi_base.common.io.ReadFull
import mutsumi_base.common.net.Conn
import mutsumi_base.common.pool

// DefaultDnsReadTimeout DNS 连接读超时（毫秒，对照 Go 10s）
public let DefaultDnsReadTimeout: Int64 = 10000

// DefaultDnsRelayTimeout 单包处理超时（毫秒，对照 Go 5s）
public let DefaultDnsRelayTimeout: Int64 = 5000

// SafeDnsPacketSize 安全 UDP 尺寸：dnsflagday 2020 推荐 1232，2048 足够
public let SafeDnsPacketSize: Int64 = 2 * 1024

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// RequestUDPSize 返回对 msg 回复可占用的 UDP 载荷大小：
// 客户端 EDNS0 广告值，无 OPT 记录时为 MinMsgSize。
public func RequestUDPSize(msg: dnsmsg.Msg): Int64 {
    match (msg.IsEdns0()) {
        case Some(opt) =>
            return Int64(opt.UDPSize())
        case None =>
            return dnsmsg.MinMsgSize
    }
}

// RelayDnsConn 处理 DNS-over-TCP 连接：读 2 字节长度帧 + 载荷，
// 逐包 relay 后带长度前缀写回。
public func RelayDnsConn(ctx: Context, conn: Conn, readTimeout: Int64): Option<Exception> {
    let buff = pool.Get(pool.UDPBufferSize)
    var result: Option<Exception> = None
    while (true) {
        if (readTimeout > 0) {
            conn.SetReadDeadline(nowMs() + readTimeout)
        }

        // 2 字节大端长度前缀
        let (n2, e2) = ReadFull(conn, buff, 0, 2)
        if (e2.isSome() || n2 < 2) {
            break
        }

        let length = (Int64(buff[0]) << 8) + Int64(buff[1])
        if (length > buff.size) {
            break
        }

        let (n, e) = ReadFull(conn, buff, 0, length)
        if (e.isSome() || n < length) {
            break
        }

        // 每包独立超时上下文
        let (ictx, cancel) = WithTimeout(ctx, Duration.millisecond * DefaultDnsRelayTimeout)
        let (data, perr) = relayDnsPacket(ictx, buff[0..n], buff, 0)
        cancel()
        if (perr.isSome()) {
            result = perr
            break
        }

        // 组装长度前缀 + 载荷写出（Cangjie 无切片别名，走池化分配）
        let outBuff = pool.Get(data.size + 2)
        outBuff[0] = UInt8((data.size >> 8) & 0xFF)
        outBuff[1] = UInt8(data.size & 0xFF)
        for (i in 0..data.size) {
            outBuff[2 + i] = data[i]
        }
        let (_, werr) = conn.Write(outBuff, 0, data.size + 2)
        pool.Put(outBuff)
        if (werr.isSome()) {
            result = werr
            break
        }
    }
    pool.Put(buff)
    conn.Close()
    return result
}

func relayDnsPacket(ctx: Context, payload: Array<UInt8>, target: Array<UInt8>, maxSize: Int64): (Array<UInt8>, Option<Exception>) {
    let msg = dnsmsg.Msg()
    try {
        msg.Unpack(payload)
    } catch (e: Exception) {
        return (Array<UInt8>(), Some(e))
    }

    let (rOpt, serr) = ServeMsg(ctx, msg)
    if (serr.isSome()) {
        let m = dnsmsg.Msg()
        m.SetRcode(msg, dnsmsg.RcodeServerFailure)
        try {
            return (m.PackBuffer(target), None)
        } catch (e: Exception) {
            return (Array<UInt8>(), Some(e))
        }
    }
    let r = rOpt.getOrThrow()

    r.SetRcode(msg, r.Rcode)
    if (maxSize > 0) { // udp
        var ms = maxSize
        let size = RequestUDPSize(msg)
        if (size < ms) {
            ms = size
        }
        r.Truncate(ms)
    }
    r.Compress = true
    try {
        let data: Array<UInt8> = r.PackBuffer(target)
        return (data, None)
    } catch (e: Exception) {
        return (Array<UInt8>(), Some(e))
    }
}

// RelayDnsPacket 中继 UDP DNS 报文，按 SafeDnsPacketSize 截断
public func RelayDnsPacket(ctx: Context, payload: Array<UInt8>, target: Array<UInt8>): (Array<UInt8>, Option<Exception>) {
    return relayDnsPacket(ctx, payload, target, SafeDnsPacketSize)
}

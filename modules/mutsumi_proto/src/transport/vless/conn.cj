package mutsumi_proto.transport.vless

// 对照 mihomo transport/vless/conn.go。
// 差异：
//   - ExtendedConn 直接转底层 net.Conn（MiaoMeng 无 bufio 混读层，
//     Read/Write 直通底层连接）；
//   - sendRequest 拆纯函数 buildRequestFrame（确定性部分），便于向量对拍；
//   - [-] vision（XRV flow）：newConn 显式报错（vision 依赖 TLS，
//     TLS 缺口批次统一评估）。

import mutsumi_base.common.io
import mutsumi_base.common.net

// VlessConn wrapper a net.Conn with vless protocol
public class VlessConn <: net.Conn {
    private let conn: net.Conn
    private let dst: DstAddr
    private let id: Array<Byte> // 16 bytes of uuid
    private let addons: Option<Addons>
    private var received: Bool
    private var sent: Bool

    init(conn: net.Conn, id: Array<Byte>, addons: Option<Addons>, dst: DstAddr) {
        this.conn = conn
        this.id = id
        this.addons = addons
        this.dst = dst
        this.received = false
        this.sent = false
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        // 所有命令（TCP/UDP/XUDP）服务端首包前均回 [Ver][addonsLen]
        // （sing-vless serverConn/serverPacketConn 语义）
        if (!received) {
            let err = recvResponse()
            if (err.isSome()) {
                return (0, err)
            }
            received = true
        }
        return conn.Read(buffer, offset, length)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (!sent) {
            let err = sendRequest(buffer, offset, length)
            if (err.isSome()) {
                return (0, err)
            }
            sent = true
            return (length, None)
        }
        return conn.Write(buffer, offset, length)
    }

    // net.Conn 转发
    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }

    private func sendRequest(buffer: Array<Byte>, offset: Int64, length: Int64): Option<Exception> {
        var addonsBytes: Array<Byte> = Array<Byte>(0, repeat: 0)
        if (let Some(a) <- addons) {
            addonsBytes = WriteAddons(a)
        }
        let frame = buildRequestFrame(id, addonsBytes, dst, buffer, offset, length)
        return writeAll(conn, frame)
    }

    private func recvResponse(): Option<Exception> {
        let buffer = Array<Byte>(2, repeat: 0)
        let (_, err) = io.ReadFull(conn, buffer, 0, 2)
        if (err.isSome()) {
            return err
        }
        if (buffer[0] != VERSION) {
            return Some(Exception("unexpected response version"))
        }
        let length = Int64(buffer[1])
        if (length != 0) { // addon data length > 0
            // just discard
            let discard = Array<Byte>(length, repeat: 0)
            let (_, err2) = io.ReadFull(conn, discard, 0, length)
            return err2
        }
        return None
    }
}

// buildRequestFrame 纯函数：vless 请求首帧。
// [Version][UUID 16B][addonsLen 1B][addons][cmd]
// 非 Mux：[port BE16][atyp][addr]；[payload]
// Mux（XUDP）：省略 port/atyp/addr。
public func buildRequestFrame(id: Array<Byte>, addonsBytes: Array<Byte>, dst: DstAddr,
    payload: Array<Byte>, offset: Int64, length: Int64): Array<Byte> {
    var requestLen: Int64 = 1 // protocol version
    requestLen += 16 // UUID
    requestLen += 1 // addons length
    requestLen += addonsBytes.size
    requestLen += 1 // command
    if (!dst.Mux) {
        requestLen += 2 // port
        requestLen += 1 // addr type
        requestLen += dst.Addr.size
    }
    requestLen += length
    let out = Array<Byte>(requestLen, repeat: 0)
    var i: Int64 = 0
    out[i] = VERSION
    i += 1
    for (b in id) {
        out[i] = b
        i += 1
    }
    out[i] = UInt8(addonsBytes.size)
    i += 1
    for (b in addonsBytes) {
        out[i] = b
        i += 1
    }
    if (dst.Mux) {
        out[i] = COMMAND_MUX
        i += 1
    } else {
        if (dst.UDP) {
            out[i] = COMMAND_UDP
        } else {
            out[i] = COMMAND_TCP
        }
        i += 1
        // port BE16
        out[i] = UInt8((UInt32(dst.Port) >> 8) & 0xff)
        out[i + 1] = UInt8(UInt32(dst.Port) & 0xff)
        i += 2
        out[i] = dst.AddrType
        i += 1
        for (b in dst.Addr) {
            out[i] = b
            i += 1
        }
    }
    for (j in 0..length) {
        out[i] = payload[offset + j]
        i += 1
    }
    return out
}

// writeAll 全量写出（Go 单次 Write 语义——帧已整体构造，短写按错误处理）。
func writeAll(w: io.Writer, data: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < data.size) {
        let (n, err) = w.Write(data, off, data.size - off)
        if (err.isSome()) {
            return err
        }
        if (n <= 0) {
            return Some(Exception("short write"))
        }
        off += n
    }
    return None
}

// newConn return a VlessConn instance
public func newConn(conn: net.Conn, client: Client, dst: DstAddr): (net.Conn, Option<Exception>) {
    let c = VlessConn(conn, client.uuid.bytes, client.addons, dst)
    if (let Some(a) <- client.addons) {
        if (a.Flow == XRV) {
            // [-] vision：XRV flow 依赖 TLS 层 vision padding，未移植
            return (c, Some(Exception("vless xtls-rprx-vision (vision) is not supported [-]")))
        }
    }
    return (c, None)
}

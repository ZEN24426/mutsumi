package mutsumi_proto.transport.gost

// 对照 mihomo transport/gost/relay.go（TCP CONNECT 部分）：
//   header = ver(0x01) cmd(0x01|0x80) payloadLen(u16)
//   feature = type(u8) len(u16) payload
//     type 0x01 userauth: userLen(u8) user passLen(u8) pass
//     type 0x02 addr: atyp(1=v4,3=domain,4=v6) [len(u8)] addr port(u16,BE)
//     type 0x04 network: u16 (0=TCP,1=UDP)
// 响应 = ver status payloadLen(u16) + features（忽略）。
// 上游 c7af25ce 起：CONNECT 响应不在 dial 阶段读，而是由 relayConn / relayPacketConn
//   在首次读时通过 sync.Once 剥离（见本文件 RelayConn / RelayPacketConn）——
//   gost 服务端 nodelay=false 时响应与目标首包同批送达，同步读会卡住。
// 当前仅客户端；mux 见同目录 mux.cj（批 151-C）、WS 见 websocket.cj（批 154-B），
//   QUIC/HTTP 传输层未实现。

import std.collection.ArrayList
import std.convert.*
import mutsumi_base.common.net
import std.sync.Mutex

import mutsumi_base.common.io
import mutsumi_base.common.netip
import mutsumi_base.common.once.Once

let relayVersion1: UInt8 = 0x01
let relayCmdConnect: UInt8 = 0x01
let relayFlagUDP: UInt8 = 0x80
let relayStatusOK: UInt8 = 0x00
let relayFeatureUserAuth: UInt8 = 0x01
let relayFeatureAddr: UInt8 = 0x02
let relayFeatureNetwork: UInt8 = 0x04
let relayAddrIPv4: UInt8 = 0x01
let relayAddrDomain: UInt8 = 0x03
let relayAddrIPv6: UInt8 = 0x04
let relayNetworkTCP: Int64 = 0
let relayNetworkUDP: Int64 = 1

// 上游 relay.go 的状态码表（仅用于诊断文案，线上判定只看 != 0x00）。
let relayStatusBadRequest: UInt8 = 0x01
let relayStatusUnauthorized: UInt8 = 0x02
let relayStatusForbidden: UInt8 = 0x03
let relayStatusTimeout: UInt8 = 0x04
let relayStatusServiceUnavailable: UInt8 = 0x05
let relayStatusHostUnreachable: UInt8 = 0x06
let relayStatusNetworkUnreachable: UInt8 = 0x07
let relayStatusInternalServerError: UInt8 = 0x08

func relayStatusText(status: UInt8): String {
    if (status == relayStatusOK) { return "ok" }
    if (status == relayStatusBadRequest) { return "bad request" }
    if (status == relayStatusUnauthorized) { return "unauthorized" }
    if (status == relayStatusForbidden) { return "forbidden" }
    if (status == relayStatusTimeout) { return "timeout" }
    if (status == relayStatusServiceUnavailable) { return "service unavailable" }
    if (status == relayStatusHostUnreachable) { return "host unreachable" }
    if (status == relayStatusNetworkUnreachable) { return "network unreachable" }
    if (status == relayStatusInternalServerError) { return "internal server error" }
    return "unknown"
}

func relayHex2(v: Int64): String {
    let h = "0123456789abcdef"
    let hi = Int64((v >> 4) & 0xf)
    let lo = Int64(v & 0xf)
    return "${h[hi..hi + 1]}${h[lo..lo + 1]}"
}

func putU16(out: ArrayList<Byte>, v: Int64): Unit {
    out.add(UInt8((v >> 8) & 0xff))
    out.add(UInt8(v & 0xff))
}

func encodeFeature(typ: UInt8, payload: Array<Byte>): Array<Byte> {
    let out = ArrayList<Byte>()
    out.add(typ)
    putU16(out, Int64(payload.size))
    for (b in payload) { out.add(b) }
    return out.toArray()
}

func encodeAddr(address: String): (Array<Byte>, Option<Exception>) {
    let hp = try {
        net.SplitHostPort(address)
    } catch (e: Exception) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("invalid relay target address \"${address}\": ${e.message}")))
    }
    let portOpt = Int64.tryParse(hp.Port)
    if (portOpt.isNone()) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("invalid relay target port in \"${address}\"")))
    }
    let port = portOpt.getOrThrow()
    if (port < 0 || port > 65535) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("invalid relay target port in \"${address}\"")))
    }
    let out = ArrayList<Byte>()
    let host = hp.Host
    match (netip.ParseAddr(host)) {
        case Some(ip) =>
            if (ip.Is4()) {
                out.add(relayAddrIPv4)
                for (b in ip.AsSlice()) { out.add(b) }
            } else {
                out.add(relayAddrIPv6)
                for (b in ip.AsSlice()) { out.add(b) }
            }
        case None =>
            if (host.toArray().size > 0xff) {
                return (Array<Byte>(0, repeat: 0), Some(Exception("relay target host too long")))
            }
            out.add(relayAddrDomain)
            out.add(UInt8(host.toArray().size))
            for (b in host.toArray()) { out.add(b) }
    }
    putU16(out, port)
    return (out.toArray(), None)
}

public func BuildConnectRequest(address: String, udp: Bool, username: String,
    password: String, forward: Bool): (Array<Byte>, Option<Exception>) {
    let features = ArrayList<Array<Byte>>()
    if (username != "" || password != "") {
        if (username.toArray().size > 0xff || password.toArray().size > 0xff) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("gost relay username or password too long")))
        }
        let auth = ArrayList<Byte>()
        auth.add(UInt8(username.toArray().size))
        for (b in username.toArray()) { auth.add(b) }
        auth.add(UInt8(password.toArray().size))
        for (b in password.toArray()) { auth.add(b) }
        features.add(encodeFeature(relayFeatureUserAuth, auth.toArray()))
    }
    let target = if (forward) { "" } else { address }
    if (target != "") {
        let (ap, ae) = encodeAddr(target)
        if (ae.isSome()) {
            return (Array<Byte>(0, repeat: 0), ae)
        }
        features.add(encodeFeature(relayFeatureAddr, ap))
    }
    let netPayload = Array<Byte>(2, repeat: 0)
    let nv = if (udp) { relayNetworkUDP } else { relayNetworkTCP }
    netPayload[0] = UInt8((nv >> 8) & 0xff)
    netPayload[1] = UInt8(nv & 0xff)
    features.add(encodeFeature(relayFeatureNetwork, netPayload))
    var payloadLen: Int64 = 0
    for (f in features) { payloadLen += Int64(f.size) }
    if (payloadLen > 0xffff) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("gost relay feature list too large")))
    }
    let out = ArrayList<Byte>()
    out.add(relayVersion1)
    out.add(if (udp) { relayCmdConnect | relayFlagUDP } else { relayCmdConnect })
    putU16(out, payloadLen)
    for (f in features) {
        for (b in f) { out.add(b) }
    }
    return (out.toArray(), None)
}

func writeAll(conn: net.Conn, data: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < data.size) {
        let (n, e) = conn.Write(data, off, data.size - off)
        if (e.isSome()) { return e }
        if (n <= 0) { return Some(Exception("relay write: short write")) }
        off += n
    }
    return None
}

public func WriteConnectRequest(conn: net.Conn, address: String, udp: Bool,
    username: String, password: String, forward: Bool): Option<Exception> {
    let (req, err) = BuildConnectRequest(address, udp, username, password, forward)
    if (err.isSome()) { return err }
    return writeAll(conn, req)
}

public func ReadConnectResponse(conn: net.Conn): Option<Exception> {
    let hdr = Array<Byte>(4, repeat: 0)
    let (_, he) = io.ReadFull(conn, hdr, 0, 4)
    if (he.isSome()) { return he }
    if (hdr[0] != relayVersion1) {
        return Some(Exception("gost relay bad version: ${Int64(hdr[0])}"))
    }
    if (hdr[1] != relayStatusOK) {
        return Some(Exception("gost relay connect failed with status 0x${relayHex2(Int64(hdr[1]))} (${relayStatusText(hdr[1])})"))
    }
    let flen = (Int64(hdr[2]) << 8) | Int64(hdr[3])
    if (flen > 0) {
        let skip = Array<Byte>(flen, repeat: 0)
        let (_, se) = io.ReadFull(conn, skip, 0, flen)
        if (se.isSome()) { return se }
    }
    return None
}

// UDP 关联：2 字节大端长度 + payload 帧（双向）。
// 上游 relayPacketConn：CONNECT 响应延迟到首次 ReadFrom 才读（responseOnce），
// 读侧另有 rmu——两个 fiber 同时 ReadFrom 时不会把响应头当包体吃掉。
public class RelayPacketConn <: net.PacketConn {
    private let conn: net.Conn
    private let remote: net.Addr
    private let rmu: Mutex = Mutex()
    private let wmu: Mutex = Mutex()
    private let responseOnce: Once = Once()
    private var responseErr: Option<Exception> = None

    public init(conn: net.Conn, remote: net.Addr) {
        this.conn = conn
        this.remote = remote
    }

    func ensureResponse(): Option<Exception> {
        this.responseOnce.Do {
            this.responseErr = ReadConnectResponse(this.conn)
        }
        return this.responseErr
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        let noneAddr = net.UDPAddr(netip.MustParseAddr("0.0.0.0"), 0)
        rmu.lock()
        try {
            let respErr = this.ensureResponse()
            if (respErr.isSome()) {
                return (0, noneAddr, respErr)
            }
            let hdr = Array<Byte>(2, repeat: 0)
            let (_, he) = io.ReadFull(conn, hdr, 0, 2)
            if (he.isSome()) { return (0, noneAddr, he) }
            let n = (Int64(hdr[0]) << 8) | Int64(hdr[1])
            if (n > length) {
                let tmp = Array<Byte>(n, repeat: 0)
                let (_, re) = io.ReadFull(conn, tmp, 0, n)
                if (re.isSome()) { return (0, noneAddr, re) }
                for (i in 0..length) { buffer[offset + i] = tmp[i] }
                return (length, remote, None)
            }
            let (_, re) = io.ReadFull(conn, buffer, offset, n)
            if (re.isSome()) { return (0, noneAddr, re) }
            return (n, remote, None)
        } finally {
            rmu.unlock()
        }
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        if (length > 0xffff) {
            return (0, Some(Exception("gost relay udp packet too large: ${length}")))
        }
        // 关联一旦建立就绑死目标地址（remote 未填时为 0.0.0.0:0，不做限制）。
        let want = this.remote.toString()
        if (want != "0.0.0.0:0" && addr.toString() != want) {
            return (0, Some(Exception("gost relay udp association is bound to ${want}, got ${addr.toString()}")))
        }
        wmu.lock()
        try {
            let out = Array<Byte>(2 + length, repeat: 0)
            out[0] = UInt8((length >> 8) & 0xff)
            out[1] = UInt8(length & 0xff)
            for (i in 0..length) { out[2 + i] = buffer[offset + i] }
            let we = writeAll(conn, out)
            if (we.isSome()) { return (0, we) }
            return (length, None)
        } finally {
            wmu.unlock()
        }
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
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
}

// RelayConn：上游 relayConn——CONNECT 响应延迟到首次 Read 才剥离。
// 上游注释：gost 服务端默认 nodelay=false，响应会和目标首包一起发，
// 若在 DialContext 里同步读响应就会卡住整个连接。
// 首读长度为 0 时直接返回 (0, None)（Go 的 len(p)==0 短路，不能触发读响应）。
public open class RelayConn <: net.Conn {
    let conn: net.Conn
    let responseOnce: Once = Once()
    var responseErr: Option<Exception> = None

    public init(conn: net.Conn) {
        this.conn = conn
    }

    func ensureResponse(): Option<Exception> {
        this.responseOnce.Do {
            this.responseErr = ReadConnectResponse(this.conn)
        }
        return this.responseErr
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        let e = this.ensureResponse()
        if (e.isSome()) {
            return (0, e)
        }
        return this.conn.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.conn.Write(b, offset, length)
    }

    public func Close(): Unit {
        this.conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return this.conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.conn.SetWriteDeadline(t)
    }
}

// RelayConnWithCloseWrite：上游 relayConnWithCloseWrite——内层支持半关闭时保留它
// （否则整个中继链就退化成"关闭即双向断"）。
public class RelayConnWithCloseWrite <: RelayConn & net.WriteCloser {
    private let closeWriter: net.WriteCloser

    init(conn: net.Conn, closeWriter: net.WriteCloser) {
        super(conn)
        this.closeWriter = closeWriter
    }

    public func CloseWrite(): Unit {
        this.closeWriter.CloseWrite()
    }
}

// NewRelayConn：上游 newRelayConn——按内层是否实现 CloseWrite 选包装形态。
public func NewRelayConn(conn: net.Conn): net.Conn {
    match (conn as net.WriteCloser) {
        case Some(cw) => return RelayConnWithCloseWrite(conn, cw)
        case None => ()
    }
    return RelayConn(conn)
}
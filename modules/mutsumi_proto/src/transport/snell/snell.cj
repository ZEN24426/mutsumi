package mutsumi_proto.transport.snell

// 对照 mihomo transport/snell/{snell.go,cipher.go}。
// 范围：v1（ChaCha20-Poly1305）/ v2-v3（AES-128-GCM）——密钥派生统一 snellKDF
// （Argon2id，common/crypto/argon2 批 59）；v4/v6 记录层见同目录 v4.cj / v6.cj，
// StreamConn 按版本分派（v6 走 StreamConnV6 + V6ModeDefault）。
// UDP：Snell 自定义地址格式（域名/IPv4/IPv6 前导）+ v4 帧直写接口预留。
// 请求头第 3 字节是 ClientID 长度（批 151-B：上游 d569d9eb 起 userkey 真会写进来，
// 此前恒 0；仅 v6 允许非 0）。

import std.collection.ArrayList
import std.sync.Mutex

import mutsumi_base.common.crypto.{AEAD, AES, ChaCha20Poly1305, GCM, snellKDF}
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_proto.transport.shadowsocks.{AeadCipher, AeadConn}
import mutsumi_proto.transport.socks5

public let Version1: Int64 = 1
public let Version2: Int64 = 2
public let Version3: Int64 = 3
public let Version4: Int64 = 4
public let Version5: Int64 = 5
public let Version6: Int64 = 6
public let DefaultSnellVersion: Int64 = 1
public let maxLength: Int64 = 0x3FFF

public let CommandPing: Byte = 0
public let CommandConnect: Byte = 1
public let CommandConnectV2: Byte = 5
public let CommandUDP: Byte = 6
public let CommandUDPForward: Byte = 1

public let CommandTunnel: Byte = 0
public let CommandPong: Byte = 1
public let CommandError: Byte = 2

// MaxClientIDLength：请求头里 ClientID 长度字段是 u8，故上限 255（上游 snell.go:44）。
public let MaxClientIDLength: Int64 = 255

// PacketFrameWriter：v4 记录层帧直写接口（v1-v3 不实现）。
public interface PacketFrameWriter {
    func WritePacketFrame(b: Array<Byte>): (Int64, Option<Exception>)
}

// SnellAeadCipher：Snell 专用 AeadCipher（salt 16B；Encrypter/Decrypter 用 snellKDF）。
class SnellAeadCipher <: AeadCipher {
    private let psk: Array<Byte>
    private let keySize: Int64
    private let aeadKind: Int64 // 1=chacha20poly1305, 2=aes-gcm

    init(psk: Array<Byte>, keySize: Int64, aeadKind: Int64) {
        this.psk = psk
        this.keySize = keySize
        this.aeadKind = aeadKind
    }

    public func KeySize(): Int64 {
        return keySize
    }

    public func SaltSize(): Int64 {
        return 16
    }

    private func makeAEAD(salt: Array<Byte>): AEAD {
        let key = snellKDF(psk, salt, keySize)
        if (aeadKind == 1) {
            return ChaCha20Poly1305(key)
        }
        return GCM(AES(key))
    }

    public func Encrypter(salt: Array<Byte>): AEAD {
        return makeAEAD(salt)
    }

    public func Decrypter(salt: Array<Byte>): AEAD {
        return makeAEAD(salt)
    }
}

// Snell：请求/响应封装（Read 首读消费 reply 字节；错误码转异常）。
public class Snell <: net.Conn {
    private let conn: net.Conn
    private let one: Array<Byte>
    var reply: Bool

    init(conn: net.Conn, reply: Bool) {
        this.conn = conn
        this.one = Array<Byte>(1, repeat: 0)
        this.reply = reply
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        try {
            ReadReply()
        } catch (e: Exception) {
            return (0, Some(e))
        }
        return conn.Read(b, offset, length)
    }

    // readReply：v1-v3 客户端首读服务端 1 字节 status。
    // ResetReply：HalfClose 后恢复期望服务端 reply。
    func ResetReply(): Unit {
        reply = false
    }

    // ReadReply：客户端显式消费 1 字节 status（v4 UDP 播头后由上层调用）。
    public func ReadReply(): Unit {
        readReply()
    }

    func readReply(): Unit {
        if (reply) {
            return
        }
        let (_, err) = io.ReadFull(conn, one, 0, 1)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        reply = true
        if (one[0] == CommandTunnel) {
            return
        }
        if (one[0] != CommandError) {
            throw Exception("command not support")
        }
        // CommandError：1B code + 1B msgLen + msg
        let (_, e1) = io.ReadFull(conn, one, 0, 1)
        if (e1.isSome()) {
            throw e1.getOrThrow()
        }
        let code = Int64(one[0])
        let (_, e2) = io.ReadFull(conn, one, 0, 1)
        if (e2.isSome()) {
            throw e2.getOrThrow()
        }
        let msgLen = Int64(one[0])
        let msg = Array<Byte>(msgLen, repeat: 0)
        let (_, e3) = io.ReadFull(conn, msg, 0, msgLen)
        if (e3.isSome()) {
            throw e3.getOrThrow()
        }
        throw Exception("server reported code: ${code}, message: ${String.fromUtf8(msg)}")
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(b, offset, length)
    }

    public func WritePacketFrame(b: Array<Byte>): (Int64, Option<Exception>) {
        if (conn is PacketFrameWriter) {
            return (conn as PacketFrameWriter).getOrThrow().WritePacketFrame(b)
        }
        return conn.Write(b, 0, b.size)
    }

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
}

// writeHeader：[Version][cmd][clientIDLen][clientID…][hostLen][host][port BE16]。
// clientID 非空只允许 v6（上游 WriteHeaderWithReuseAndClientID 的两条校验）。
// 上游是一个带 nil 默认的参数；仓颉函数没有默认参数值，故用重载保持旧 5 参调用点不变。
public func WriteHeaderWithReuse(conn: net.Conn, host: String, port: UInt16, version: Int64,
    reuse: Bool): Unit {
    WriteHeaderWithReuse(conn, host, port, version, reuse, Array<Byte>(0, repeat: 0))
}

public func WriteHeaderWithReuse(conn: net.Conn, host: String, port: UInt16, version: Int64,
    reuse: Bool, clientID: Array<Byte>): Unit {
    if (clientID.size > MaxClientIDLength) {
        throw IllegalArgumentException("snell client ID too long")
    }
    if (clientID.size > 0 && version != Version6) {
        throw IllegalArgumentException("snell client ID is only supported on version 6")
    }
    if (host.size > 255) {
        throw IllegalArgumentException("snell: host too long")
    }
    let hb = host.toArray()
    // 3 + id + 1 + host + 2 = 6 + id + host（少算/多算一字节会把杂散 0x00 推进流里，
    // 记录层即错位——见批 151-B 的字节长度断言）。
    let out = Array<Byte>(6 + hb.size + clientID.size, repeat: 0)
    out[0] = UInt8(Version1)
    out[1] = if (version == Version2 || reuse) { CommandConnectV2 } else { CommandConnect }
    out[2] = UInt8(clientID.size)
    for (i in 0..clientID.size) {
        out[3 + i] = clientID[i]
    }
    let hl = 3 + clientID.size
    out[hl] = UInt8(hb.size)
    out[hl + 1..hl + 1 + hb.size] = hb[0..hb.size]
    let po = hl + 1 + hb.size
    out[po] = UInt8((UInt32(port) >> 8) & 0xff)
    out[po + 1] = UInt8(UInt32(port) & 0xff)
    let (_, err) = conn.Write(out, 0, out.size)
    if (err.isSome()) {
        throw err.getOrThrow()
    }
}

public func WriteHeader(conn: net.Conn, host: String, port: UInt16, version: Int64): Unit {
    WriteHeaderWithReuse(conn, host, port, version, false)
}

public func WriteUDPHeader(conn: net.Conn, version: Int64): Unit {
    WriteUDPHeader(conn, version, Array<Byte>(0, repeat: 0))
}

public func WriteUDPHeader(conn: net.Conn, version: Int64, clientID: Array<Byte>): Unit {
    if (version < Version3) {
        throw IllegalArgumentException("unsupport UDP version")
    }
    if (clientID.size > MaxClientIDLength) {
        throw IllegalArgumentException("snell client ID too long")
    }
    if (clientID.size > 0 && version != Version6) {
        throw IllegalArgumentException("snell client ID is only supported on version 6")
    }
    let out = Array<Byte>(3 + clientID.size, repeat: 0)
    out[0] = UInt8(Version1)
    out[1] = CommandUDP
    out[2] = UInt8(clientID.size)
    for (i in 0..clientID.size) {
        out[3 + i] = clientID[i]
    }
    let (_, err) = conn.Write(out, 0, out.size)
    if (err.isSome()) {
        throw err.getOrThrow()
    }
}

// HalfClose：协商 reuse 后写零长度块（AeadWriter 空写 = 加密 [0,0] chunk）。
public func HalfClose(conn: net.Conn): Unit {
    let empty = Array<Byte>(0, repeat: 0)
    let (_, err) = conn.Write(empty, 0, 0)
    if (err.isSome()) {
        throw err.getOrThrow()
    }
    if (conn is Snell) {
        (conn as Snell).getOrThrow().ResetReply()
    }
}

// StreamConn：v1=ChaCha20-Poly1305；v2/v3=AES-128-GCM；v4/v5=V4Conn；v6=StreamConnV6(default)。
// 上游 tip 的 StreamConn 自己按版本分派（v6 用 V6ModeDefault），出站侧不再另走分支。
public func StreamConn(conn: net.Conn, psk: Array<Byte>, version: Int64): Snell {
    if (version >= Version6) {
        return StreamConnV6(conn, psk, V6ModeDefault)
    }
    if (version >= Version4) {
        return Snell(V4Conn(conn, psk), false)
    }
    let cipher: AeadCipher = if (version == Version1) {
        SnellAeadCipher(psk, 32, 1)
    } else {
        SnellAeadCipher(psk, 16, 2)
    }
    return Snell(AeadConn(conn, cipher), false)
}

public func ServerStreamConn(conn: net.Conn, psk: Array<Byte>, version: Int64): Snell {
    let s = StreamConn(conn, psk, version)
    s.reply = true
    return s
}

// === UDP 帧（Snell 自定义地址格式）===

// udpRequestHeader：由 SOCKS5 地址字节构造 snell UDP 请求头。
func udpRequestHeader(socks5Addr: Array<Byte>,
    out: ArrayList<Byte>): Option<Exception> {
    if (socks5Addr.size < 1) {
        return Some(Exception("snell UDP address invalid"))
    }
    out.add(CommandUDPForward)
    let atyp = socks5Addr[0]
    if (atyp == socks5.AtypDomainName) {
        if (socks5Addr.size < 2) {
            return Some(Exception("snell UDP address invalid"))
        }
        let hostLen = Int64(socks5Addr[1])
        if (socks5Addr.size < 1 + 1 + hostLen + 2) {
            return Some(Exception("snell UDP address invalid"))
        }
        // 原样搬运 [len][host][port]
        for (i in 1..(1 + 1 + hostLen + 2)) {
            out.add(socks5Addr[i])
        }
    } else if (atyp == socks5.AtypIPv4) {
        if (socks5Addr.size < 1 + 4 + 2) {
            return Some(Exception("snell UDP address invalid"))
        }
        out.add(0x00)
        out.add(0x04)
        for (i in 1..(1 + 4 + 2)) {
            out.add(socks5Addr[i])
        }
    } else if (atyp == socks5.AtypIPv6) {
        if (socks5Addr.size < 1 + 16 + 2) {
            return Some(Exception("snell UDP address invalid"))
        }
        out.add(0x00)
        out.add(0x06)
        for (i in 1..(1 + 16 + 2)) {
            out.add(socks5Addr[i])
        }
    } else {
        return Some(Exception("snell UDP address invalid"))
    }
    return None
}

// WritePacket：写一个 snell UDP 请求（地址 + payload；长度上限 maxLength）。
public func WritePacket(w: io.Writer, socks5Addr: Array<Byte>,
    payload: Array<Byte>): (Int64, Option<Exception>) {
    let out = ArrayList<Byte>()
    let herr = udpRequestHeader(socks5Addr, out)
    if (herr.isSome()) {
        return (0, herr)
    }
    if (Int64(out.size) + payload.size > maxLength) {
        return (0, Some(Exception("snell UDP payload too large")))
    }
    for (b in payload) {
        out.add(b)
    }
    let data = out.toArray()
    if (w is PacketFrameWriter) {
        let (_, ferr) = (w as PacketFrameWriter).getOrThrow().WritePacketFrame(data)
        if (ferr.isSome()) {
            return (0, ferr)
        }
        return (Int64(payload.size), None)
    }
    let (_, werr) = w.Write(data, 0, data.size)
    if (werr.isSome()) {
        return (0, werr)
    }
    return (Int64(payload.size), None)
}

// WritePacketResponse：响应地址格式 [0x04|0x06][IP][port] + payload。
public func WritePacketResponse(w: io.Writer, addr: net.Addr,
    payload: Array<Byte>): (Int64, Option<Exception>) {
    let aOpt = socks5.ParseAddrToSocksAddr(addr)
    if (aOpt.isNone()) {
        return (0, Some(Exception("snell UDP response address invalid")))
    }
    let ab = aOpt.getOrThrow().B
    let out = ArrayList<Byte>()
    if (ab.size >= 1 && ab[0] == socks5.AtypIPv4) {
        out.add(0x04)
        for (i in 1..(1 + 4 + 2)) {
            out.add(ab[i])
        }
    } else if (ab.size >= 1 && ab[0] == socks5.AtypIPv6) {
        out.add(0x06)
        for (i in 1..(1 + 16 + 2)) {
            out.add(ab[i])
        }
    } else {
        return (0, Some(Exception("snell UDP response address invalid")))
    }
    for (b in payload) {
        out.add(b)
    }
    let data = out.toArray()
    if (w is PacketFrameWriter) {
        let (_, ferr) = (w as PacketFrameWriter).getOrThrow().WritePacketFrame(data)
        if (ferr.isSome()) {
            return (0, ferr)
        }
    } else {
        let (_, werr) = w.Write(data, 0, data.size)
        if (werr.isSome()) {
            return (0, werr)
        }
    }
    return (Int64(payload.size), None)
}

// SnellUDPRequest：解析后的 UDP 请求（目标 socks5 地址 + 载荷）。
public class SnellUDPRequest {
    public let Target: socks5.Addr
    public let Payload: Array<Byte>

    public init(target: socks5.Addr, payload: Array<Byte>) {
        this.Target = target
        this.Payload = payload
    }
}

// ParseUDPRequest：解析 [0x01][域名/IP][payload]。
public func ParseUDPRequest(packet: Array<Byte>): (Option<SnellUDPRequest>, Option<Exception>) {
    if (packet.size < 2 || packet[0] != CommandUDPForward) {
        return (None, Some(Exception("snell invalid UDP request")))
    }
    let hostLen = Int64(packet[1])
    if (hostLen != 0) {
        if (packet.size <= 2 + hostLen + 2) {
            return (None, Some(Exception("snell invalid UDP domain request")))
        }
        let b = Array<Byte>(1 + 1 + hostLen + 2, repeat: 0)
        b[0] = socks5.AtypDomainName
        b[1..(1 + 1 + hostLen + 2)] = packet[1..(1 + 1 + hostLen + 2)]
        let payload = packet[(2 + hostLen + 2)..packet.size]
        return (Some(SnellUDPRequest(socks5.Addr(b), payload)), None)
    }
    if (packet.size < 3) {
        return (None, Some(Exception("snell invalid UDP IP request")))
    }
    let kind = packet[2]
    if (kind == 0x04) {
        if (packet.size < 3 + 4 + 2) {
            return (None, Some(Exception("snell invalid UDP IPv4 request")))
        }
        let b = Array<Byte>(1 + 4 + 2, repeat: 0)
        b[0] = socks5.AtypIPv4
        b[1..(1 + 4 + 2)] = packet[3..(3 + 4 + 2)]
        let payload = packet[(3 + 4 + 2)..packet.size]
        return (Some(SnellUDPRequest(socks5.Addr(b), payload)), None)
    }
    if (kind == 0x06) {
        if (packet.size < 3 + 16 + 2) {
            return (None, Some(Exception("snell invalid UDP IPv6 request")))
        }
        let b = Array<Byte>(1 + 16 + 2, repeat: 0)
        b[0] = socks5.AtypIPv6
        b[1..(1 + 16 + 2)] = packet[3..(3 + 16 + 2)]
        let payload = packet[(3 + 16 + 2)..packet.size]
        return (Some(SnellUDPRequest(socks5.Addr(b), payload)), None)
    }
    return (None, Some(Exception("snell invalid UDP address type")))
}

// ReadPacket：读一个响应帧并解析地址（[0x04|0x06][IP][port][payload]）。
public func ReadPacket(r: io.Reader, buf: Array<Byte>): (Int64, Option<net.Addr>,
    Option<Exception>) {
    let tmp = Array<Byte>(65535, repeat: 0)
    let (n, rerr) = r.Read(tmp, 0, tmp.size)
    if (rerr.isSome()) {
        return (0, None, rerr)
    }
    if (n < 1) {
        return (0, None, Some(Exception("insufficient UDP length")))
    }
    var headLen: Int64 = 1
    var atyp: Byte = 0
    if (tmp[0] == 0x04) {
        headLen += 4 + 2
        atyp = socks5.AtypIPv4
    } else if (tmp[0] == 0x06) {
        headLen += 16 + 2
        atyp = socks5.AtypIPv6
    } else {
        return (0, None, Some(Exception("ip version invalid")))
    }
    if (n < headLen) {
        return (0, None, Some(Exception("insufficient UDP length")))
    }
    let ab = Array<Byte>(1 + (headLen - 1), repeat: 0)
    ab[0] = atyp
    ab[1..(1 + (headLen - 1))] = tmp[1..headLen]
    let addrOpt = socks5.Addr(ab).UDPAddr()
    if (addrOpt.isNone()) {
        return (0, None, Some(Exception("parse addr error")))
    }
    var length = Int64(buf.size)
    if (n - headLen < length) {
        length = n - headLen
    }
    buf[0..length] = tmp[headLen..(headLen + length)]
    return (length, Some(addrOpt.getOrThrow()), None)
}

// PacketConn：Snell UDP 的 net.PacketConn 包装（帧直写接口透传）。
public class PacketConn <: net.PacketConn & io.Writer {
    private let conn: net.Conn
    private let rMux: Mutex
    private let wMux: Mutex

    init(conn: net.Conn) {
        this.conn = conn
        this.rMux = Mutex()
        this.wMux = Mutex()
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(b, offset, length)
    }

    public func WritePacketFrame(b: Array<Byte>): (Int64, Option<Exception>) {
        if (conn is Snell) {
            return (conn as Snell).getOrThrow().WritePacketFrame(b)
        }
        return conn.Write(b, 0, b.size)
    }

    public func WriteTo(b: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        wMux.lock()
        try {
            let aOpt = socks5.ParseAddrToSocksAddr(addr)
            if (aOpt.isNone()) {
                return (0, Some(socks5.ErrAddressNotSupported))
            }
            let payload = Array<Byte>(length, repeat: 0)
            payload[0..length] = b[offset..(offset + length)]
            return WritePacket(this, aOpt.getOrThrow().B, payload)
        } finally {
            wMux.unlock()
        }
    }

    public func ReadFrom(b: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr,
        Option<Exception>) {
        rMux.lock()
        try {
            let buf = Array<Byte>(length, repeat: 0)
            let (n, addrOpt, err) = ReadPacket(conn, buf)
            if (err.isSome()) {
                return (0, net.UDPAddr(netip.MustParseAddr("0.0.0.0"), 0), err)
            }
            b[offset..(offset + n)] = buf[0..n]
            return (n, addrOpt.getOrThrow(), None)
        } finally {
            rMux.unlock()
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

public func NewPacketConn(conn: net.Conn): PacketConn {
    return PacketConn(conn)
}
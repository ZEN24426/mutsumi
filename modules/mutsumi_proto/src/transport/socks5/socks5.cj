package mutsumi_proto.transport.socks5

// 对齐 mihomo transport/socks5/socks5.go（整包单文件）。
// 差异：
//   - Go 的 Addr 为 []byte，nil 表示非法；Cangjie 侧 Addr 为不可变字节包装类，
//     可失败路径（ParseAddr/SplitAddr/ReadAddr/DecodeUDPPacket 等）以 Option<Addr>
//     表达 nil 语义；
//   - io.ReadFull/conn 读写错误经元组 err 通道返回（项目惯例）；
//   - Authenticator 可空 → Option<constant.Authenticator>（接口已下沉契约层，#123 边 1）。

import std.collection.ArrayList
import std.convert.*

import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.auth
import mutsumi_contract.constant

// SOCKS error：RFC 1928 section 6。
public class SocksError <: Exception {
    public let Code: UInt8

    public init(code: UInt8) {
        super("SOCKS error: ${Int64(code)}")
        this.Code = code
    }
}

// Version 是 SOCKS5 协议版本号。
public let Version: UInt8 = 5

// SOCKS request commands（RFC 1928 section 4）。
public let CmdConnect: UInt8 = 1
public let CmdBind: UInt8 = 2
public let CmdUDPAssociate: UInt8 = 3

// SOCKS address types（RFC 1928 section 5）。
public let AtypIPv4: UInt8 = 1
public let AtypDomainName: UInt8 = 3
public let AtypIPv6: UInt8 = 4

// MaxAddrLen：SOCKS 地址最大字节数。
public let MaxAddrLen: Int64 = 1 + 1 + 255 + 2

// MaxAuthLen：SOCKS5 用户名/密码字段最大长度。
public let MaxAuthLen: Int64 = 255

const ipv4Len: Int64 = 4
const ipv6Len: Int64 = 16

// SOCKS errors（RFC 1928 section 6）。
public let ErrGeneralFailure: SocksError = SocksError(1)
public let ErrConnectionNotAllowed: SocksError = SocksError(2)
public let ErrNetworkUnreachable: SocksError = SocksError(3)
public let ErrHostUnreachable: SocksError = SocksError(4)
public let ErrConnectionRefused: SocksError = SocksError(5)
public let ErrTTLExpired: SocksError = SocksError(6)
public let ErrCommandNotSupported: SocksError = SocksError(7)
public let ErrAddressNotSupported: SocksError = SocksError(8)

// ErrAuth：认证失败的专用错误。
public let ErrAuth: Exception = Exception("auth failed")

// Addr：RFC 1928 section 5 定义的 SOCKS 地址。
public class Addr {
    public let B: Array<Byte>

    public init(b: Array<Byte>) {
        this.B = b
    }

    // String：host:port 文本形式（对齐 Go Addr.String）。
    public func String(): String {
        return AddrToString(this)
    }

    // UDPAddr：IPv4/IPv6 地址转 net.UDPAddr；其他 Atyp 返回 None。
    public func UDPAddr(): Option<net.UDPAddr> {
        return AddrUDPAddr(this)
    }
}

func be16(b: Array<Byte>, off: Int64): Int64 {
    return (Int64(b[off]) << 8) | Int64(b[off + 1])
}

// Addr.String：host:port 文本形式。
public func AddrToString(a: Addr): String {
    let b = a.B
    var host = ""
    var port = ""
    match (b[0]) {
        case t =>
            if (t == AtypDomainName) {
                let hostLen = Int64(b[1])
                host = String.fromUtf8(b[2..2 + hostLen])
                port = "${be16(b, 2 + hostLen)}"
            } else if (t == AtypIPv4) {
                host = netip.AddrFrom4(b[1..1 + ipv4Len]).toString()
                port = "${be16(b, 1 + ipv4Len)}"
            } else if (t == AtypIPv6) {
                host = netip.AddrFrom16(b[1..1 + ipv6Len]).toString()
                port = "${be16(b, 1 + ipv6Len)}"
            }
    }
    return net.JoinHostPort(host, port)
}

// Addr.UDPAddr：IPv4/IPv6 地址转 net.UDPAddr；其他 Atyp 返回 None。
public func AddrUDPAddr(a: Addr): Option<net.UDPAddr> {
    let b = a.B
    if (b.size == 0) {
        return None
    }
    match (b[0]) {
        case t =>
            if (t == AtypIPv4) {
                let ip = netip.AddrFrom4(b[1..1 + ipv4Len])
                return Some(net.UDPAddr(ip, UInt16(be16(b, 1 + ipv4Len))))
            }
            if (t == AtypIPv6) {
                let ip = netip.AddrFrom16(b[1..1 + ipv6Len])
                return Some(net.UDPAddr(ip, UInt16(be16(b, 1 + ipv6Len))))
            }
            return None
    }
}

public class User {
    public let Username: String
    public let Password: String

    public init(username: String, password: String) {
        this.Username = username
        this.Password = password
    }
}

func readFull(r: io.Reader, n: Int64): (Array<Byte>, Option<Exception>) {
    let buf = Array<Byte>(n, repeat: 0)
    let (_, err) = io.ReadFull(r, buf, 0, n)
    return (buf, err)
}

func connWrite(w: net.Conn, data: Array<Byte>): Option<Exception> {
    let (_, err) = w.Write(data, 0, data.size)
    return err
}

// ServerHandshake：服务端快速 SOCKS5 初始化，读取目标地址。
public func ServerHandshake(rw: net.Conn, authenticatorIn: Option<constant.Authenticator>): (Option<Addr>, UInt8, String, Option<Exception>) {
    var authenticator = authenticatorIn
    // read VER, NMETHODS, METHODS
    let (head0, err0) = readFull(rw, 2)
    if (err0.isSome()) {
        return (None, 0, "", err0)
    }
    let nmethods = head0[1]
    let (methods, err1) = readFull(rw, Int64(nmethods))
    if (err1.isSome()) {
        return (None, 0, "", err1)
    }

    if (nmethods == 1 && methods[0] == 0x02 /* will use password */ && authenticator.isNone()) {
        authenticator = Some(auth.AlwaysValid)
    }

    var user = ""
    if (authenticator.isSome()) {
        // write VER METHOD
        if (let Some(err) <- connWrite(rw, [5, 2])) {
            return (None, 0, "", Some(err))
        }

        // Get header
        let (header, errH) = readFull(rw, 2)
        if (errH.isSome()) {
            return (None, 0, "", errH)
        }

        // Get username
        let userLen = Int64(header[1])
        if (userLen <= 0) {
            let _ = connWrite(rw, [1, 1])
            return (None, 0, "", Some(ErrAuth))
        }
        let (userBuf, errU) = readFull(rw, userLen)
        if (errU.isSome()) {
            return (None, 0, "", errU)
        }
        user = String.fromUtf8(userBuf)

        // Get password
        let (passLenBuf, errPL) = readFull(rw, 1)
        if (errPL.isSome()) {
            return (None, 0, "", errPL)
        }
        let passLen = Int64(passLenBuf[0])
        if (passLen <= 0) {
            let _ = connWrite(rw, [1, 1])
            return (None, 0, "", Some(ErrAuth))
        }
        let (passBuf, errP) = readFull(rw, passLen)
        if (errP.isSome()) {
            return (None, 0, "", errP)
        }
        let pass = String.fromUtf8(passBuf)

        // Verify
        if (!(authenticator.getOrThrow()).Verify(user, pass)) {
            let _ = connWrite(rw, [1, 1])
            return (None, 0, "", Some(ErrAuth))
        }

        // Response auth state
        if (let Some(err) <- connWrite(rw, [1, 0])) {
            return (None, 0, "", Some(err))
        }
    } else {
        if (let Some(err) <- connWrite(rw, [5, 0])) {
            return (None, 0, "", Some(err))
        }
    }

    // read VER CMD RSV
    let (req, errR) = readFull(rw, 3)
    if (errR.isSome()) {
        return (None, 0, "", errR)
    }
    let command = req[1]

    let (addr, errA) = ReadAddr(rw)
    if (errA.isSome()) {
        return (None, command, "", errA)
    }

    match (command) {
        case c =>
            if (c == CmdConnect || c == CmdUDPAssociate) {
                // Acquire server listened address info
                match (ParseAddrToSocksAddr(rw.LocalAddr())) {
                    case Some(localAddr) =>
                        // write VER REP RSV ATYP BND.ADDR BND.PORT
                        let out = ArrayList<Byte>()
                        out.add(5)
                        out.add(0)
                        out.add(0)
                        for (b in localAddr.B) {
                            out.add(b)
                        }
                        if (let Some(err) <- connWrite(rw, out.toArray())) {
                            return (None, command, "", Some(err))
                        }
                    case None =>
                        return (None, command, "", Some(ErrAddressNotSupported))
                }
            } else {
                return (None, command, "", Some(ErrCommandNotSupported))
            }
    }
    return (addr, command, user, None)
}

// ClientHandshake：客户端快速 SOCKS5 初始化。
public func ClientHandshake(rw: io.ReadWriter, addr: Addr, command: UInt8, user: Option<User>): (Option<Addr>, Option<Exception>) {
    // VER, NMETHODS, METHODS
    var err: Option<Exception> = None
    if (user.isSome()) {
        let (_, e) = rw.Write([5, 1, 2], 0, 3)
        err = e
    } else {
        let (_, e) = rw.Write([5, 1, 0], 0, 3)
        err = e
    }
    if (err.isSome()) {
        return (None, err)
    }

    // VER, METHOD
    let (m, errM) = readFull(rw, 2)
    if (errM.isSome()) {
        return (None, errM)
    }
    if (m[0] != 5) {
        return (None, Some(Exception("SOCKS version error")))
    }

    if (m[1] == 2) {
        if (user.isNone()) {
            return (None, Some(ErrAuth))
        }
        let u = user.getOrThrow()

        // password protocol version
        let authMsg = ArrayList<Byte>()
        authMsg.add(1)
        authMsg.add(UInt8(u.Username.size))
        for (b in u.Username.toArray()) {
            authMsg.add(b)
        }
        authMsg.add(UInt8(u.Password.size))
        for (b in u.Password.toArray()) {
            authMsg.add(b)
        }
        let msg = authMsg.toArray()
        let (_, e) = rw.Write(msg, 0, msg.size)
        if (e.isSome()) {
            return (None, e)
        }

        let (authResp, errAR) = readFull(rw, 2)
        if (errAR.isSome()) {
            return (None, errAR)
        }
        if (authResp[1] != 0) {
            return (None, Some(Exception("rejected username/password")))
        }
    } else if (m[1] != 0) {
        return (None, Some(Exception("SOCKS need auth")))
    }

    // VER, CMD, RSV, ADDR
    let req = ArrayList<Byte>()
    req.add(5)
    req.add(command)
    req.add(0)
    for (b in addr.B) {
        req.add(b)
    }
    let reqBuf = req.toArray()
    let (_, e) = rw.Write(reqBuf, 0, reqBuf.size)
    if (e.isSome()) {
        return (None, e)
    }

    // VER, REP, RSV
    let (_, errR) = readFull(rw, 3)
    if (errR.isSome()) {
        return (None, errR)
    }

    return ReadAddr(rw)
}

// ReadAddr：从 r 读取一个 SOCKS 地址。
public func ReadAddr(r: io.Reader): (Option<Addr>, Option<Exception>) {
    let (first, err0) = readFull(r, 1)
    if (err0.isSome()) {
        return (None, err0)
    }
    match (first[0]) {
        case t =>
            if (t == AtypDomainName) {
                let (lenBuf, errL) = readFull(r, 1)
                if (errL.isSome()) {
                    return (None, errL)
                }
                let domainLength = Int64(lenBuf[0])
                let (rest, errR) = readFull(r, domainLength + 2)
                if (errR.isSome()) {
                    return (None, errR)
                }
                let out = ArrayList<Byte>()
                out.add(first[0])
                out.add(lenBuf[0])
                for (b in rest) {
                    out.add(b)
                }
                return (Some(Addr(out.toArray())), None)
            }
            if (t == AtypIPv4) {
                let (rest, errR) = readFull(r, ipv4Len + 2)
                if (errR.isSome()) {
                    return (None, errR)
                }
                let out = ArrayList<Byte>()
                out.add(first[0])
                for (b in rest) {
                    out.add(b)
                }
                return (Some(Addr(out.toArray())), None)
            }
            if (t == AtypIPv6) {
                let (rest, errR) = readFull(r, ipv6Len + 2)
                if (errR.isSome()) {
                    return (None, errR)
                }
                let out = ArrayList<Byte>()
                out.add(first[0])
                for (b in rest) {
                    out.add(b)
                }
                return (Some(Addr(out.toArray())), None)
            }
            return (None, Some(ErrAddressNotSupported))
    }
}

// SplitAddr：从 b 开头切出一个 SOCKS 地址，失败返回 None。
public func SplitAddr(b: Array<Byte>): Option<Addr> {
    if (b.size < 1) {
        return None
    }
    var addrLen: Int64 = 1
    match (b[0]) {
        case t =>
            if (t == AtypDomainName) {
                if (b.size < 2) {
                    return None
                }
                addrLen = 1 + 1 + Int64(b[1]) + 2
            } else if (t == AtypIPv4) {
                addrLen = 1 + ipv4Len + 2
            } else if (t == AtypIPv6) {
                addrLen = 1 + ipv6Len + 2
            } else {
                return None
            }
    }
    if (b.size < addrLen) {
        return None
    }
    return Some(Addr(b[0..addrLen].toArray()))
}

// ParseAddr：解析 "host:port" 文本为 SOCKS 地址，失败返回 None。
public func ParseAddr(s: String): Option<Addr> {
    let hp = try {
        net.SplitHostPort(s)
    } catch (e: Exception) {
        return None
    }
    let host = hp.Host
    let port = hp.Port

    let out = ArrayList<Byte>()
    match (netip.ParseAddr(host)) {
        case Some(ip) =>
            let ip4 = ip.Unmap()
            if (ip4.Is4()) {
                out.add(AtypIPv4)
                for (b in ip4.As4()) {
                    out.add(UInt8(b))
                }
            } else {
                out.add(AtypIPv6)
                for (b in ip.As16()) {
                    out.add(UInt8(b))
                }
            }
        case None =>
            if (host.size > 255) {
                return None
            }
            out.add(AtypDomainName)
            out.add(UInt8(host.size))
            for (b in host.toArray()) {
                out.add(b)
            }
    }

    match (UInt16.tryParse(port)) {
        case Some(portnum) =>
            out.add(UInt8(Int64(portnum >> 8)))
            out.add(UInt8(Int64(portnum & 0xFF)))
        case None =>
            return None
    }
    return Some(Addr(out.toArray()))
}

// ParseAddrToSocksAddr：net.Addr → SOCKS 地址（net.UDPAddr 快路径）。
public func ParseAddrToSocksAddr(addr: net.Addr): Option<Addr> {
    match (addr) {
        case ua: net.UDPAddr =>
            let out = ArrayList<Byte>()
            let ip4 = ua.IP.Unmap()
            if (ip4.Is4()) {
                out.add(AtypIPv4)
                for (b in ip4.As4()) {
                    out.add(UInt8(b))
                }
            } else {
                out.add(AtypIPv6)
                for (b in ua.IP.As16()) {
                    out.add(UInt8(b))
                }
            }
            out.add(UInt8(Int64(ua.Port >> 8)))
            out.add(UInt8(Int64(ua.Port & 0xFF)))
            return Some(Addr(out.toArray()))
        case _ =>
            // 其他 Addr 类型：回退 ParseAddr(addr.String())
            return ParseAddr(addr.toString())
    }
}

// AddrFromStdAddrPort：netip.AddrPort → SOCKS 地址（对照 Go AddrFromStdAddrPort）。
// Is4 走 IPv4 紧凑编码；其余（IPv6/4in6）统一 As16 + AtypIPv6。
public func AddrFromStdAddrPort(addrPort: netip.AddrPort): Addr {
    let out = ArrayList<Byte>()
    let addr = addrPort.addr
    if (addr.Is4()) {
        out.add(AtypIPv4)
        for (b in addr.As4()) {
            out.add(UInt8(b))
        }
    } else {
        out.add(AtypIPv6)
        for (b in addr.As16()) {
            out.add(UInt8(b))
        }
    }
    out.add(UInt8(Int64(addrPort.Port() >> 8)))
    out.add(UInt8(Int64(addrPort.Port() & 0xFF)))
    return Addr(out.toArray())
}

// DecodeUDPPacket：拆出 (addr, payload)；对 packet 具变异语义（Go 同名）。
public func DecodeUDPPacket(packet: Array<Byte>): (Option<Addr>, Array<Byte>, Option<Exception>) {
    if (packet.size < 5) {
        return (None, Array<Byte>(0, repeat: 0), Some(Exception("insufficient length of packet")))
    }
    // packet[0] 和 packet[1] 为保留字段
    if (packet[0] != 0 || packet[1] != 0) {
        return (None, Array<Byte>(0, repeat: 0), Some(Exception("reserved fields should be zero")))
    }
    if (packet[2] != 0 /* fragments */) {
        return (None, Array<Byte>(0, repeat: 0), Some(Exception("discarding fragmented payload")))
    }

    match (SplitAddr(packet[3..packet.size])) {
        case Some(addr) =>
            return (Some(addr), packet[(3 + addr.B.size)..packet.size], None)
        case None =>
            return (None, Array<Byte>(0, repeat: 0), Some(Exception("failed to read UDP header")))
    }
}

// EncodeUDPPacket：addr + payload → UDP 报文（前置 3 字节保留头）。
public func EncodeUDPPacket(addr: Addr, payload: Array<Byte>): (Array<Byte>, Option<Exception>) {
    let out = ArrayList<Byte>()
    out.add(0)
    out.add(0)
    out.add(0)
    for (b in addr.B) {
        out.add(b)
    }
    for (b in payload) {
        out.add(b)
    }
    return (out.toArray(), None)
}

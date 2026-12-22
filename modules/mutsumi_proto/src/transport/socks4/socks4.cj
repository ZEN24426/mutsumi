package mutsumi_proto.transport.socks4

// 对齐 mihomo transport/socks4/socks4.go。
// 差异：rw 参数类型用项目 io.Reader & io.Writer（Go io.ReadWriter）；
// ServerHandshake 的 Authenticator 可空 → Option<constant.Authenticator>（接口已下沉契约层，#123 边 1）。

import std.collection.ArrayList
import std.convert.*

import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant

public let Version: UInt8 = 0x04

public let CmdConnect: UInt8 = 0x01
public let CmdBind: UInt8 = 0x02

// SOCKS4 reply codes。
public let RequestGranted: UInt8 = 90
public let RequestRejected: UInt8 = 91
public let RequestIdentdFailed: UInt8 = 92
public let RequestIdentdMismatched: UInt8 = 93

let errVersionMismatched: Exception = Exception("version code mismatched")
let errCommandNotSupported: Exception = Exception("command not supported")
let errIPv6NotSupported: Exception = Exception("IPv6 not supported")

public let ErrRequestRejected: Exception = Exception("request rejected or failed")
public let ErrRequestIdentdFailed: Exception =
    Exception("request rejected because SOCKS server cannot connect to identd on the client")
public let ErrRequestIdentdMismatched: Exception =
    Exception("request rejected because the client program and identd report different user-ids")
public let ErrRequestUnknownCode: Exception = Exception("request failed with unknown code")

// SOCKS4A 保留网段：0.0.0.0/24（非 unspecified 且落在网段内即为 4A 域名模式）。
func isReservedIP(ip: netip.Addr): Bool {
    if (ip.IsUnspecified()) {
        return false
    }
    let subnet = netip.MustParsePrefix("0.0.0.0/24")
    return subnet.Contains(ip.Unmap())
}

func readUntilNull(r: io.Reader): (Array<Byte>, Option<Exception>) {
    const maxLen = 256
    let buf = ArrayList<Byte>()
    let one = Array<Byte>(1, repeat: 0)
    while (true) {
        let (_, err) = io.ReadFull(r, one, 0, 1)
        if (err.isSome()) {
            return (Array<Byte>(0, repeat: 0), err)
        }
        if (one[0] == 0) {
            return (buf.toArray(), None)
        }
        if (buf.size >= maxLen) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("readUntilNull: data too long")))
        }
        buf.add(one[0])
    }
    throw IllegalStateException("unreachable")
}

// ServerHandshake：服务端 SOCKS4/4A 握手，返回 (addr 文本, command, user, err)。
public func ServerHandshake(rw: io.ReadWriter, authenticator: Option<constant.Authenticator>): (String, UInt8, String, Option<Exception>) {
    // 读 8 字节请求头
    let req = Array<Byte>(8, repeat: 0)
    let (_, err0) = io.ReadFull(rw, req, 0, 8)
    if (err0.isSome()) {
        return ("", 0, "", err0)
    }

    if (req[0] != Version) {
        return ("", 0, "", Some(errVersionMismatched))
    }

    let command = req[1]
    if (command != CmdConnect) {
        return ("", command, "", Some(errCommandNotSupported))
    }

    let dstIP = netip.AddrFrom4(req[4..8])
    let dstPort = ((Int64(req[2]) << 8) | Int64(req[3]))

    // USERID
    let (userID, errU) = readUntilNull(rw)
    if (errU.isSome()) {
        return ("", command, "", errU)
    }
    let user = String.fromUtf8(userID)

    var host = ""
    if (isReservedIP(dstIP)) {
        // SOCKS4A：读目标域名
        let (target, errT) = readUntilNull(rw)
        if (errT.isSome()) {
            return ("", command, "", errT)
        }
        host = String.fromUtf8(target)
    }

    let port = "${dstPort}"
    let addr = if (host != "") {
        net.JoinHostPort(host, port)
    } else {
        net.JoinHostPort(dstIP.toString(), port)
    }

    // SOCKS4 只支持 USERID 认证。
    var code: UInt8 = RequestGranted
    var err: Option<Exception> = None
    if (authenticator.isSome() && !(authenticator.getOrThrow()).Verify(user, "")) {
        code = RequestIdentdMismatched
        err = Some(ErrRequestIdentdMismatched)
    }

    let reply = Array<Byte>(8, repeat: 0)
    reply[0] = 0x00 // reply code
    reply[1] = code // result code
    let ip4 = dstIP.As4()
    var i: Int64 = 0
    while (i < 4) {
        reply[4 + i] = ip4[i]
        i += 1
    }
    reply[2] = req[2]
    reply[3] = req[3]

    let (_, wErr) = rw.Write(reply, 0, 8)
    if (err.isNone()) {
        err = wErr
    }
    return (addr, command, user, err)
}

// ClientHandshake：客户端 SOCKS4/4A 握手。
public func ClientHandshake(rw: io.ReadWriter, addr: String, command: UInt8, userID: String): Option<Exception> {
    let hp = try {
        net.SplitHostPort(addr)
    } catch (e: Exception) {
        return Some(e)
    }

    let port = match (UInt16.tryParse(hp.Port)) {
        case Some(p) =>
            p
        case None =>
            return Some(Exception("invalid port ${hp.Port}"))
    }

    let dstIPOpt = netip.ParseAddr(hp.Host)
    let dstIP: netip.Addr
    if (dstIPOpt.isNone()) {
        // HOST（SOCKS4A）
        dstIP = netip.MustParseAddr("0.0.0.1")
    } else {
        dstIP = dstIPOpt.getOrThrow().Unmap()
        if (dstIP.Is6()) {
            return Some(errIPv6NotSupported)
        }
    }

    let req = ArrayList<Byte>()
    req.add(Version)
    req.add(command)
    req.add(UInt8(Int64(port >> 8)))
    req.add(UInt8(Int64(port & 0xFF)))
    for (b in dstIP.As4()) {
        req.add(b)
    }
    for (b in userID.toArray()) {
        req.add(b)
    }
    req.add(0) // NULL

    if (isReservedIP(dstIP)) {
        // SOCKS4A：追加域名
        for (b in hp.Host.toArray()) {
            req.add(b)
        }
        req.add(0) // NULL
    }

    let reqBuf = req.toArray()
    let (_, errW) = rw.Write(reqBuf, 0, reqBuf.size)
    if (errW.isSome()) {
        return errW
    }

    let resp = Array<Byte>(8, repeat: 0)
    let (_, errR) = io.ReadFull(rw, resp, 0, 8)
    if (errR.isSome()) {
        return errR
    }

    if (resp[0] != 0x00) {
        return Some(errVersionMismatched)
    }

    if (resp[1] == RequestGranted) {
        return None
    }
    if (resp[1] == RequestRejected) {
        return Some(ErrRequestRejected)
    }
    if (resp[1] == RequestIdentdFailed) {
        return Some(ErrRequestIdentdFailed)
    }
    if (resp[1] == RequestIdentdMismatched) {
        return Some(ErrRequestIdentdMismatched)
    }
    return Some(ErrRequestUnknownCode)
}

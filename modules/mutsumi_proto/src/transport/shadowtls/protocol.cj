package mutsumi_proto.transport.shadowtls

// 对照 mihomo transport/shadowtls/protocol.go（v1.19.34 全量）。
// 本文件只做"帧"层：TLS 记录读取、v1 握手中继、ClientHello/ServerHello 解析。
// 与上游一致：读帧**不校验长度上限**（上游 protocol.go:31-43 无 length 检查）。

import mutsumi_base.common.io
import mutsumi_base.common.net

// protocol.go:11-29（stlsHeaderSize/stlsApplicationData/stlsMaxPlaintext 见 shadowtls.cj）
let stlsTlsRandomSize: Int64 = 32

let stlsTlsSessionIDSize: Int64 = 32

let stlsClientHello: Int64 = 1

let stlsServerHello: Int64 = 2

let stlsChangeCipherSpec: Int64 = 20

let stlsAlert: Int64 = 21

let stlsHandshake: Int64 = 22

let stlsHmacSize: Int64 = 4

let stlsServerRandomIndex: Int64 = 11

let stlsSessionIDLengthIndex: Int64 = 43

func be16(b: Array<Byte>, off: Int64): Int64 {
    return (Int64(b[off]) << 8) | Int64(b[off + 1])
}

func byteEq(a: Array<Byte>, ai: Int64, b: Array<Byte>, bi: Int64, n: Int64): Bool {
    if (ai + n > a.size || bi + n > b.size) {
        return false
    }
    for (i in 0..n) {
        if (a[ai + i] != b[bi + i]) {
            return false
        }
    }
    return true
}

func unexpectedEof(): Option<Exception> {
    return Some(io.ErrUnexpectedEOFException())
}

// ReadFrame：5 字节头 + 长度 = 一整条 TLS 记录（含头）。
public func ReadFrame(reader: io.Reader): (Array<Byte>, Option<Exception>) {
    let header = Array<Byte>(stlsHeaderSize, repeat: 0)
    let (_, e0) = io.ReadFull(reader, header, 0, stlsHeaderSize)
    if (e0.isSome()) {
        return (header, e0)
    }
    let length = be16(header, 3)
    let frame = Array<Byte>(stlsHeaderSize + length, repeat: 0)
    frame[0..stlsHeaderSize] = header[0..stlsHeaderSize]
    if (length > 0) {
        let (_, e1) = io.ReadFull(reader, frame, stlsHeaderSize, length)
        if (e1.isSome()) {
            return (Array<Byte>(0, repeat: 0), e1)
        }
    }
    return (frame, None)
}

// CopyUntilHandshakeFinished：v1 握手中继（上游 protocol.go:45-68）——
// 逐帧转发，直到"看到 CCS 之后又出现一条非 CCS 记录"（即 Finished）为止。
public func CopyUntilHandshakeFinished(dst: net.Conn, src: io.Reader): Option<Exception> {
    var seenChangeCipherSpec = false
    while (true) {
        let (frame, e) = ReadFrame(src)
        if (e.isSome()) {
            return e
        }
        let (_, we) = writeAll(dst, frame, 0, frame.size)
        if (we.isSome()) {
            return we
        }
        let kind = Int64(frame[0])
        if (kind != stlsHandshake) {
            if (kind != stlsChangeCipherSpec) {
                return Some(Exception("shadow-tls: unexpected TLS record type: ${kind}"))
            }
            if (!seenChangeCipherSpec) {
                seenChangeCipherSpec = true
                continue
            }
        }
        if (seenChangeCipherSpec) {
            return None
        }
    }
    throw IllegalStateException("unreachable")
}

// ExtractServerName：ClientHello → SNI（上游 protocol.go:70-124）。
public func ExtractServerName(frame: Array<Byte>): (String, Option<Exception>) {
    if (frame.size < stlsHeaderSize + 4 ||
        Int64(frame[0]) != stlsHandshake || Int64(frame[stlsHeaderSize]) != stlsClientHello) {
        return ("", Some(Exception("shadow-tls: invalid ClientHello")))
    }
    let helloLength = (Int64(frame[stlsHeaderSize + 1]) << 16) |
        (Int64(frame[stlsHeaderSize + 2]) << 8) | Int64(frame[stlsHeaderSize + 3])
    let tailOff = stlsHeaderSize + 4
    if (helloLength > frame.size - tailOff) {
        return ("", unexpectedEof())
    }
    // hello = frame[tailOff .. tailOff+helloLength]，下面 offset 均相对 hello 起点
    let helloOff = tailOff
    let helloLen = helloLength
    if (helloLen < 2 + stlsTlsRandomSize + 1) {
        return ("", unexpectedEof())
    }
    var offset: Int64 = 2 + stlsTlsRandomSize
    let sessionIDLength = Int64(frame[helloOff + offset])
    offset += 1
    if (offset + sessionIDLength + 2 > helloLen) {
        return ("", unexpectedEof())
    }
    offset += sessionIDLength
    let cipherSuitesLength = be16(frame, helloOff + offset)
    offset += 2
    if (offset + cipherSuitesLength + 1 > helloLen) {
        return ("", unexpectedEof())
    }
    offset += cipherSuitesLength
    let compressionMethodsLength = Int64(frame[helloOff + offset])
    offset += 1
    if (offset + compressionMethodsLength == helloLen) {
        return ("", Some(Exception("shadow-tls: ClientHello has no SNI")))
    }
    if (offset + compressionMethodsLength + 2 > helloLen) {
        return ("", unexpectedEof())
    }
    offset += compressionMethodsLength
    let extensionsLength = be16(frame, helloOff + offset)
    offset += 2
    if (offset + extensionsLength > helloLen) {
        return ("", unexpectedEof())
    }
    var extOff = helloOff + offset
    var extLen = extensionsLength
    while (extLen >= 4) {
        let extensionType = be16(frame, extOff)
        let extensionLength = be16(frame, extOff + 2)
        extOff += 4
        extLen -= 4
        if (extensionLength > extLen) {
            return ("", unexpectedEof())
        }
        if (extensionType == 0) {
            return ParseServerNameExtension(frame, extOff, extensionLength)
        }
        extOff += extensionLength
        extLen -= extensionLength
    }
    return ("", Some(Exception("shadow-tls: ClientHello has no SNI")))
}

// ParseServerNameExtension：server_name 扩展 → 主机名（protocol.go:126-148）。
public func ParseServerNameExtension(frame: Array<Byte>, off: Int64,
    length: Int64): (String, Option<Exception>) {
    if (length < 2) {
        return ("", unexpectedEof())
    }
    let listLength = be16(frame, off)
    if (listLength > length - 2) {
        return ("", unexpectedEof())
    }
    var listOff = off + 2
    var listLen = listLength
    while (listLen >= 3) {
        let nameType = Int64(frame[listOff])
        let nameLength = be16(frame, listOff + 1)
        listOff += 3
        listLen -= 3
        if (nameLength > listLen) {
            return ("", unexpectedEof())
        }
        if (nameType == 0 && nameLength > 0) {
            return (String.fromUtf8(frame[listOff..(listOff + nameLength)]), None)
        }
        listOff += nameLength
        listLen -= nameLength
    }
    return ("", Some(Exception("shadow-tls: ClientHello has no host name")))
}

// ExtractServerRandom：ServerHello → 32 字节随机数；长度不足或非 ServerHello 返回空。
public func ExtractServerRandom(frame: Array<Byte>): Array<Byte> {
    if (frame.size < stlsServerRandomIndex + stlsTlsRandomSize ||
        Int64(frame[0]) != stlsHandshake || Int64(frame[stlsHeaderSize]) != stlsServerHello) {
        return Array<Byte>(0, repeat: 0)
    }
    let out = Array<Byte>(stlsTlsRandomSize, repeat: 0)
    out[0..stlsTlsRandomSize] = frame[stlsServerRandomIndex..(stlsServerRandomIndex + stlsTlsRandomSize)]
    return out
}

// IsServerHelloSupportTLS13：ServerHello 的 supported_versions(43) 是否为 0x0304。
public func IsServerHelloSupportTLS13(frame: Array<Byte>): Bool {
    if (frame.size <= stlsSessionIDLengthIndex || Int64(frame[0]) != stlsHandshake ||
        Int64(frame[stlsHeaderSize]) != stlsServerHello) {
        return false
    }
    var offset = stlsSessionIDLengthIndex
    let sessionIDLength = Int64(frame[offset])
    offset += 1
    if (offset + sessionIDLength + 3 + 2 > frame.size) {
        return false
    }
    offset += sessionIDLength + 3
    let extensionsLength = be16(frame, offset)
    offset += 2
    if (offset + extensionsLength > frame.size) {
        return false
    }
    var extOff = offset
    var extLen = extensionsLength
    while (extLen >= 4) {
        let extensionType = be16(frame, extOff)
        let extensionLength = be16(frame, extOff + 2)
        extOff += 4
        extLen -= 4
        if (extensionLength > extLen) {
            return false
        }
        if (extensionType == 43) {
            return extensionLength == 2 && be16(frame, extOff) == 0x0304
        }
        extOff += extensionLength
        extLen -= extensionLength
    }
    return false
}

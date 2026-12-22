package mutsumi_core.component.quic

// RFC 9000/9001 长头包（Initial/Handshake/0-RTT）构造与解包。
// 当前只覆盖 AES-128-GCM 套件；ChaCha20-Poly1305 待后续批。

import std.collection.ArrayList

import mutsumi_base.common.crypto.{AES, GCM}

public func CopyBytes(a: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(a.size, repeat: 0)
    var i: Int64 = 0
    while (i < a.size) {
        out[i] = a[i]
        i += 1
    }
    return out
}

public class LongPacket {
    public var first: Byte = 0
    public var version: UInt32 = 0
    public var dcid: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var scid: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var token: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var packetNumber: Int64 = 0
    public var frames: Array<Byte> = Array<Byte>(0, repeat: 0)
}

public func HeaderProtectionMask(hpKey: Array<Byte>, sample: Array<Byte>): Array<Byte> {
    let block = AES(hpKey)
    let mask = Array<Byte>(16, repeat: 0)
    let src = Array<Byte>(16, repeat: 0)
    for (i in 0..16) {
        src[i] = sample[i]
    }
    block.encryptBlock(src, mask)
    return mask
}

func be32(v: UInt32): Array<Byte> {
    return [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
}

func pnBytes(pn: Int64, len: Int64): Array<Byte> {
    let out = Array<Byte>(len, repeat: 0)
    var i: Int64 = 0
    while (i < len) {
        out[len - 1 - i] = UInt8((pn >> (8 * i)) & 0xff)
        i += 1
    }
    return out
}

// SealLongPacket：构造并加密一个长头包。firstBase 只使用低 4 位类型与
// 保留位，PN 长度固定 4 字节（调用方无需自行补 PADDING）。
public func SealLongPacket(firstBase: Byte, version: UInt32, dcid: Array<Byte>, scid: Array<Byte>,
    token: Array<Byte>, packetNumber: Int64, frames: Array<Byte>, keys: PacketKeys): Array<Byte> {
    let pnLen: Int64 = 4
    let header = ArrayList<Byte>()
    header.add(firstBase | 0x03)
    for (b in be32(version)) {
        header.add(b)
    }
    header.add(UInt8(dcid.size))
    for (b in dcid) {
        header.add(b)
    }
    header.add(UInt8(scid.size))
    for (b in scid) {
        header.add(b)
    }
    if (((firstBase >> 4) & 0x03) == 0) {
        AppendVarint(UInt64(token.size), header)
        for (b in token) {
            header.add(b)
        }
    }
    // length = PN + ciphertext(frames+16)
    AppendVarint(UInt64(pnLen + frames.size + 16), header)
    let pnOff = header.size
    let pnb = pnBytes(packetNumber, pnLen)
    for (b in pnb) {
        header.add(b)
    }
    let aad = header.toArray()
    let nonce = NonceFor(keys.iv, packetNumber)
    let ciphertext = GCM(AES(keys.key)).Seal(nonce, frames, aad)
    // 头 + 密文一次精确分配后整段切片赋值，不再逐字节搬进 ArrayList。
    let hlen = Int64(aad.size)
    let clen = Int64(ciphertext.size)
    let out = Array<Byte>(hlen + clen, repeat: 0)
    out[0..hlen] = aad
    if (clen > 0) {
        out[hlen..(hlen + clen)] = ciphertext
    }
    // 样本从 PN 起点 +4 开始，固定 16 字节；PN 长 4 时正好是密文开头。
    let sample = out[pnOff + 4..pnOff + 20]
    let mask = HeaderProtectionMask(keys.hp, sample)
    out[0] = out[0] ^ (mask[0] & 0x0f)
    for (i in 0..pnLen) {
        out[pnOff + i] = out[pnOff + i] ^ mask[1 + i]
    }
    return out
}

// OpenLongPacket：去除头保护并解密。largestPN 用于包号重建（-1 表示无历史）。
public func OpenLongPacket(packet: Array<Byte>, keys: PacketKeys,
    largestPN: Int64): (LongPacket, Option<Exception>) {
    let result = LongPacket()
    if (packet.size < 7) {
        return (result, Some(QUICException("packet too short")))
    }
    let first = packet[0]
    if ((first & 0x80) == 0) {
        return (result, Some(QUICException("not a long header packet")))
    }
    result.first = first
    result.version = (UInt32(packet[1]) << 24) | (UInt32(packet[2]) << 16) |
        (UInt32(packet[3]) << 8) | UInt32(packet[4])
    var pos: Int64 = 5
    let dcidLen = Int64(packet[pos])
    pos += 1
    if (pos + dcidLen > packet.size) {
        return (result, Some(QUICException("truncated dcid")))
    }
    result.dcid = CopyBytes(packet[pos..pos + dcidLen])
    pos += dcidLen
    if (pos >= packet.size) {
        return (result, Some(QUICException("truncated scid length")))
    }
    let scidLen = Int64(packet[pos])
    pos += 1
    if (pos + scidLen > packet.size) {
        return (result, Some(QUICException("truncated scid")))
    }
    result.scid = CopyBytes(packet[pos..pos + scidLen])
    pos += scidLen
    let typeBits = (first >> 4) & 0x03
    if (typeBits == 0) {
        let tokenLenOpt = ReadVarint(packet, pos)
        if (tokenLenOpt.isNone()) {
            return (result, Some(QUICException("bad token length")))
        }
        let (tokenLen, p1) = tokenLenOpt.getOrThrow()
        pos = p1
        if (pos + Int64(tokenLen) > packet.size) {
            return (result, Some(QUICException("truncated token")))
        }
        result.token = CopyBytes(packet[pos..pos + Int64(tokenLen)])
        pos += Int64(tokenLen)
    }
    let lengthOpt = ReadVarint(packet, pos)
    if (lengthOpt.isNone()) {
        return (result, Some(QUICException("bad length")))
    }
    let (payloadLen, p2) = lengthOpt.getOrThrow()
    pos = p2
    let pnOff = pos
    let packetEnd = pos + Int64(payloadLen)
    if (packetEnd > packet.size || packetEnd <= pnOff + 4 || pnOff + 20 > packetEnd) {
        return (result, Some(QUICException("bad payload length or sample unavailable")))
    }
    let sample = packet[pnOff + 4..pnOff + 20]
    let mask = HeaderProtectionMask(keys.hp, sample)
    let realFirst = first ^ (mask[0] & 0x0f)
    let pnLen = Int64(realFirst & 0x03) + 1
    if (pnOff + pnLen > packetEnd) {
        return (result, Some(QUICException("truncated packet number")))
    }
    let aad = Array<Byte>(pnOff + pnLen, repeat: 0)
    for (i in 0..pnOff + pnLen) {
        aad[i] = packet[i]
    }
    aad[0] = realFirst
    var truncated: Int64 = 0
    for (i in 0..pnLen) {
        let b = packet[pnOff + i] ^ mask[1 + i]
        aad[pnOff + i] = b
        truncated = (truncated << 8) | Int64(b)
    }
    let pn = DecodePacketNumber(pnLen, largestPN, truncated)
    result.packetNumber = pn
    let ciphertext = packet[pnOff + pnLen..packetEnd]
    let nonce = NonceFor(keys.iv, pn)
    let (plain, err) = GCM(AES(keys.key)).Open(nonce, ciphertext, aad)
    if (err.isSome()) {
        return (result, Some(QUICException("packet decryption failed: ${err.getOrThrow().message}")))
    }
    result.frames = plain
    return (result, None)
}

public class QUICException <: Exception {
    public init(message: String) {
        super(message)
    }
}
public class ShortPacket {
    public var first: Byte = 0
    public var packetNumber: Int64 = 0
    public var frames: Array<Byte> = Array<Byte>(0, repeat: 0)
}

// SealShortPacket：1-RTT 短头包（PN 固定 4 字节；DCID 长度由连接保存）。
public func SealShortPacket(dcid: Array<Byte>, packetNumber: Int64, frames: Array<Byte>,
    keys: PacketKeys, keyPhase: Bool): Array<Byte> {
    let pnLen: Int64 = 4
    var first: Byte = 0x40
    if (keyPhase) {
        first |= 0x04
    }
    first |= UInt8(pnLen - 1)
    // 短头长度固定可算：1 + dcid + pnLen。头直接写进预分配数组，省掉 ArrayList 往返。
    let dlen = Int64(dcid.size)
    let hlen = 1 + dlen + pnLen
    let pnOff = 1 + dlen
    let aad = Array<Byte>(hlen, repeat: 0)
    aad[0] = first
    if (dlen > 0) {
        aad[1..(1 + dlen)] = dcid
    }
    aad[pnOff..(pnOff + pnLen)] = pnBytes(packetNumber, pnLen)
    let ciphertext = GCM(AES(keys.key)).Seal(NonceFor(keys.iv, packetNumber), frames, aad)
    let clen = Int64(ciphertext.size)
    let packet = Array<Byte>(hlen + clen, repeat: 0)
    packet[0..hlen] = aad
    if (clen > 0) {
        packet[hlen..(hlen + clen)] = ciphertext
    }
    let sample = packet[pnOff + 4..pnOff + 20]
    let mask = HeaderProtectionMask(keys.hp, sample)
    packet[0] = packet[0] ^ (mask[0] & 0x1f)
    for (i in 0..pnLen) {
        packet[pnOff + i] = packet[pnOff + i] ^ mask[1 + i]
    }
    return packet
}

public func OpenShortPacket(packet: Array<Byte>, dcidLen: Int64, keys: PacketKeys,
    largestPN: Int64): (ShortPacket, Option<Exception>) {
    let result = ShortPacket()
    if (dcidLen < 0 || dcidLen > 20 || packet.size < 1 + dcidLen + 20) {
        return (result, Some(QUICException("short packet too short")))
    }
    let first = packet[0]
    if ((first & 0x80) != 0) {
        return (result, Some(QUICException("not a short header packet")))
    }
    let pnOff = 1 + dcidLen
    let sample = packet[pnOff + 4..pnOff + 20]
    let mask = HeaderProtectionMask(keys.hp, sample)
    let realFirst = first ^ (mask[0] & 0x1f)
    let pnLen = Int64(realFirst & 0x03) + 1
    if (pnOff + pnLen > packet.size) {
        return (result, Some(QUICException("truncated short packet number")))
    }
    let aad = Array<Byte>(pnOff + pnLen, repeat: 0)
    for (i in 0..pnOff + pnLen) {
        aad[i] = packet[i]
    }
    aad[0] = realFirst
    var truncated: Int64 = 0
    for (i in 0..pnLen) {
        let b = packet[pnOff + i] ^ mask[1 + i]
        aad[pnOff + i] = b
        truncated = (truncated << 8) | Int64(b)
    }
    let pn = DecodePacketNumber(pnLen, largestPN, truncated)
    result.first = realFirst
    result.packetNumber = pn
    let ciphertext = packet[pnOff + pnLen..packet.size]
    let (plain, err) = GCM(AES(keys.key)).Open(NonceFor(keys.iv, pn), ciphertext, aad)
    if (err.isSome()) {
        return (result, Some(QUICException("short dec failed first=${realFirst} pn=${pn} pnLen=${pnLen}")))
    }
    result.frames = plain
    return (result, None)
}

// 包缓冲：一次预分配 + len 游标，追加走整段切片赋值。
// 取代 ArrayList<Byte> 逐字节 add——发送侧每包要搬 ~1200B，单元素循环是全链路最热的一段。
// SDK 1.0.6 的 ArrayList 没有 addAll，dst[a..b] = src 是唯一可用的批量原语
// （与 quic/bytequeue.cj 同口径）。
public class PacketBuf {
    public var buf: Array<Byte>
    public var len: Int64 = 0

    public init(cap: Int64) {
        this.buf = Array<Byte>(cap, repeat: 0)
    }

    public func size(): Int64 {
        return len
    }

    public func ensure(need: Int64): Unit {
        if (Int64(buf.size) - len >= need) {
            return
        }
        var ncap = Int64(buf.size) * 2
        while (ncap < len + need) {
            ncap *= 2
        }
        let nb = Array<Byte>(ncap, repeat: 0)
        nb[0..len] = buf[0..len]
        buf = nb
    }

    public func put(b: Byte): Unit {
        ensure(1)
        buf[len] = b
        len += 1
    }

    public func putAll(a: Array<Byte>): Unit {
        let n = Int64(a.size)
        if (n == 0) {
            return
        }
        ensure(n)
        buf[len..(len + n)] = a
        len += n
    }

    public func putVarint(v: UInt64): Unit {
        ensure(8)
        if (v <= 0x3f) {
            buf[len] = UInt8(v)
            len += 1
        } else if (v <= 0x3fff) {
            buf[len] = UInt8(0x40 | UInt8(v >> 8))
            len += 1
            buf[len] = UInt8(v & 0xff)
            len += 1
        } else if (v <= 0x3fffffff) {
            buf[len] = UInt8(0x80 | UInt8(v >> 24))
            len += 1
            buf[len] = UInt8((v >> 16) & 0xff)
            len += 1
            buf[len] = UInt8((v >> 8) & 0xff)
            len += 1
            buf[len] = UInt8(v & 0xff)
            len += 1
        } else {
            buf[len] = UInt8(0xc0 | UInt8(v >> 56))
            len += 1
            var shift: UInt64 = 48
            while (shift > 0) {
                buf[len] = UInt8((v >> shift) & 0xff)
                len += 1
                shift -= 8
            }
            buf[len] = UInt8(v & 0xff)
            len += 1
        }
    }

    // 已写入前缀的别名视图。每个包各建一个 PacketBuf，因此包发出后无人再改这份缓冲，
    // 交给 SentPacket 作重传载荷是安全的（重传侧只读不写）。
    public func view(): Array<Byte> {
        return buf[0..len]
    }
}

// 出队前 n 个元素。逐个 remove(at: 0) 的开销随队列长度线性增长，
// 整批一次重建只付一次拷贝；sendPending 每轮只调一次。
public func dropQueued(queue: ArrayList<Array<Byte>>, n: Int64): Unit {
    if (n <= 0) {
        return
    }
    if (n >= Int64(queue.size)) {
        queue.clear()
        return
    }
    let rest = ArrayList<Array<Byte>>()
    var j = n
    while (j < Int64(queue.size)) {
        rest.add(queue[j])
        j += 1
    }
    queue.clear()
    for (f in rest) {
        queue.add(f)
    }
}

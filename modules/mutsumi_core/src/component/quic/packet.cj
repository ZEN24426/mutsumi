package mutsumi_core.component.quic

// RFC 9000/9001 长头包（Initial/Handshake/0-RTT）构造与解包。
// 当前只覆盖 AES-128-GCM 套件；ChaCha20-Poly1305 待后续批。

import std.collection.ArrayList

import mutsumi_base.common.crypto.{AES, EvpAead, GCM}

public func CopyBytes(a: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(a.size, repeat: 0)
    var i: Int64 = 0
    while (i < a.size) {
        out[i] = a[i]
        i += 1
    }
    return out
}

public func CopyBytesRange(a: Array<Byte>, off: Int64, len: Int64): Array<Byte> {
    let out = Array<Byte>(len, repeat: 0)
    copyRangeBytes(out, 0, a, off, len)
    return out
}


// 以缓存 EVP 引擎做原地加解密；EVP 不可用时回退旧 GCM 路径（逐字节等价）。
func sealAead(keys: PacketKeys, src: Array<Byte>, srcOff: Int64, srcLen: Int64,
    aad: Array<Byte>, aadOff: Int64, aadLen: Int64, dst: Array<Byte>, dstOff: Int64): Unit {
    match (keys.evpOpt) {
        case Some(evp) =>
            let _ = evp.SealInto(keys.nonceScratch, src, srcOff, srcLen, aad, aadOff, aadLen,
                dst, dstOff)
        case None =>
            let pt = Array<Byte>(srcLen, repeat: 0)
            var i: Int64 = 0
            while (i < srcLen) {
                pt[i] = src[srcOff + i]
                i += 1
            }
            let ad = Array<Byte>(aadLen, repeat: 0)
            i = 0
            while (i < aadLen) {
                ad[i] = aad[aadOff + i]
                i += 1
            }
            let ct = GCM(AES(keys.key)).Seal(keys.nonceScratch, pt, ad)
            i = 0
            while (i < Int64(ct.size)) {
                dst[dstOff + i] = ct[i]
                i += 1
            }
    }
}

func openAead(keys: PacketKeys, src: Array<Byte>, srcOff: Int64, srcLen: Int64,
    aad: Array<Byte>, aadOff: Int64, aadLen: Int64, dst: Array<Byte>, dstOff: Int64): Option<Int64> {
    match (keys.evpOpt) {
        case Some(evp) =>
            return evp.OpenInto(keys.nonceScratch, src, srcOff, srcLen, aad, aadOff, aadLen,
                dst, dstOff)
        case None =>
            let cs = Array<Byte>(srcLen, repeat: 0)
            var i: Int64 = 0
            while (i < srcLen) {
                cs[i] = src[srcOff + i]
                i += 1
            }
            let ad = Array<Byte>(aadLen, repeat: 0)
            i = 0
            while (i < aadLen) {
                ad[i] = aad[aadOff + i]
                i += 1
            }
            let (plain, err) = GCM(AES(keys.key)).Open(keys.nonceScratch, cs, ad)
            if (err.isSome()) {
                return None
            }
            i = 0
            while (i < Int64(plain.size)) {
                dst[dstOff + i] = plain[i]
                i += 1
            }
            return Some(Int64(plain.size))
    }
}

let EmptyPacketBytes: Array<Byte> = Array<Byte>(0, repeat: 0)

public class LongPacket {
    public var first: Byte = 0
    public var version: UInt32 = 0
    public var dcid: Array<Byte> = EmptyPacketBytes
    public var scid: Array<Byte> = EmptyPacketBytes
    public var token: Array<Byte> = EmptyPacketBytes
    public var packetNumber: Int64 = 0
    public var frames: Array<Byte> = EmptyPacketBytes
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
    AppendVarint(UInt64(pnLen + frames.size + 16), header)
    let pnOff = header.size
    let pnb = pnBytes(packetNumber, pnLen)
    for (b in pnb) {
        header.add(b)
    }
    let aad = header.toArray()
    let hlen = Int64(aad.size)
    let total = hlen + Int64(frames.size) + 16
    let out = Array<Byte>(total, repeat: 0)
    out[0..hlen] = aad
    writeNonceInto(keys, packetNumber)
    sealAead(keys, frames, 0, Int64(frames.size), aad, 0, hlen, out, hlen)
    hpMaskInto(keys, out, pnOff + 4)
    let mask = keys.maskScratch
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
    hpMaskInto(keys, packet, pnOff + 4)
    let mask = keys.maskScratch
    let realFirst = first ^ (mask[0] & 0x0f)
    let pnLen = Int64(realFirst & 0x03) + 1
    if (pnOff + pnLen > packetEnd) {
        return (result, Some(QUICException("truncated packet number")))
    }
    let aad = Array<Byte>(pnOff + pnLen, repeat: 0)
    var i: Int64 = 0
    while (i < pnOff + pnLen) {
        aad[i] = packet[i]
        i += 1
    }
    aad[0] = realFirst
    var truncated: Int64 = 0
    i = 0
    while (i < pnLen) {
        let b = packet[pnOff + i] ^ mask[1 + i]
        aad[pnOff + i] = b
        truncated = (truncated << 8) | Int64(b)
        i += 1
    }
    let pn = DecodePacketNumber(pnLen, largestPN, truncated)
    result.packetNumber = pn
    let ctOff = pnOff + pnLen
    let ctLen = packetEnd - ctOff
    if (ctLen < 16) {
        return (result, Some(QUICException("bad payload length or sample unavailable")))
    }
    let plain = Array<Byte>(ctLen - 16, repeat: 0)
    writeNonceInto(keys, pn)
    if (openAead(keys, packet, ctOff, ctLen, aad, 0, pnOff + pnLen, plain, 0).isNone()) {
        return (result, Some(QUICException("packet decryption failed")))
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
    public var plainLen: Int64 = 0
    public var frames: Array<Byte> = EmptyPacketBytes
}

// SealShortPacket：1-RTT 短头包（PN 固定 4 字节；DCID 长度由连接保存）。
public func SealShortPacket(dcid: Array<Byte>, packetNumber: Int64, frames: Array<Byte>,
    keys: PacketKeys, keyPhase: Bool): Array<Byte> {
    return SealShortPacketFrom(dcid, packetNumber, frames, 0, Int64(frames.size), keys, keyPhase)
}

// 从 src[srcOff..srcOff+srcSize] 直接封装，避免调用方先切一份一致大小的载荷数组。
public func SealShortPacketFrom(dcid: Array<Byte>, packetNumber: Int64,
    src: Array<Byte>, srcOff: Int64, srcSize: Int64,
    keys: PacketKeys, keyPhase: Bool): Array<Byte> {
    let pnLen: Int64 = 4
    let dlen = Int64(dcid.size)
    let hlen = 1 + dlen + pnLen
    let packet = Array<Byte>(hlen + srcSize + 16, repeat: 0)
    let len = SealShortPacketFromInto(dcid, packetNumber, src, srcOff, srcSize, keys, keyPhase, packet)
    if (len <= 0) {
        return Array<Byte>(0, repeat: 0)
    }
    return packet[0..len]
}

// 封装进调用方复用的发送缓冲（dst 至少 hlen+srcSize+16，hlen = 1+dcid.size+4）。
// sendto 同步复制后调用方可立即复用该缓冲。
public func SealShortPacketFromInto(dcid: Array<Byte>, packetNumber: Int64,
    src: Array<Byte>, srcOff: Int64, srcSize: Int64,
    keys: PacketKeys, keyPhase: Bool, dst: Array<Byte>): Int64 {
    let pnLen: Int64 = 4
    var first: Byte = 0x40
    if (keyPhase) {
        first |= 0x04
    }
    first |= UInt8(pnLen - 1)
    let dlen = Int64(dcid.size)
    let hlen = 1 + dlen + pnLen
    let total = hlen + srcSize + 16
    if (Int64(dst.size) < total) {
        return 0
    }
    let pnOff = 1 + dlen
    let aad = keys.aadScratch
    aad[0] = first
    var i: Int64 = 0
    while (i < dlen) {
        aad[1 + i] = dcid[i]
        i += 1
    }
    i = 0
    while (i < pnLen) {
        aad[pnOff + pnLen - 1 - i] = UInt8((packetNumber >> (8 * i)) & 0xff)
        i += 1
    }
    i = 0
    while (i < hlen) {
        dst[i] = aad[i]
        i += 1
    }
    writeNonceInto(keys, packetNumber)
    sealAead(keys, src, srcOff, srcSize, aad, 0, hlen, dst, hlen)
    hpMaskInto(keys, dst, pnOff + 4)
    let mask = keys.maskScratch
    dst[0] = dst[0] ^ (mask[0] & 0x1f)
    i = 0
    while (i < pnLen) {
        dst[pnOff + i] = dst[pnOff + i] ^ (mask[1 + i])
        i += 1
    }
    return total
}

public func OpenShortPacket(packet: Array<Byte>, dcidLen: Int64, keys: PacketKeys,
    largestPN: Int64): (ShortPacket, Option<Exception>) {
    return OpenShortPacketAt(packet, 0, Int64(packet.size), dcidLen, keys, largestPN)
}

// 从 packet[off..end] 解一个短头包，省掉外层切片；认证失败返回异常。
public func OpenShortPacketAt(packet: Array<Byte>, off: Int64, end: Int64, dcidLen: Int64,
    keys: PacketKeys, largestPN: Int64): (ShortPacket, Option<Exception>) {
    return openShortPacketInner(packet, off, end, dcidLen, keys, largestPN, None)
}

// 解密到调用方复用的明文缓冲（scratch）；调用方保证在 handlePacket 内消费完切片，
// 不把 frames 的视图存进任何长期队列。
// 成功时把字段写进调用方复用的 ShortPacket，返回 true；不分配 ShortPacket/Option/异常对象。
public func OpenShortPacketAtIntoOut(packet: Array<Byte>, off: Int64, end: Int64, dcidLen: Int64,
    keys: PacketKeys, largestPN: Int64, plain: Array<Byte>, out: ShortPacket): Bool {
    let size = end - off
    if (off < 0 || end > Int64(packet.size) || size < 1 + dcidLen + 20 || dcidLen < 0 || dcidLen > 20) {
        return false
    }
    let first = packet[off]
    if ((first & 0x80) != 0) {
        return false
    }
    let pnOff = 1 + dcidLen
    hpMaskInto(keys, packet, off + pnOff + 4)
    let mask = keys.maskScratch
    let realFirst = first ^ (mask[0] & 0x1f)
    let pnLen = Int64(realFirst & 0x03) + 1
    if (pnOff + pnLen > size) {
        return false
    }
    let aad = keys.aadScratch
    var i: Int64 = 0
    while (i < pnOff) {
        aad[i] = packet[off + i]
        i += 1
    }
    aad[0] = realFirst
    var truncated: Int64 = 0
    i = 0
    while (i < pnLen) {
        let b = packet[off + pnOff + i] ^ mask[1 + i]
        aad[pnOff + i] = b
        truncated = (truncated << 8) | Int64(b)
        i += 1
    }
    let pn = DecodePacketNumber(pnLen, largestPN, truncated)
    let ctOff = off + pnOff + pnLen
    let ctLen = end - ctOff
    if (ctLen < 16) {
        return false
    }
    let need = ctLen - 16
    if (Int64(plain.size) < need) {
        return false
    }
    writeNonceInto(keys, pn)
    if (openAead(keys, packet, ctOff, ctLen, aad, 0, pnOff + pnLen, plain, 0).isNone()) {
        return false
    }
    out.first = realFirst
    out.packetNumber = pn
    out.plainLen = need
    return true
}

public func OpenShortPacketAtInto(packet: Array<Byte>, off: Int64, end: Int64, dcidLen: Int64,
    keys: PacketKeys, largestPN: Int64, plain: Array<Byte>): (ShortPacket, Option<Exception>) {
    return openShortPacketInner(packet, off, end, dcidLen, keys, largestPN, Some(plain))
}

private func openShortPacketInner(packet: Array<Byte>, off: Int64, end: Int64, dcidLen: Int64,
    keys: PacketKeys, largestPN: Int64, scratch: Option<Array<Byte>>): (ShortPacket, Option<Exception>) {
    let result = ShortPacket()
    let size = end - off
    if (off < 0 || end > Int64(packet.size) || size < 1 + dcidLen + 20 || dcidLen < 0 || dcidLen > 20) {
        return (result, Some(QUICException("short packet too short")))
    }
    let first = packet[off]
    if ((first & 0x80) != 0) {
        return (result, Some(QUICException("not a short header packet")))
    }
    let pnOff = 1 + dcidLen
    hpMaskInto(keys, packet, off + pnOff + 4)
    let mask = keys.maskScratch
    let realFirst = first ^ (mask[0] & 0x1f)
    let pnLen = Int64(realFirst & 0x03) + 1
    if (pnOff + pnLen > size) {
        return (result, Some(QUICException("truncated short packet number")))
    }
    let aad = keys.aadScratch
    var i: Int64 = 0
    while (i < pnOff) {
        aad[i] = packet[off + i]
        i += 1
    }
    aad[0] = realFirst
    var truncated: Int64 = 0
    i = 0
    while (i < pnLen) {
        let b = packet[off + pnOff + i] ^ mask[1 + i]
        aad[pnOff + i] = b
        truncated = (truncated << 8) | Int64(b)
        i += 1
    }
    let pn = DecodePacketNumber(pnLen, largestPN, truncated)
    result.first = realFirst
    result.packetNumber = pn
    let ctOff = off + pnOff + pnLen
    let ctLen = end - ctOff
    if (ctLen < 16) {
        return (result, Some(QUICException("short dec failed first=${realFirst} pn=${pn} pnLen=${pnLen}")))
    }
    let need = ctLen - 16
    writeNonceInto(keys, pn)
    match (scratch) {
        case Some(buf) =>
            if (buf.size < need) {
                return (result, Some(QUICException("short dec scratch too small")))
            }
            if (openAead(keys, packet, ctOff, ctLen, aad, 0, pnOff + pnLen, buf, 0).isNone()) {
                return (result, Some(QUICException("short dec failed first=${realFirst} pn=${pn} pnLen=${pnLen}")))
            }
            result.frames = buf[0..need]
        case None =>
            let plain = Array<Byte>(need, repeat: 0)
            if (openAead(keys, packet, ctOff, ctLen, aad, 0, pnOff + pnLen, plain, 0).isNone()) {
                return (result, Some(QUICException("short dec failed first=${realFirst} pn=${pn} pnLen=${pnLen}")))
            }
            result.frames = plain
    }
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

    public func reset(): Unit {
        len = 0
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

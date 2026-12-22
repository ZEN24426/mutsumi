// msg_helpers.cj —— zmsg/types 所需的底层编解码 helper。
// 移植自 miekg/dns v1.1.63 的 msg_helpers.go 全部与 msg.go 的
// packDomainName/UnpackDomainName/isRootLabel/packTxt/packTxtString/
// packOctetString/unpackTxt/domainNameLen/escapedNameLen/compressionLenSearch/
// unpackHeader/packHeader/truncateMsgFromRdlength。
//
// 约定（与 types.cj 注释一致）：
// - pack 族 (值, msg, off): Int64 返回新 off，越界/非法输入抛 DnsException 族异常；
// - unpack 定长族 (msg, off): (值, Int64)；带 end 参数的族读取 [off, end)；
// - 异常代替 Go 的 (off, err) 双返回值，逐层传播由异常栈完成；
// - octet/any 字段（CAA.Value/NULL.Data/URI.Target）本移植统一存"转义呈现格式"
//   （Cangjie String 无法承载任意字节），pack 时经 packOctetString 反转义回写字节，
//   len 用 unescapedByteLen；Go 原版存原始字节、len 用 len()，两者 wire 语义等价。
package mutsumi_base.common.dnsmsg

import std.collection.{ArrayList, HashSet}
import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.utils.{HexEncode, HexDecode}

// ---------------------------------------------------------------------------
// base32（hex 字母表、无 padding，对应 Go base32.HexEncoding.WithPadding(NoPadding)）
// ---------------------------------------------------------------------------

private let base32HexAlphabet: Array<UInt8> = Array<UInt8>(32, { i =>
    if (i < 10) {
        UInt8(0x30 + i) // '0'-'9'
    } else {
        UInt8(0x41 + i - 10) // 'A'-'V'
    }
})

private func b32HexVal(b: UInt8): Int64 {
    if (b >= 0x30 && b <= 0x39) {
        return Int64(b - 0x30)
    }
    if (b >= 0x41 && b <= 0x56) {
        return Int64(b - 0x41) + 10
    }
    throw ErrBuf()
}

private func toBase32(b: Array<UInt8>): String {
    let out = ArrayList<UInt8>()
    var i: Int64 = 0
    while (i + 5 <= b.size) {
        let v0 = b[i]
        let v1 = b[i + 1]
        let v2 = b[i + 2]
        let v3 = b[i + 3]
        let v4 = b[i + 4]
        out.add(base32HexAlphabet[Int64(v0 >> 3)])
        out.add(base32HexAlphabet[Int64(((v0 & 0x07) << 2) | (v1 >> 6))])
        out.add(base32HexAlphabet[Int64((v1 >> 1) & 0x1F)])
        out.add(base32HexAlphabet[Int64(((v1 & 0x01) << 4) | (v2 >> 4))])
        out.add(base32HexAlphabet[Int64(((v2 & 0x0F) << 1) | (v3 >> 7))])
        out.add(base32HexAlphabet[Int64((v3 >> 2) & 0x1F)])
        out.add(base32HexAlphabet[Int64(((v3 & 0x03) << 3) | (v4 >> 5))])
        out.add(base32HexAlphabet[Int64(v4 & 0x1F)])
        i += 5
    }
    let rem = b.size - i
    if (rem == 1) {
        let v0 = b[i]
        out.add(base32HexAlphabet[Int64(v0 >> 3)])
        out.add(base32HexAlphabet[Int64((v0 & 0x07) << 2)])
    } else if (rem == 2) {
        let v0 = b[i]
        let v1 = b[i + 1]
        out.add(base32HexAlphabet[Int64(v0 >> 3)])
        out.add(base32HexAlphabet[Int64(((v0 & 0x07) << 2) | (v1 >> 6))])
        out.add(base32HexAlphabet[Int64((v1 >> 1) & 0x1F)])
        out.add(base32HexAlphabet[Int64((v1 & 0x01) << 4)])
    } else if (rem == 3) {
        let v0 = b[i]
        let v1 = b[i + 1]
        let v2 = b[i + 2]
        out.add(base32HexAlphabet[Int64(v0 >> 3)])
        out.add(base32HexAlphabet[Int64(((v0 & 0x07) << 2) | (v1 >> 6))])
        out.add(base32HexAlphabet[Int64((v1 >> 1) & 0x1F)])
        out.add(base32HexAlphabet[Int64(((v1 & 0x01) << 4) | (v2 >> 4))])
        out.add(base32HexAlphabet[Int64((v2 & 0x0F) << 1)])
    } else if (rem == 4) {
        let v0 = b[i]
        let v1 = b[i + 1]
        let v2 = b[i + 2]
        let v3 = b[i + 3]
        out.add(base32HexAlphabet[Int64(v0 >> 3)])
        out.add(base32HexAlphabet[Int64(((v0 & 0x07) << 2) | (v1 >> 6))])
        out.add(base32HexAlphabet[Int64((v1 >> 1) & 0x1F)])
        out.add(base32HexAlphabet[Int64(((v1 & 0x01) << 4) | (v2 >> 4))])
        out.add(base32HexAlphabet[Int64(((v2 & 0x0F) << 1) | (v3 >> 7))])
        out.add(base32HexAlphabet[Int64((v3 >> 2) & 0x1F)])
        out.add(base32HexAlphabet[Int64((v3 & 0x03) << 3)])
    }
    return String.fromUtf8(out.toArray())
}

// fromBase32 解码 base32hex（无 padding）；先大写化（对齐 Go fromBase32）。
// 非法字符或非法长度抛 ErrBuf。
private func fromBase32(s: String): Array<UInt8> {
    let src = s.toArray()
    let n = src.size
    let rem = n % 8
    if (rem == 1 || rem == 3 || rem == 6) {
        throw ErrBuf()
    }
    for (i in 0..n) {
        if (src[i] >= 0x61 && src[i] <= 0x7A) {
            src[i] = src[i] & 0xDF // a-z → A-Z
        }
    }
    var outLen = (n / 8) * 5
    if (rem == 2) {
        outLen += 1
    } else if (rem == 4) {
        outLen += 2
    } else if (rem == 5) {
        outLen += 3
    } else if (rem == 7) {
        outLen += 4
    }
    let out = Array<UInt8>(outLen, repeat: 0)
    var oi: Int64 = 0
    var i: Int64 = 0
    while (i + 8 <= n) {
        let c0 = b32HexVal(src[i])
        let c1 = b32HexVal(src[i + 1])
        let c2 = b32HexVal(src[i + 2])
        let c3 = b32HexVal(src[i + 3])
        let c4 = b32HexVal(src[i + 4])
        let c5 = b32HexVal(src[i + 5])
        let c6 = b32HexVal(src[i + 6])
        let c7 = b32HexVal(src[i + 7])
        out[oi] = UInt8((c0 << 3) | (c1 >> 2))
        out[oi + 1] = UInt8(((c1 & 0x3) << 6) | (c2 << 1) | (c3 >> 4))
        out[oi + 2] = UInt8(((c3 & 0xF) << 4) | (c4 >> 1))
        out[oi + 3] = UInt8(((c4 & 0x1) << 7) | (c5 << 2) | (c6 >> 3))
        out[oi + 4] = UInt8(((c6 & 0x7) << 5) | c7)
        oi += 5
        i += 8
    }
    if (rem == 2) {
        let c0 = b32HexVal(src[i])
        let c1 = b32HexVal(src[i + 1])
        out[oi] = UInt8((c0 << 3) | (c1 >> 2))
    } else if (rem == 4) {
        let c0 = b32HexVal(src[i])
        let c1 = b32HexVal(src[i + 1])
        let c2 = b32HexVal(src[i + 2])
        let c3 = b32HexVal(src[i + 3])
        out[oi] = UInt8((c0 << 3) | (c1 >> 2))
        out[oi + 1] = UInt8(((c1 & 0x3) << 6) | (c2 << 1) | (c3 >> 4))
    } else if (rem == 5) {
        let c0 = b32HexVal(src[i])
        let c1 = b32HexVal(src[i + 1])
        let c2 = b32HexVal(src[i + 2])
        let c3 = b32HexVal(src[i + 3])
        let c4 = b32HexVal(src[i + 4])
        out[oi] = UInt8((c0 << 3) | (c1 >> 2))
        out[oi + 1] = UInt8(((c1 & 0x3) << 6) | (c2 << 1) | (c3 >> 4))
        out[oi + 2] = UInt8(((c3 & 0xF) << 4) | (c4 >> 1))
    } else if (rem == 7) {
        let c0 = b32HexVal(src[i])
        let c1 = b32HexVal(src[i + 1])
        let c2 = b32HexVal(src[i + 2])
        let c3 = b32HexVal(src[i + 3])
        let c4 = b32HexVal(src[i + 4])
        let c5 = b32HexVal(src[i + 5])
        let c6 = b32HexVal(src[i + 6])
        out[oi] = UInt8((c0 << 3) | (c1 >> 2))
        out[oi + 1] = UInt8(((c1 & 0x3) << 6) | (c2 << 1) | (c3 >> 4))
        out[oi + 2] = UInt8(((c3 & 0xF) << 4) | (c4 >> 1))
        out[oi + 3] = UInt8(((c4 & 0x1) << 7) | (c5 << 2) | (c6 >> 3))
    }
    return out
}

// ---------------------------------------------------------------------------
// 定长整数 pack/unpack（大端）
// ---------------------------------------------------------------------------

func packUint8(i: UInt8, msg: Array<UInt8>, off: Int64): Int64 {
    if (off + 1 > msg.size) {
        throw ErrBuf()
    }
    msg[off] = i
    return off + 1
}

func packUint16(i: UInt16, msg: Array<UInt8>, off: Int64): Int64 {
    if (off + 2 > msg.size) {
        throw ErrBuf()
    }
    msg[off] = UInt8(i >> 8)
    msg[off + 1] = UInt8(i & 0xFF)
    return off + 2
}

func packUint32(i: UInt32, msg: Array<UInt8>, off: Int64): Int64 {
    if (off + 4 > msg.size) {
        throw ErrBuf()
    }
    msg[off] = UInt8(i >> 24)
    msg[off + 1] = UInt8((i >> 16) & 0xFF)
    msg[off + 2] = UInt8((i >> 8) & 0xFF)
    msg[off + 3] = UInt8(i & 0xFF)
    return off + 4
}

func packUint48(i: UInt64, msg: Array<UInt8>, off: Int64): Int64 {
    if (off + 6 > msg.size) {
        throw ErrBuf()
    }
    msg[off] = UInt8((i >> 40) & 0xFF)
    msg[off + 1] = UInt8((i >> 32) & 0xFF)
    msg[off + 2] = UInt8((i >> 24) & 0xFF)
    msg[off + 3] = UInt8((i >> 16) & 0xFF)
    msg[off + 4] = UInt8((i >> 8) & 0xFF)
    msg[off + 5] = UInt8(i & 0xFF)
    return off + 6
}

func packUint64(i: UInt64, msg: Array<UInt8>, off: Int64): Int64 {
    if (off + 8 > msg.size) {
        throw ErrBuf()
    }
    msg[off] = UInt8((i >> 56) & 0xFF)
    msg[off + 1] = UInt8((i >> 48) & 0xFF)
    msg[off + 2] = UInt8((i >> 40) & 0xFF)
    msg[off + 3] = UInt8((i >> 32) & 0xFF)
    msg[off + 4] = UInt8((i >> 24) & 0xFF)
    msg[off + 5] = UInt8((i >> 16) & 0xFF)
    msg[off + 6] = UInt8((i >> 8) & 0xFF)
    msg[off + 7] = UInt8(i & 0xFF)
    return off + 8
}

func unpackUint8(msg: Array<UInt8>, off: Int64): (UInt8, Int64) {
    if (off + 1 > msg.size) {
        throw ErrBuf()
    }
    return (msg[off], off + 1)
}

func unpackUint16(msg: Array<UInt8>, off: Int64): (UInt16, Int64) {
    if (off + 2 > msg.size) {
        throw ErrBuf()
    }
    let v = (UInt16(msg[off]) << 8) | UInt16(msg[off + 1])
    return (v, off + 2)
}

func unpackUint32(msg: Array<UInt8>, off: Int64): (UInt32, Int64) {
    if (off + 4 > msg.size) {
        throw ErrBuf()
    }
    var v: UInt32 = 0
    for (i in 0..4) {
        v = (v << 8) | UInt32(msg[off + i])
    }
    return (v, off + 4)
}

func unpackUint48(msg: Array<UInt8>, off: Int64): (UInt64, Int64) {
    if (off + 6 > msg.size) {
        throw ErrBuf()
    }
    var v: UInt64 = 0
    for (i in 0..6) {
        v = (v << 8) | UInt64(msg[off + i])
    }
    return (v, off + 6)
}

func unpackUint64(msg: Array<UInt8>, off: Int64): (UInt64, Int64) {
    if (off + 8 > msg.size) {
        throw ErrBuf()
    }
    var v: UInt64 = 0
    for (i in 0..8) {
        v = (v << 8) | UInt64(msg[off + i])
    }
    return (v, off + 8)
}

// ---------------------------------------------------------------------------
// 长度计算辅助
// ---------------------------------------------------------------------------

// b64DecodedLen 对应 Go base64.StdEncoding.DecodedLen。
func b64DecodedLen(n: Int64): Int64 {
    return (n / 4) * 3
}

// escapedNameLen 返回去除转义后域名的字节长（对应 Go escapedNameLen）。
func escapedNameLen(s: String): Int64 {
    let b = s.toArray()
    var nameLen = b.size
    var i: Int64 = 0
    while (i < b.size) {
        if (b[i] != 0x5C) { // '\\'
            i += 1
            continue
        }
        if (isDDDAt(b, i + 1)) {
            nameLen -= 3
            i += 3
        } else {
            nameLen -= 1
            i += 1
        }
        i += 1
    }
    return nameLen
}

// unescapedByteLen 返回转义表示还原后的原始字节数（\DDD/\X 计 1 字节）。
// 本移植中 octet/any 字段以转义格式存储，len 计算需还原。
func unescapedByteLen(s: String): Int64 {
    return escapedNameLen(s)
}

private func hasBackslash(s: String): Bool {
    let b = s.toArray()
    for (i in 0..b.size) {
        if (b[i] == 0x5C) {
            return true
        }
    }
    return false
}

// ---------------------------------------------------------------------------
// A/AAAA 地址数据
// ---------------------------------------------------------------------------

// isV4Mapped 定义在 types.cj（IP 工具区），此处直接复用。

func packDataA(a: Array<UInt8>, msg: Array<UInt8>, off: Int64): Int64 {
    var o = off
    if (a.size == 4 || a.size == 16) {
        // 即使 16 字节也只编码前 4 字节（v4-mapped 时）
        if (o + 4 > msg.size) {
            throw ErrBuf()
        }
        if (a.size == 16) {
            if (isV4Mapped(a)) {
                msg[o] = a[12]
                msg[o + 1] = a[13]
                msg[o + 2] = a[14]
                msg[o + 3] = a[15]
            }
            // 非 v4-mapped：Go 的 To4() 返回 nil，拷 0 字节（保留缓冲原字节）
        } else {
            msg[o] = a[0]
            msg[o + 1] = a[1]
            msg[o + 2] = a[2]
            msg[o + 3] = a[3]
        }
        o += 4
    } else if (a.size == 0) {
        // 动态更新允许为空
    } else {
        throw ErrBuf()
    }
    return o
}

func unpackDataA(msg: Array<UInt8>, off: Int64): (Array<UInt8>, Int64) {
    if (off + 4 > msg.size) {
        throw ErrBuf()
    }
    let a = Array<UInt8>(4, { i => msg[off + i] })
    return (a, off + 4)
}

func packDataAAAA(aaaa: Array<UInt8>, msg: Array<UInt8>, off: Int64): Int64 {
    var o = off
    if (aaaa.size == 16) {
        if (o + 16 > msg.size) {
            throw ErrBuf()
        }
        for (i in 0..16) {
            msg[o + i] = aaaa[i]
        }
        o += 16
    } else if (aaaa.size == 0) {
        // 动态更新允许为空
    } else {
        throw ErrBuf()
    }
    return o
}

func unpackDataAAAA(msg: Array<UInt8>, off: Int64): (Array<UInt8>, Int64) {
    if (off + 16 > msg.size) {
        throw ErrBuf()
    }
    let a = Array<UInt8>(16, { i => msg[off + i] })
    return (a, off + 16)
}

// ---------------------------------------------------------------------------
// 字符串（character-string）与 TXT
// ---------------------------------------------------------------------------

// appendEscapedByteOctet 把字节按 character-string 转义规则追加到 out：
// '"' 与 '\\' 前置反斜杠，不可打印字节用 \DDD，其余原样。
private func appendEscapedByteOctet(out: ArrayList<UInt8>, b: UInt8): Unit {
    if (b == 0x22 || b == 0x5C) { // '"' '\\'
        out.add(0x5C)
        out.add(b)
    } else if (b < 0x20 || b > 0x7E) {
        appendEscapeByte(out, b)
    } else {
        out.add(b)
    }
}

func unpackString(msg: Array<UInt8>, off: Int64): (String, Int64) {
    if (off + 1 > msg.size) {
        throw ErrBuf()
    }
    let l = Int64(msg[off])
    var o = off + 1
    if (o + l > msg.size) {
        throw ErrBuf()
    }
    let out = ArrayList<UInt8>()
    for (i in 0..l) {
        appendEscapedByteOctet(out, msg[o + i])
    }
    return (String.fromUtf8(out.toArray()), o + l)
}

func packString(s: String, msg: Array<UInt8>, off: Int64): Int64 {
    return packTxtString(s, msg, off)
}

func packTxtString(s: String, msg: Array<UInt8>, offset: Int64): Int64 {
    let lenByteOffset = offset
    let b = s.toArray()
    if (offset >= msg.size || b.size > 256 * 4 + 1) { // 全 \DDD 时的上限
        throw ErrBuf()
    }
    var off = offset + 1
    var i: Int64 = 0
    while (i < b.size) {
        if (msg.size <= off) {
            throw ErrBuf()
        }
        if (b[i] == 0x5C) { // '\\'
            i += 1
            if (i == b.size) {
                break
            }
            if (isDDDAt(b, i)) {
                msg[off] = dddToByteAt(b, i)
                i += 2
            } else {
                msg[off] = b[i]
            }
        } else {
            msg[off] = b[i]
        }
        off += 1
        i += 1
    }
    let l = off - lenByteOffset - 1
    if (l > 255) {
        throw DnsException("string exceeded 255 bytes in txt")
    }
    msg[lenByteOffset] = UInt8(l & 0xFF)
    return off
}

func packOctetString(s: String, msg: Array<UInt8>, offset: Int64): Int64 {
    let b = s.toArray()
    if (offset >= msg.size || b.size > 256 * 4 + 1) {
        throw ErrBuf()
    }
    var off = offset
    var i: Int64 = 0
    while (i < b.size) {
        if (msg.size <= off) {
            throw ErrBuf()
        }
        if (b[i] == 0x5C) { // '\\'
            i += 1
            if (i == b.size) {
                break
            }
            if (isDDDAt(b, i)) {
                msg[off] = dddToByteAt(b, i)
                i += 2
            } else {
                msg[off] = b[i]
            }
        } else {
            msg[off] = b[i]
        }
        off += 1
        i += 1
    }
    return off
}

func packTxt(txt: ArrayList<String>, msg: Array<UInt8>, offset: Int64): Int64 {
    if (txt.size == 0) {
        if (offset >= msg.size) {
            throw ErrBuf()
        }
        msg[offset] = 0
        return offset
    }
    var off = offset
    for (s in txt) {
        off = packTxtString(s, msg, off)
    }
    return off
}

func unpackTxt(msg: Array<UInt8>, off0: Int64): (ArrayList<String>, Int64) {
    var off = off0
    let ss = ArrayList<String>()
    while (off < msg.size) {
        let (s, o) = unpackString(msg, off)
        ss.add(s)
        off = o
    }
    return (ss, off)
}

func packStringTxt(txt: ArrayList<String>, msg: Array<UInt8>, off: Int64): Int64 {
    return packTxt(txt, msg, off)
}

func unpackStringTxt(msg: Array<UInt8>, off: Int64): (ArrayList<String>, Int64) {
    return unpackTxt(msg, off)
}

// ---------------------------------------------------------------------------
// octet / any（无前缀、读至末尾）
// ---------------------------------------------------------------------------

func unpackStringOctet(msg: Array<UInt8>, off: Int64): (String, Int64) {
    let out = ArrayList<UInt8>()
    for (i in off..msg.size) {
        appendEscapedByteOctet(out, msg[i])
    }
    return (String.fromUtf8(out.toArray()), msg.size)
}

func packStringOctet(s: String, msg: Array<UInt8>, off: Int64): Int64 {
    return packOctetString(s, msg, off)
}

func unpackStringAny(msg: Array<UInt8>, off: Int64, end: Int64): (String, Int64) {
    if (end > msg.size) {
        throw ErrBuf()
    }
    let out = ArrayList<UInt8>()
    for (i in off..end) {
        appendEscapedByteOctet(out, msg[i])
    }
    return (String.fromUtf8(out.toArray()), end)
}

func packStringAny(s: String, msg: Array<UInt8>, off: Int64): Int64 {
    // 本移植 any 字段亦存转义格式，pack 反转义（Go 原版为原样拷贝）
    return packOctetString(s, msg, off)
}

// ---------------------------------------------------------------------------
// hex / base64 / base32 字符串字段
// ---------------------------------------------------------------------------

func unpackStringHex(msg: Array<UInt8>, off: Int64, end: Int64): (String, Int64) {
    // 其余 RR 内容为 hex 编码值，无需显式长度；需要 RR 的 end
    if (end > msg.size) {
        throw ErrBuf()
    }
    return (HexEncode(msg[off..end]), end)
}

func packStringHex(s: String, msg: Array<UInt8>, off: Int64): Int64 {
    let h = try {
        HexDecode(s)
    } catch (e: IllegalArgumentException) {
        throw ErrBuf()
    }
    if (off + h.size > msg.size) {
        throw ErrBuf()
    }
    for (i in 0..h.size) {
        msg[off + i] = h[i]
    }
    return off + h.size
}

func unpackStringBase64(msg: Array<UInt8>, off: Int64, end: Int64): (String, Int64) {
    // 其余 RR 内容为 base64 编码值；需要 RR 的 end
    if (end > msg.size) {
        throw ErrBuf()
    }
    return (StdEncoding.encode(msg[off..end]), end)
}

func packStringBase64(s: String, msg: Array<UInt8>, off: Int64): Int64 {
    let b64 = try {
        StdEncoding.decode(s)
    } catch (e: IllegalArgumentException) {
        throw ErrBuf()
    }
    if (off + b64.size > msg.size) {
        throw ErrBuf()
    }
    for (i in 0..b64.size) {
        msg[off + i] = b64[i]
    }
    return off + b64.size
}

func unpackStringBase32(msg: Array<UInt8>, off: Int64, end: Int64): (String, Int64) {
    if (end > msg.size) {
        throw ErrBuf()
    }
    return (toBase32(msg[off..end]), end)
}

func packStringBase32(s: String, msg: Array<UInt8>, off: Int64): Int64 {
    let b32 = fromBase32(s)
    if (off + b32.size > msg.size) {
        throw ErrBuf()
    }
    for (i in 0..b32.size) {
        msg[off + i] = b32[i]
    }
    return off + b32.size
}

// ---------------------------------------------------------------------------
// NSEC 类型位图
// ---------------------------------------------------------------------------

func unpackDataNsec(msg: Array<UInt8>, off: Int64): (ArrayList<UInt16>, Int64) {
    let nsec = ArrayList<UInt16>()
    var o = off
    var lastwindow: Int64 = -1
    while (o < msg.size) {
        if (o + 2 > msg.size) {
            throw ErrBuf()
        }
        let window = Int64(msg[o])
        let length = Int64(msg[o + 1])
        o += 2
        if (window <= lastwindow) {
            // RFC 4034: 窗口块必须按升序排列
            throw DnsException("out of order NSEC(3) block in type bitmap")
        }
        if (length == 0) {
            // RFC 4034: 无类型的窗口块不得出现
            throw DnsException("empty NSEC(3) block in type bitmap")
        }
        if (length > 32) {
            throw DnsException("NSEC(3) block too long in type bitmap")
        }
        if (o + length > msg.size) {
            throw ErrBuf()
        }
        // 逐位提取类型
        for (j in 0..length) {
            let bl = Int64(msg[o + j])
            for (k in 0..8) {
                if (((bl >> (7 - k)) & 1) == 1) {
                    nsec.add(UInt16(window * 256 + j * 8 + k))
                }
            }
        }
        o += length
        lastwindow = window
    }
    return (nsec, o)
}

// typeBitMapLen 计算 NSEC Type BitMap 字段的最大长度。
func typeBitMapLen(bitmap: ArrayList<UInt16>): Int64 {
    var l: Int64 = 0
    var lastwindow: Int64 = 0
    var lastlength: Int64 = 0
    for (t in bitmap) {
        let t64 = Int64(t)
        let window = t64 / 256
        let length = (t64 - window * 256) / 8 + 1
        if (window > lastwindow && lastlength != 0) { // 新窗口：跳到新偏移
            l += lastlength + 2
            lastlength = 0
        }
        if (window < lastwindow || length < lastlength) {
            // packDataNsec 会报 "nsec bits out of order"，但算长度时从宽
            continue
        }
        lastwindow = window
        lastlength = length
    }
    l += lastlength + 2
    return l
}

func packDataNsec(bitmap: ArrayList<UInt16>, msg: Array<UInt8>, off: Int64): Int64 {
    if (bitmap.size == 0) {
        return off
    }
    if (off > msg.size) {
        throw ErrBuf()
    }
    // 先清零待写区域（按最大长度截断）
    let maxLen = typeBitMapLen(bitmap)
    var zEnd = msg.size
    if (off + maxLen < zEnd) {
        zEnd = off + maxLen
    }
    for (i in off..zEnd) {
        msg[i] = 0
    }
    var lastwindow: Int64 = 0
    var lastlength: Int64 = 0
    var o = off
    for (t in bitmap) {
        let t64 = Int64(t)
        let window = t64 / 256
        let length = (t64 - window * 256) / 8 + 1
        if (window > lastwindow && lastlength != 0) { // 新窗口：跳到新偏移
            o += lastlength + 2
            lastlength = 0
        }
        if (window < lastwindow || length < lastlength) {
            throw DnsException("nsec bits out of order")
        }
        if (o + 2 + length > msg.size) {
            throw ErrBuf()
        }
        msg[o] = UInt8(window & 0xFF) // 窗口号
        msg[o + 1] = UInt8(length & 0xFF) // 窗口内字节数
        let bi = o + 1 + length
        msg[bi] = msg[bi] | UInt8(1 << (7 - t64 % 8)) // 置位
        lastwindow = window
        lastlength = length
    }
    o += lastlength + 2
    return o
}

// ---------------------------------------------------------------------------
// 域名 pack/unpack（msg.go）
// ---------------------------------------------------------------------------

// isRootLabel 判断 bs[off..end) 是否为根标签 "."。
func isRootLabel(bs: Array<UInt8>, off: Int64, end: Int64): Bool {
    return end - off == 1 && bs[off] == 0x2E
}

func packDomainName(s: String, msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
    // 注意：与 IsDomainName 逻辑上互为副本，需保持同步（对应 Go 注释）。
    if (s.size == 0) { // 允许无 rdata 的更新 RR
        return off
    }
    if (!IsFqdn(s)) { // 必须全限定
        throw ErrFqdn()
    }
    // 每个 '.' 换成一个长度字节（转义的 \. 除外），最后补 0。
    let sb = s.toArray() // 就地反转义的可变副本
    var ls = sb.size
    var pointer: Int64 = -1
    var begin: Int64 = 0
    var compBegin: Int64 = 0
    var compOff: Int64 = 0
    var wasDot = false
    var o = off
    var i: Int64 = 0
    while (i < ls) {
        let c = sb[i]
        if (c == 0x5C) { // '\\'
            if (o + 1 > msg.size) {
                throw ErrBuf()
            }
            if (isDDDAt(sb, i + 1)) {
                // \DDD：解码并左移 3 字节
                sb[i] = dddToByteAt(sb, i + 1)
                var j = i + 1
                while (j < ls - 3) {
                    sb[j] = sb[j + 3]
                    j += 1
                }
                ls -= 3
                compOff += 3
            } else {
                // \X（或尾部孤立反斜杠）：左移 1 字节
                if (i + 1 < ls) {
                    var j = i
                    while (j < ls - 1) {
                        sb[j] = sb[j + 1]
                        j += 1
                    }
                }
                ls -= 1
                compOff += 1
            }
            wasDot = false
        } else if (c == 0x2E) { // '.'
            if (i == 0 && s.size > 1) {
                // 除根域外不允许前导点
                throw ErrRdata()
            }
            if (wasDot) {
                // 不允许连续两个点
                throw ErrRdata()
            }
            wasDot = true
            let labelLen = i - begin
            if (labelLen >= 1 << 6) { // 长度字节高两位必须为 0
                throw ErrRdata()
            }
            // off 可能已超 msg 长度（未全限定名时）
            if (o + 1 + labelLen > msg.size) {
                throw ErrBuf()
            }
            // 不压缩根标签；compress 才允许用指针，但总记录可压缩后缀
            if (compression.valid() && !isRootLabel(sb, begin, ls)) {
                if (let Some(p) <- compression.find(s[compBegin..s.size])) {
                    // 首个命中即最长匹配
                    if (compress) {
                        pointer = p
                        break
                    }
                } else if (o < maxCompressionOffset) {
                    // 仅小于 maxCompressionOffset 的偏移可用于压缩
                    compression.insert(s[compBegin..s.size], o)
                }
            }
            msg[o] = UInt8(labelLen & 0xFF)
            var j = 0
            while (j < labelLen) {
                msg[o + 1 + j] = sb[begin + j]
                j += 1
            }
            o += 1 + labelLen
            begin = i + 1
            compBegin = begin + compOff
        } else {
            wasDot = false
        }
        i += 1
    }
    // 根标签特殊
    if (isRootLabel(sb, 0, ls)) {
        return o
    }
    if (pointer != -1) {
        // 14 位压缩指针
        if (o + 2 > msg.size) {
            throw ErrBuf()
        }
        let pv = (pointer ^ 0xC000) & 0xFFFF
        msg[o] = UInt8(pv >> 8)
        msg[o + 1] = UInt8(pv & 0xFF)
        return o + 2
    }
    if (o < msg.size) {
        msg[o] = 0
    }
    return o + 1
}

// UnpackDomainName 解包域名。返回（域名, 新偏移）。
// 指针标记为高两位置 1 的长度字节；跳转后返回首个指针之后的位置。
// 出错时抛异常。空名返回 "."。
public func UnpackDomainName(msg: Array<UInt8>, off: Int64): (String, Int64) {
    let s = ArrayList<UInt8>()
    var off1: Int64 = 0
    let lenmsg = msg.size
    var budget = maxDomainNameWireOctets
    var ptr: Int64 = 0 // 已跟随的指针数
    var o = off
    while (true) {
        if (o >= lenmsg) {
            throw ErrBuf()
        }
        let c = Int64(msg[o])
        o += 1
        if ((c & 0xC0) == 0x00) {
            if (c == 0x00) {
                // 名称结束
                break
            }
            // 字面 label
            if (o + c > lenmsg) {
                throw ErrBuf()
            }
            budget -= c + 1 // +1 为 label 分隔符
            if (budget <= 0) {
                throw ErrLongDomain()
            }
            for (j in 0..c) {
                let b = msg[o + j]
                if (isDomainNameLabelSpecial(b)) {
                    s.add(0x5C)
                    s.add(b)
                } else if (b < 0x20 || b > 0x7E) {
                    appendEscapeByte(s, b)
                } else {
                    s.add(b)
                }
            }
            s.add(0x2E) // '.'
            o += c
        } else if ((c & 0xC0) == 0xC0) {
            // 指向 msg 他处的指针；记住首个指针后的位置（下一条记录起点）
            if (o >= lenmsg) {
                throw ErrBuf()
            }
            let c1 = Int64(msg[o])
            o += 1
            if (ptr == 0) {
                off1 = o
            }
            ptr += 1
            if (ptr > maxCompressionPointers) {
                throw DnsException("too many compression pointers")
            }
            o = ((c ^ 0xC0) << 8) | c1
        } else {
            // 0x80 与 0x40 前缀保留
            throw ErrRdata()
        }
    }
    if (ptr == 0) {
        off1 = o
    }
    if (s.size == 0) {
        return (".", off1)
    }
    return (String.fromUtf8(s.toArray()), off1)
}

// ---------------------------------------------------------------------------
// 域名长度与压缩搜索
// ---------------------------------------------------------------------------

// compressionLenSearch 查找 s 的最长已压缩后缀；未命中时把各后缀插入 c。
private func compressionLenSearch(c: HashSet<String>, s: String, msgOff: Int64): (Int64, Bool) {
    var off: Int64 = 0
    var end = false
    while (!end) {
        if (c.contains(s[off..s.size])) {
            return (off, true)
        }
        if (msgOff + off < maxCompressionOffset) {
            c.add(s[off..s.size])
        }
        let (nOff, nEnd) = NextLabel(s, off)
        off = nOff
        end = nEnd
    }
    return (0, false)
}

// domainNameLen 返回域名 wire 长度（含结尾 0；命中压缩时为指针长度）。
func domainNameLen(s: String, off: Int64, compression: Option<HashSet<String>>, compress: Bool): Int64 {
    if (s == "" || s == ".") {
        return 1
    }
    let escaped = hasBackslash(s)
    if (let Some(cmp) <- compression) {
        if (compress || off < maxCompressionOffset) {
            // compressionLenSearch 会把条目插入压缩表（若不含）
            let (l, ok) = compressionLenSearch(cmp, s, off)
            if (ok && compress) {
                if (escaped) {
                    return escapedNameLen(s[0..l]) + 2
                }
                return l + 2
            }
        }
    }
    if (escaped) {
        return escapedNameLen(s) + 1
    }
    return s.size + 1
}

// ---------------------------------------------------------------------------
// RR 头部（msg_helpers.go unpackHeader/packHeader）
// ---------------------------------------------------------------------------

// truncateMsgFromRdlength 把 msg 截断到 RR 预期长度；msg 过小则抛异常。
func truncateMsgFromRdlength(msg: Array<UInt8>, off: Int64, rdlength: UInt16): Array<UInt8> {
    let lenrd = off + Int64(rdlength)
    if (lenrd > msg.size) {
        throw DnsException("overflowing header size")
    }
    return msg[0..lenrd]
}

// unpackHeader 解包 RR 头部，返回（头部, 头部结束偏移, 按 Rdlength 截断后的 msg）。
func unpackHeader(msg: Array<UInt8>, off: Int64): (RR_Header, Int64, Array<UInt8>) {
    let hdr = RR_Header()
    if (off == msg.size) {
        return (hdr, off, msg)
    }
    var o = off
    let (n, o1) = UnpackDomainName(msg, o)
    hdr.Name = n
    o = o1
    let (rrt, o2) = unpackUint16(msg, o)
    hdr.Rrtype = rrt
    o = o2
    let (cls, o3) = unpackUint16(msg, o)
    hdr.Class = cls
    o = o3
    let (ttl, o4) = unpackUint32(msg, o)
    hdr.Ttl = ttl
    o = o4
    let (rdl, o5) = unpackUint16(msg, o)
    hdr.Rdlength = rdl
    o = o5
    let trunc = truncateMsgFromRdlength(msg, o, rdl)
    return (hdr, o, trunc)
}

// packHeader 打包 RR 头部，返回头部结束偏移。压缩语义见 packDomainName。
// RDLENGTH 填 0，由后续 PackRR 回填。
func packHeader(hdr: RR_Header, msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
    if (off == msg.size) {
        return off
    }
    var o = off
    o = packDomainName(hdr.Name, msg, o, compression, compress)
    o = packUint16(hdr.Rrtype, msg, o)
    o = packUint16(hdr.Class, msg, o)
    o = packUint32(hdr.Ttl, msg, o)
    o = packUint16(0, msg, o)
    return o
}

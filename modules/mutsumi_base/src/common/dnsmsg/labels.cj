package mutsumi_base.common.dnsmsg

// 域名 label 辅助函数、转义与打印工具。
// 移植自 miekg/dns v1.1.63：
//   labels.go —— SplitDomainName/CompareDomainName/CountLabel/Split/NextLabel/PrevLabel/equal
//   dns.go    —— IsFqdn/Fqdn/CanonicalName/IsDomainName/IsSubDomain
//   types.go  —— sprintName/sprintTxt/sprintTxtOctet/writeTXTStringByte/escapeByte/
//                isDomainNameLabelSpecial/nextByte/isDDD/dddToByte/splitN/saltToString/TimeToString
//
// 字节保真策略：字符串一律按 UTF-8 字节序列处理（String[i] 返回 UInt8），
// 输出字符串统一用 ArrayList<UInt8> 累积后经 String.fromUtf8 生成。
// 注意：Cangjie 的 UInt8(v) 是 checked cast，Go 的 byte() 是静态截断，
// 因此所有整数转字节前必须先 & 0xFF 掩码。

import std.collection.ArrayList
import std.time.DateTime

// year68 用于 RFC 1982 序列号算术（32 位，RRSIG 时间戳）。
let year68: Int64 = 1 << 31

// ---------------------------------------------------------------------------
// Fqdn / IsFqdn（dns.go）
// ---------------------------------------------------------------------------

// IsFqdn 检查域名是否完全限定（以未转义的 "." 结尾）。
public func IsFqdn(s: String): Bool {
    // 检查（并去掉）结尾的 "."，没有则直接返回 false。
    if (s.size == 0 || s[s.size - 1] != 0x2E) { // '.'
        return false
    }
    let t = s[0..s.size - 1]
    // 结尾 "." 之前没有转义序列，则一定是 FQDN。
    if (t.size == 0 || t[t.size - 1] != 0x5C) { // '\\'
        return true
    }
    // 否则需要根据 "." 之前转义序列的奇偶性判断。
    let tb = t.toArray()
    var i = t.size - 1
    while (i >= 0 && tb[i] == 0x5C) {
        i -= 1
    }
    return (t.size - i) % 2 != 0
}

// Fqdn 返回 s 的完全限定形式；若 s 已完全限定则原样返回。
public func Fqdn(s: String): String {
    if (IsFqdn(s)) {
        return s
    }
    return s + "."
}

// CanonicalName 返回域名的规范形式：小写且完全限定。
// 仅 US-ASCII 字母受影响，见 RFC 4034 第 6.2 节。
public func CanonicalName(s: String): String {
    return asciiToLower(Fqdn(s))
}

// ---------------------------------------------------------------------------
// label 切分（labels.go）
// ---------------------------------------------------------------------------

// SplitDomainName 把名字字符串切分为 labels：
// "www.miek.nl." → ["www", "miek", "nl"]
// ".www.miek.nl." → ["", "www", "miek", "nl"]
// 根标签（"."）返回空数组。s 必须是语法上合法的域名。
public func SplitDomainName(s: String): Array<String> {
    let res = ArrayList<String>()
    if (s.size == 0) {
        return res.toArray()
    }
    let idx = Split(s)
    var begin: Int64 = 0
    let fqdnEnd: Int64 = if (IsFqdn(s)) { s.size - 1 } else { s.size }
    if (idx.size == 0) {
        return res.toArray()
    }
    if (idx.size > 1) {
        for (k in 1..idx.size) {
            let end = idx[k]
            res.add(s[begin..end - 1])
            begin = end
        }
    }
    res.add(s[begin..fqdnEnd])
    return res.toArray()
}

// CompareDomainName 从右侧比较 s1 与 s2，返回共同的 label 数。
// 比较在遇到第一个不同 label 时停止；比较前会先转为小写。
// "www.miek.nl." 与 "miek.nl." 有两个共同 label：miek 和 nl。
public func CompareDomainName(s1: String, s2: String): Int64 {
    // 第一项检查：根标签
    if (s1 == "." || s2 == ".") {
        return 0
    }
    let l1 = Split(s1)
    let l2 = Split(s2)
    var n: Int64 = 0
    var j1 = l1.size - 1 // 末尾
    var i1 = l1.size - 2 // 起点
    var j2 = l2.size - 1
    var i2 = l2.size - 2
    // 第二项检查：最后一个/唯一的 label
    if (equal(s1[l1[j1]..s1.size], s2[l2[j2]..s2.size])) {
        n += 1
    } else {
        return 0
    }
    while (true) {
        if (i1 < 0 || i2 < 0) {
            break
        }
        if (equal(s1[l1[i1]..l1[j1]], s2[l2[i2]..l2[j2]])) {
            n += 1
        } else {
            break
        }
        j1 -= 1
        i1 -= 1
        j2 -= 1
        i2 -= 1
    }
    return n
}

// CountLabel 统计 s 中的 label 数。s 必须是语法上合法的域名。
public func CountLabel(s: String): Int64 {
    var labels: Int64 = 0
    if (s == ".") {
        return labels
    }
    var off: Int64 = 0
    var end = false
    do {
        (off, end) = NextLabel(s, off)
        labels += 1
    } while (!end)
    return labels
}

// Split 把名字 s 切分为各 label 的起始下标：
// "www.miek.nl." 与 "www.miek.nl" 均返回 [0, 4, 9]；根名（"."）返回空数组。
public func Split(s: String): Array<Int64> {
    if (s == ".") {
        return Array<Int64>(0, repeat: 0)
    }
    let idx = ArrayList<Int64>()
    idx.add(0)
    var off: Int64 = 0
    var end = false
    do {
        (off, end) = NextLabel(s, off)
        if (!end) {
            idx.add(off)
        }
    } while (!end)
    return idx.toArray()
}

// NextLabel 返回 s 中从 offset 开始的下一个 label 起始下标。
// end 为 true 表示已到达字符串末尾。
public func NextLabel(s: String, offset: Int64): (Int64, Bool) {
    if (s.size == 0) {
        return (0, true)
    }
    let b = s.toArray()
    var i = offset
    while (i < s.size - 1) {
        if (b[i] != 0x2E) { // '.'
            i += 1
            continue
        }
        var j = i - 1
        while (j >= 0 && b[j] == 0x5C) { // '\\'
            j -= 1
        }
        if ((j - i) % 2 == 0) {
            // 偶数个反斜杠：这个点是转义的普通点
            i += 1
            continue
        }
        return (i + 1, false)
    }
    return (i + 1, true)
}

// PrevLabel 从右侧起跳 n 个 label，返回该 label 的下标。
// start 为 true 表示越过了字符串起点。
public func PrevLabel(s: String, n: Int64): (Int64, Bool) {
    if (s.size == 0) {
        return (0, true)
    }
    if (n == 0) {
        return (s.size, false)
    }
    let b = s.toArray()
    var nn = n
    var l = s.size - 1
    if (b[l] == 0x2E) { // '.'
        l -= 1
    }
    while (l >= 0 && nn > 0) {
        if (b[l] != 0x2E) {
            l -= 1
            continue
        }
        var j = l - 1
        while (j >= 0 && b[j] == 0x5C) { // '\\'
            j -= 1
        }
        if ((j - l) % 2 == 0) {
            l -= 1
            continue
        }
        nn -= 1
        if (nn == 0) {
            return (l + 1, false)
        }
        l -= 1
    }
    return (0, nn > 1)
}

// equal 忽略大小写比较 a 与 b（仅 US-ASCII 字母折叠）。
func equal(a: String, b: String): Bool {
    if (a.size != b.size) {
        return false
    }
    let ab = a.toArray()
    let bb = b.toArray()
    for (i in 0..ab.size) {
        var x = ab[i]
        var y = bb[i]
        if (x >= 0x41 && x <= 0x5A) { // 'A'-'Z'
            x = x + 0x20
        }
        if (y >= 0x41 && y <= 0x5A) { // 'A'-'Z'
            y = y + 0x20
        }
        if (x != y) {
            return false
        }
    }
    return true
}

// ---------------------------------------------------------------------------
// 域名合法性检查（dns.go）
// ---------------------------------------------------------------------------

// IsDomainName 检查 s 是否为合法域名，返回 label 数与合法性。
// 未完全限定的域名也算合法（此时最后一个 label 也计入 label 数）。
// 注意本函数极其宽松：DNS 是 8 位协议，几乎任何字符串都是合法域名；
// 仅检查每个 label 不超过 63 字符、整个名字不超过 255 字节线上限制。
public func IsDomainName(s: String): (Int64, Bool) {
    let lenmsg: Int64 = 256
    var labels: Int64 = 0
    if (s.size == 0) {
        return (0, false)
    }
    let fs = Fqdn(s)
    let fb = fs.toArray()
    var off: Int64 = 0
    var begin: Int64 = 0
    var wasDot = false
    var escape = false
    var i: Int64 = 0
    while (i < fb.size) {
        let c = fb[i]
        if (c == 0x5C) { // '\\'
            escape = !escape
            if (off + 1 > lenmsg) {
                return (labels, false)
            }
            // 检查 \DDD
            if (isDDDAt(fb, i + 1)) {
                i += 3
                begin += 3
            } else {
                i += 1
                begin += 1
            }
            wasDot = false
        } else if (c == 0x2E) { // '.'
            escape = false
            if (i == 0 && fs.size > 1) {
                // 除根区外，前导点不合法
                return (labels, false)
            }
            if (wasDot) {
                // 连续两个点不合法
                return (labels, false)
            }
            wasDot = true
            let labelLen = i - begin
            if (labelLen >= 1 << 6) {
                // 长度字段高两位必须为 0
                return (labels, false)
            }
            off += 1 + labelLen
            if (off > lenmsg) {
                return (labels, false)
            }
            labels += 1
            begin = i + 1
        } else {
            escape = false
            wasDot = false
        }
        i += 1
    }
    if (escape) {
        return (labels, false)
    }
    return (labels, true)
}

// IsSubDomain 检查 child 是否为 parent 的子域（相同也返回 true）。
public func IsSubDomain(parent: String, child: String): Bool {
    return CompareDomainName(parent, child) == CountLabel(parent)
}

// ---------------------------------------------------------------------------
// 转义辅助（types.go / msg.go）
// ---------------------------------------------------------------------------

func isDigit(b: UInt8): Bool {
    return b >= 0x30 && b <= 0x39 // '0'-'9'
}

// isDDDAt 检查 b[off..off+3) 是否为三个十进制数字（\DDD 转义）。
func isDDDAt(b: Array<UInt8>, off: Int64): Bool {
    if (b.size - off < 3) {
        return false
    }
    return isDigit(b[off]) && isDigit(b[off + 1]) && isDigit(b[off + 2])
}

// dddToByteAt 把 b[off..off+3) 的三位十进制转为字节。
// 注意：Go byte() 静态截断，Cangjie 必须先掩码再转换（"999" → 231）。
func dddToByteAt(b: Array<UInt8>, off: Int64): UInt8 {
    let v = (Int64(b[off]) - 0x30) * 100 + (Int64(b[off + 1]) - 0x30) * 10 + (Int64(b[off + 2]) - 0x30)
    return UInt8(v & 0xFF)
}

// nextByteArr 返回 b[offset:] 解析出的（字节, 消耗长度）；
// n == 0 表示悬空的不完整转义。
func nextByteArr(b: Array<UInt8>, offset: Int64): (UInt8, Int64) {
    if (offset >= b.size) {
        return (0, 0)
    }
    if (b[offset] != 0x5C) { // 非转义序列
        return (b[offset], 1)
    }
    let remain = b.size - offset
    if (remain == 1) {
        return (0, 0) // 悬空转义
    }
    if (remain >= 4 && isDDDAt(b, offset + 1)) {
        return (dddToByteAt(b, offset + 1), 4)
    }
    // 非 \DDD，只是 RFC 1035 的“引用”字符
    return (b[offset + 1], 2)
}

// isDomainNameLabelSpecial 返回域名 label 字节是否需要前置转义反斜杠。
func isDomainNameLabelSpecial(b: UInt8): Bool {
    if (b == 0x2E || b == 0x20 || b == 0x27 || b == 0x40 || b == 0x3B || b == 0x28 || b == 0x29 || b == 0x22 || b == 0x5C) {
        // . 空格 ' @ ; ( ) " \\
        return true
    }
    return false
}

// escapeByte 返回 b 的 \DDD 转义字符串。
func escapeByte(b: UInt8): String {
    let out = ArrayList<UInt8>()
    appendEscapeByte(out, b)
    return String.fromUtf8(out.toArray())
}

// appendEscapeByte 把 b 的 \DDD 转义追加到 out。
func appendEscapeByte(out: ArrayList<UInt8>, b: UInt8): Unit {
    out.add(0x5C) // '\\'
    let v = Int64(b)
    out.add(UInt8(0x30 + v / 100))
    out.add(UInt8(0x30 + (v / 10) % 10))
    out.add(UInt8(0x30 + v % 10))
}

// ---------------------------------------------------------------------------
// 打印辅助（types.go）
// ---------------------------------------------------------------------------

// sprintName 输出域名的呈现格式（转义特殊字符与不可打印字符）。
public func sprintName(s: String): String {
    let b = s.toArray()
    let dst = ArrayList<UInt8>()
    var i: Int64 = 0
    while (i < b.size) {
        if (b[i] == 0x2E) { // '.'
            if (dst.size != 0) {
                dst.add(0x2E)
            }
            i += 1
            continue
        }
        let (v, n) = nextByteArr(b, i)
        if (n == 0) {
            // 丢弃“悬空”的不完整转义
            if (dst.size == 0) {
                return s[0..i]
            }
            break
        }
        if (isDomainNameLabelSpecial(v)) {
            if (dst.size == 0) {
                appendStrRange(dst, s, 0, i)
            }
            dst.add(0x5C) // '\\'
            dst.add(v)
        } else if (v < 0x20 || v > 0x7E) { // 不可打印，用 \DDD
            if (dst.size == 0) {
                appendStrRange(dst, s, 0, i)
            }
            appendEscapeByte(dst, v)
        } else {
            if (dst.size != 0) {
                dst.add(v)
            }
        }
        i += n
    }
    if (dst.size == 0) {
        return s
    }
    return String.fromUtf8(dst.toArray())
}

// sprintTxtOctet 按 RFC 3986 八位组序列输出带引号的字符串。
func sprintTxtOctet(s: String): String {
    let b = s.toArray()
    let dst = ArrayList<UInt8>()
    dst.add(0x22) // '"'
    var i: Int64 = 0
    while (i < b.size) {
        if (i + 1 < b.size && b[i] == 0x5C && b[i + 1] == 0x2E) { // "\."
            dst.add(0x5C)
            dst.add(0x2E)
            i += 2
            continue
        }
        let (v, n) = nextByteArr(b, i)
        if (n == 0) {
            i += 1 // 悬空反斜杠
        } else {
            writeTXTStringByte(dst, v)
        }
        i += n
    }
    dst.add(0x22) // '"'
    return String.fromUtf8(dst.toArray())
}

// sprintTxt 输出 TXT 风格的字符串列表。
func sprintTxt(txt: ArrayList<String>): String {
    let out = ArrayList<UInt8>()
    for (i in 0..txt.size) {
        let s = txt[i]
        if (i > 0) {
            out.add(0x20) // ' '
            out.add(0x22) // '"'
        } else {
            out.add(0x22)
        }
        let b = s.toArray()
        var j: Int64 = 0
        while (j < b.size) {
            let (v, n) = nextByteArr(b, j)
            if (n == 0) {
                break
            }
            writeTXTStringByte(out, v)
            j += n
        }
        out.add(0x22)
    }
    return String.fromUtf8(out.toArray())
}

func sprintTxt(txt: Array<String>): String {
    let l = ArrayList<String>()
    for (s in txt) {
        l.add(s)
    }
    return sprintTxt(l)
}

// writeTXTStringByte 把单个字节按 TXT 字符串规则写入 out。
func writeTXTStringByte(s: ArrayList<UInt8>, b: UInt8): Unit {
    if (b == 0x22 || b == 0x5C) { // '"' or '\\'
        s.add(0x5C)
        s.add(b)
    } else if (b < 0x20 || b > 0x7E) {
        appendEscapeByte(s, b)
    } else {
        s.add(b)
    }
}

// splitN 把字符串切为每段最多 n 字节的片段。
func splitN(s: String, n: Int64): Array<String> {
    if (s.size < n) {
        let one = Array<String>(1, repeat: s)
        return one
    }
    let sx = ArrayList<String>()
    var p: Int64 = 0
    var i: Int64 = n
    while (true) {
        if (i <= s.size) {
            sx.add(s[p..i])
        } else {
            sx.add(s[p..s.size])
            break
        }
        p += n
        i += n
    }
    return sx.toArray()
}

// saltToString 把 NSECX salt 转为大写，空串返回 "-"。
func saltToString(s: String): String {
    if (s.size == 0) {
        return "-"
    }
    return asciiToUpper(s)
}

// asciiToUpper 仅对 US-ASCII 小写字母转大写。
func asciiToUpper(s: String): String {
    let b = s.toArray()
    var changed = false
    for (i in 0..b.size) {
        if (b[i] >= 0x61 && b[i] <= 0x7A) { // 'a'-'z'
            changed = true
            break
        }
    }
    if (!changed) {
        return s
    }
    let out = cloneBytes(b)
    for (i in 0..out.size) {
        if (out[i] >= 0x61 && out[i] <= 0x7A) {
            out[i] = out[i] - 0x20
        }
    }
    return String.fromUtf8(out)
}

// asciiToLower 仅对 US-ASCII 大写字母转小写。
func asciiToLower(s: String): String {
    let b = s.toArray()
    var changed = false
    for (i in 0..b.size) {
        if (b[i] >= 0x41 && b[i] <= 0x5A) { // 'A'-'Z'
            changed = true
            break
        }
    }
    if (!changed) {
        return s
    }
    let out = cloneBytes(b)
    for (i in 0..out.size) {
        if (out[i] >= 0x41 && out[i] <= 0x5A) {
            out[i] = out[i] + 0x20
        }
    }
    return String.fromUtf8(out)
}

// ---------------------------------------------------------------------------
// 时间戳（types.go）
// ---------------------------------------------------------------------------

// TimeToString 把 RRSIG 的签发/过期时间转为呈现格式字符串（yyyyMMddHHmmss）。
// 考虑 RFC 1982 序列号算术。
public func TimeToString(t: UInt32): String {
    let nowSec = DateTime.now().toUnixTimeStamp().toMilliseconds() / 1000
    var modv = (Int64(t) - nowSec) / year68 - 1
    if (modv < 0) {
        modv = 0
    }
    return formatYyyymmddHhmmss(Int64(t) - modv * year68)
}

// formatYyyymmddHhmmss 把 Unix 秒格式化为 UTC "yyyyMMddHHmmss"。
func formatYyyymmddHhmmss(unixSec: Int64): String {
    var days = unixSec / 86400
    var rem = unixSec % 86400
    if (rem < 0) {
        rem += 86400
        days -= 1
    }
    let hh = rem / 3600
    let mm = (rem % 3600) / 60
    let ss = rem % 60
    // civil_from_days（Howard Hinnant 算法）：自 1970-01-01 的天数 → (y, m, d)
    let z0 = days + 719468
    let era = floorDiv(z0, 146097)
    let doe = z0 - era * 146097                                        // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365    // [0, 399]
    let y0 = yoe + era * 400
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)                  // [0, 365]
    let mp = (5 * doy + 2) / 153                                       // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1                               // [1, 31]
    var m = mp + 3
    var y = y0
    if (m > 12) {
        m -= 12
        y += 1
    }
    return "${pad4(y)}${pad2(m)}${pad2(d)}${pad2(hh)}${pad2(mm)}${pad2(ss)}"
}

func floorDiv(a: Int64, b: Int64): Int64 {
    var q = a / b
    if (a % b != 0 && (a < 0) != (b < 0)) {
        q -= 1
    }
    return q
}

func pad2(v: Int64): String {
    if (v < 10) {
        return "0${v}"
    }
    return "${v}"
}

func pad4(v: Int64): String {
    var r = "${v}"
    while (r.size < 4) {
        r = "0" + r
    }
    return r
}

// ---------------------------------------------------------------------------
// 字节工具
// ---------------------------------------------------------------------------

// cloneBytes 返回字节数组的深拷贝。
func cloneBytes(b: Array<UInt8>): Array<UInt8> {
    let out = Array<UInt8>(b.size, repeat: 0)
    for (i in 0..b.size) {
        out[i] = b[i]
    }
    return out
}

// appendStrRange 把 s[start..end) 的字节追加到 dst。
func appendStrRange(dst: ArrayList<UInt8>, s: String, start: Int64, end: Int64): Unit {
    let b = s.toArray()
    for (i in start..end) {
        dst.add(b[i])
    }
}

// appendByteRange 把 src[start..end) 追加到 dst。
func appendByteRange(dst: ArrayList<UInt8>, src: Array<UInt8>, start: Int64, end: Int64): Unit {
    for (i in start..end) {
        dst.add(src[i])
    }
}

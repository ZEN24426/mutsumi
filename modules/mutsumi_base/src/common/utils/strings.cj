package mutsumi_base.common.utils

import std.collection.ArrayList

public func Reverse(s: String): String {
    let a = s.toRuneArray()
    let out = Array<Rune>(a.size, repeat: r' ')
    for (i in 0..a.size) {
        out[i] = a[a.size - 1 - i]
    }
    return String(out)
}

// hasAsciiIn 零分配判断 s 是否含落在 [lo, hi] 区间内的 ASCII 字节。按字节扫是精确的：UTF-8
// 的续字节恒落在 0x80-0xBF，永远不可能出现在 0x41-0x5A / 0x61-0x7A，所以不会把多字节字符
// 误判成大小写字母。`s[i]` 取的是字节（UInt8）而不是 rune——实测索引是 O(1)，若用
// s.runes() 迭代器反而比原实现慢（见台账，2.6x 反向）。
func hasAsciiIn(s: String, lo: Int32, hi: Int32): Bool {
    let n = s.size
    var i = 0
    while (i < n) {
        let v = Int32(s[i])
        if (v >= lo && v <= hi) {
            return true
        }
        i += 1
    }
    return false
}

// 热路径上的绝大多数域名已经是小写：先零分配扫一遍，无大写直接返回原串（String 不可变，
// 返回同一实例语义无差别）。实测每降一次从 181-262ns 掉到 10-11ns，省掉 toRuneArray
// （单独测 84-133ns）与 Array<Rune>/String 两次分配。
public func ToLower(s: String): String {
    if (!hasAsciiIn(s, 65, 90)) {
        return s
    }
    let a = s.toRuneArray()
    let out = Array<Rune>(a.size, repeat: r' ')
    for (i in 0..a.size) {
        var c = a[i]
        if (c >= r'A' && c <= r'Z') {
            c = Rune(UInt32(c) + 32)
        }
        out[i] = c
    }
    return String(out)
}

public func EqualsFold(a: String, b: String): Bool {
    return ToLower(a) == ToLower(b)
}

public func ToUpper(s: String): String {
    if (!hasAsciiIn(s, 97, 122)) {
        return s
    }
    let a = s.toRuneArray()
    let out = Array<Rune>(a.size, repeat: r' ')
    for (i in 0..a.size) {
        var c = a[i]
        if (c >= r'a' && c <= r'z') {
            c = Rune(UInt32(c) - 32)
        }
        out[i] = c
    }
    return String(out)
}

// TrimSpace 对齐 Go strings.TrimSpace：去除首尾 ASCII 空白。
public func TrimSpace(s: String): String {
    let a = s.toRuneArray()
    var start: Int64 = 0
    var end: Int64 = a.size
    while (start < end && isSpaceRune(a[start])) {
        start += 1
    }
    while (end > start && isSpaceRune(a[end - 1])) {
        end -= 1
    }
    if (start == 0 && end == a.size) {
        return s
    }
    let lo = start // 闭包捕获中转（不可捕获 var）
    let hi = end
    return String(Array<Rune>(hi - lo, { i => a[lo + i] }))
}

private func isSpaceRune(c: Rune): Bool {
    return c == Rune(32) || (c >= Rune(9) && c <= Rune(13)) // space, \t \n \v \f \r
}

// 返回 UTF-8 首字节对应的多字节序列长度；非法首字节返回 0。
// 采用 Unicode 标准的严格验证：排除 overlong（C0/C1/E0+80..9F/F0+80..9F）、
// 代理区（ED+A0..BF）、超 U+10FFFF（F4+90..BF）。
private func utf8SeqLen(b: Byte): Int64 {
    if (b >= 0xC2 && b <= 0xDF) {
        return 2
    }
    if (b >= 0xE0 && b <= 0xEF) {
        return 3
    }
    if (b >= 0xF0 && b <= 0xF4) {
        return 4
    }
    return 0
}

private func utf8SecondByteOk(b: Byte, c: Byte): Bool {
    // c 为第二字节，需满足首字节特定的额外约束
    if (b == 0xE0) {
        return c >= 0xA0 && c <= 0xBF
    }
    if (b == 0xED) {
        return c >= 0x80 && c <= 0x9F
    }
    if (b == 0xF0) {
        return c >= 0xA0 && c <= 0xBF
    }
    if (b == 0xF4) {
        return c >= 0x80 && c <= 0x8F
    }
    return c >= 0x80 && c <= 0xBF
}

// 容错式 UTF-8 解码：非法序列逐字节替换为 U+FFFD，
// 对齐 Go string([]byte) 的"永不失败"语义，供订阅解析等脏字节场景使用。
public func SafeFromUtf8(buf: Array<Byte>): String {
    let out = ArrayList<Byte>(buf.size)
    let n = buf.size
    var i: Int64 = 0
    while (i < n) {
        let b = buf[i]
        if (b < 0x80) {
            out.add(b)
            i += 1
            continue
        }
        let seqLen = utf8SeqLen(b)
        var valid = seqLen > 0 && (i + seqLen) <= n
        if (valid) {
            if (!utf8SecondByteOk(b, buf[i + 1])) {
                valid = false
            }
        }
        if (valid) {
            for (j in 2..seqLen) {
                let c = buf[i + j]
                if (c < 0x80 || c >= 0xC0) {
                    valid = false
                    break
                }
            }
        }
        if (valid) {
            for (j in 0..seqLen) {
                out.add(buf[i + j])
            }
            i += seqLen
        } else {
            // U+FFFD
            out.add(0xEF)
            out.add(0xBF)
            out.add(0xBD)
            i += 1
        }
    }
    return String.fromUtf8(out.toArray())
}

// GoQuote 对齐 Go strconv.Quote（即 %q / %#v 打印字符串的形式）：可打印字符原样、
// 常用控制字符走短转义，其余按 \xNN / \uXXXX。logrus 的 msg 引号化与上游
// yaml 的 `mapping key %#v` 文案都依赖它，两者必须同一实现。
public func GoQuote(s: String): String {
    let sb = StringBuilder()
    sb.append("\"")
    for (c in s.toRuneArray()) {
        let u = UInt32(c)
        if (c == r'"') {
            sb.append("\\\"")
        } else if (c == r'\\') {
            sb.append("\\\\")
        } else if (u == UInt32(7)) {
            sb.append("\\a")
        } else if (c == r'\b') {
            sb.append("\\b")
        } else if (c == r'\f') {
            sb.append("\\f")
        } else if (c == r'\n') {
            sb.append("\\n")
        } else if (c == r'\r') {
            sb.append("\\r")
        } else if (c == r'\t') {
            sb.append("\\t")
        } else if (c == r'\v') {
            sb.append("\\v")
        } else if (u < 32 || (u >= 127 && u <= 159)) {
            sb.append("\\x${hexPad(u, 2)}")
        } else if (u >= 160) {
            sb.append(String(c))
        } else {
            sb.append(String(c))
        }
    }
    sb.append("\"")
    return sb.toString()
}

private let quoteHexDigits: Array<Rune> = [
    r'0', r'1', r'2', r'3', r'4', r'5', r'6', r'7',
    r'8', r'9', r'a', r'b', r'c', r'd', r'e', r'f'
]

// hexPad：小写十六进制、不足宽度补零（Go 的 \xNN/\uXXXX 宽度）
public func hexPad(v: UInt32, width: Int64): String {
    let a = Array<Rune>(width, repeat: r'0')
    var x = v
    var i = width - 1
    while (i >= 0 && x > 0) {
        a[i] = quoteHexDigits[Int64(x & UInt32(15))]
        x = x >> UInt32(4)
        i -= 1
    }
    return String(a)
}

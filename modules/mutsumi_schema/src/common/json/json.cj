package mutsumi_schema.common.json

import std.collection.ArrayList
import std.collection.HashMap

@Annotation
public class Tag {
    public let value: String

    public const init(value: String) {
        this.value = value
    }
}

public class JsonNull {
    public init() {
    }
}

// RawJson：预序列化的 JSON 文本透传包装（对应 Go 侧 json.RawMessage 语义）。
// Marshal 遇到 RawJson 时原样输出内部文本，不再转义/二次编码。
public class RawJson {
    public let raw: String

    public init(raw: String) {
        this.raw = raw
    }
}

public let Null: JsonNull = JsonNull()

let jsonPow10: Array<Float64> = [1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14,
    1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22]

public func Parse(text: String): Any {
    let p = Parser(text)
    p.skipWs()
    let v = p.parseValue()
    p.skipWs()
    if (!p.eof()) {
        throw IllegalArgumentException("invalid character after JSON value")
    }
    return v
}

public func ParseFirst(text: String): Any {
    let p = Parser(text)
    p.skipWs()
    return p.parseValue()
}

class Parser {
    private let src: Array<Rune>
    private var pos: Int64 = 0

    init(text: String) {
        this.src = text.toRuneArray()
    }

    func eof(): Bool {
        return pos >= src.size
    }

    func skipWs(): Unit {
        while (pos < src.size) {
            let c = src[pos]
            if (c == r' ' || c == r'\t' || c == r'\n' || c == r'\r') {
                pos += 1
            } else {
                break
            }
        }
    }

    func parseValue(): Any {
        if (eof()) {
            throw IllegalArgumentException("unexpected end of JSON input")
        }
        let c = src[pos]
        if (c == r'{') {
            return parseObject()
        }
        if (c == r'[') {
            return parseArray()
        }
        if (c == r'"') {
            return parseString()
        }
        if (c == r't') {
            expectWord("true")
            return true
        }
        if (c == r'f') {
            expectWord("false")
            return false
        }
        if (c == r'n') {
            expectWord("null")
            return Null
        }
        if (c == r'-' || (c >= r'0' && c <= r'9')) {
            return parseNumber()
        }
        throw IllegalArgumentException("invalid JSON value")
    }

    func expectWord(w: String): Unit {
        let wr = w.toRuneArray()
        if (pos + wr.size > src.size) {
            throw IllegalArgumentException("invalid JSON literal")
        }
        for (i in 0..wr.size) {
            if (src[pos + i] != wr[i]) {
                throw IllegalArgumentException("invalid JSON literal")
            }
        }
        pos += wr.size
    }

    func parseObject(): HashMap<String, Any> {
        let m = HashMap<String, Any>()
        pos += 1
        skipWs()
        if (!eof() && src[pos] == r'}') {
            pos += 1
            return m
        }
        while (true) {
            skipWs()
            if (eof() || src[pos] != r'"') {
                throw IllegalArgumentException("invalid JSON object key")
            }
            let key = parseString()
            skipWs()
            if (eof() || src[pos] != r':') {
                throw IllegalArgumentException("invalid JSON object")
            }
            pos += 1
            skipWs()
            let v = parseValue()
            m.add(key, v)
            skipWs()
            if (eof()) {
                throw IllegalArgumentException("unexpected end of JSON object")
            }
            if (src[pos] == r'}') {
                pos += 1
                return m
            }
            if (src[pos] != r',') {
                throw IllegalArgumentException("invalid JSON object")
            }
            pos += 1
        }
        throw IllegalArgumentException("unexpected end of JSON object")
    }

    func parseArray(): ArrayList<Any> {
        let arr = ArrayList<Any>()
        pos += 1
        skipWs()
        if (!eof() && src[pos] == r']') {
            pos += 1
            return arr
        }
        while (true) {
            skipWs()
            let v = parseValue()
            arr.add(v)
            skipWs()
            if (eof()) {
                throw IllegalArgumentException("unexpected end of JSON array")
            }
            if (src[pos] == r']') {
                pos += 1
                return arr
            }
            if (src[pos] != r',') {
                throw IllegalArgumentException("invalid JSON array")
            }
            pos += 1
        }
        throw IllegalArgumentException("unexpected end of JSON array")
    }

    func parseString(): String {
        pos += 1
        let sb = ArrayList<Rune>()
        while (true) {
            if (eof()) {
                throw IllegalArgumentException("unexpected end of JSON string")
            }
            let c = src[pos]
            if (c == r'"') {
                pos += 1
                break
            }
            if (c == r'\\') {
                pos += 1
                if (eof()) {
                    throw IllegalArgumentException("unexpected end of JSON string")
                }
                let e = src[pos]
                if (e == r'"') {
                    sb.add(r'"')
                } else if (e == r'\\') {
                    sb.add(r'\\')
                } else if (e == r'/') {
                    sb.add(r'/')
                } else if (e == r'b') {
                    sb.add(Rune(UInt32(0x08)))
                } else if (e == r'f') {
                    sb.add(Rune(UInt32(0x0c)))
                } else if (e == r'n') {
                    sb.add(r'\n')
                } else if (e == r'r') {
                    sb.add(r'\r')
                } else if (e == r't') {
                    sb.add(r'\t')
                } else if (e == r'u') {
                    pos += 1
                    let cu = parseHex4()
                    if (cu >= 0xd800 && cu <= 0xdbff) {
                        if (pos + 1 < src.size && src[pos] == r'\\' && src[pos + 1] == r'u') {
                            let save = pos
                            pos += 2
                            let lo = parseHex4()
                            if (lo >= 0xdc00 && lo <= 0xdfff) {
                                let cp = 0x10000 + ((cu - 0xd800) * 0x400) + (lo - 0xdc00)
                                sb.add(Rune(UInt32(cp)))
                            } else {
                                pos = save
                                sb.add(Rune(UInt32(0xfffd)))
                            }
                        } else {
                            sb.add(Rune(UInt32(0xfffd)))
                        }
                    } else if (cu >= 0xdc00 && cu <= 0xdfff) {
                        sb.add(Rune(UInt32(0xfffd)))
                    } else {
                        sb.add(Rune(UInt32(cu)))
                    }
                    continue
                } else {
                    throw IllegalArgumentException("invalid JSON escape")
                }
                pos += 1
            } else {
                if (c < r' ') {
                    throw IllegalArgumentException("invalid control character in JSON string")
                }
                sb.add(c)
                pos += 1
            }
        }
        return String(sb.toArray())
    }

    func parseHex4(): Int64 {
        if (pos + 4 > src.size) {
            throw IllegalArgumentException("invalid unicode escape in JSON")
        }
        var v: Int64 = 0
        for (_ in 0..4) {
            v = v * 16 + hexRuneVal(src[pos])
            pos += 1
        }
        return v
    }

    func hexRuneVal(c: Rune): Int64 {
        if (c >= r'0' && c <= r'9') {
            return Int64(UInt32(c) - UInt32(r'0'))
        }
        if (c >= r'a' && c <= r'f') {
            return Int64(UInt32(c) - UInt32(r'a')) + 10
        }
        if (c >= r'A' && c <= r'F') {
            return Int64(UInt32(c) - UInt32(r'A')) + 10
        }
        throw IllegalArgumentException("invalid hex digit in JSON")
    }

    func parseNumber(): Any {
        let start = pos
        if (src[pos] == r'-') {
            pos += 1
        }
        if (pos >= src.size || src[pos] < r'0' || src[pos] > r'9') {
            throw IllegalArgumentException("invalid JSON number")
        }
        while (pos < src.size && src[pos] >= r'0' && src[pos] <= r'9') {
            pos += 1
        }
        var isFloat = false
        if (pos < src.size && src[pos] == r'.') {
            isFloat = true
            pos += 1
            if (pos >= src.size || src[pos] < r'0' || src[pos] > r'9') {
                throw IllegalArgumentException("invalid JSON number")
            }
            while (pos < src.size && src[pos] >= r'0' && src[pos] <= r'9') {
                pos += 1
            }
        }
        if (pos < src.size && (src[pos] == r'e' || src[pos] == r'E')) {
            isFloat = true
            pos += 1
            if (pos < src.size && (src[pos] == r'+' || src[pos] == r'-')) {
                pos += 1
            }
            if (pos >= src.size || src[pos] < r'0' || src[pos] > r'9') {
                throw IllegalArgumentException("invalid JSON number")
            }
            while (pos < src.size && src[pos] >= r'0' && src[pos] <= r'9') {
                pos += 1
            }
        }
        let text = String(src[start..pos])
        if (!isFloat) {
            var v: Int64 = 0
            var overflow = false
            var idx = 0
            if (text.startsWith("-")) {
                idx = 1
            }
            while (idx < text.size) {
                let d = Int64(UInt32(text.toRuneArray()[idx]) - UInt32(r'0'))
                if (v > (Int64.Max - d) / 10) {
                    overflow = true
                    break
                }
                v = v * 10 + d
                idx += 1
            }
            if (!overflow) {
                if (text.startsWith("-")) {
                    v = -v
                }
                return v
            }
        }
        return parseFloatText(text)
    }

    func parseFloatText(text: String): Float64 {
        let b = text.toRuneArray()
        var i: Int64 = 0
        var neg = false
        if (b[0] == r'-') {
            neg = true
            i = 1
        }
        let digits = ArrayList<Rune>()
        var fracLen: Int64 = 0
        while (i < b.size && b[i] >= r'0' && b[i] <= r'9') {
            digits.add(b[i])
            i += 1
        }
        if (i < b.size && b[i] == r'.') {
            i += 1
            while (i < b.size && b[i] >= r'0' && b[i] <= r'9') {
                digits.add(b[i])
                fracLen += 1
                i += 1
            }
        }
        var exp: Int64 = 0
        if (i < b.size && (b[i] == r'e' || b[i] == r'E')) {
            i += 1
            var eneg = false
            if (i < b.size && (b[i] == r'+' || b[i] == r'-')) {
                if (b[i] == r'-') {
                    eneg = true
                }
                i += 1
            }
            while (i < b.size && b[i] >= r'0' && b[i] <= r'9') {
                exp = exp * 10 + Int64(UInt32(b[i]) - UInt32(r'0'))
                i += 1
            }
            if (eneg) {
                exp = -exp
            }
        }
        var nz: Int64 = 0
        while (nz < digits.size && digits[nz] == r'0') {
            nz += 1
        }
        var f: Float64 = 0.0
        if (nz < digits.size) {
            var keep: Int64 = digits.size - nz
            if (keep > 18) {
                keep = 18
            }
            var m: Int64 = 0
            var k: Int64 = nz
            while (k < nz + keep) {
                m = m * 10 + Int64(UInt32(digits[k]) - UInt32(r'0'))
                k += 1
            }
            if (nz + keep < digits.size && digits[nz + keep] >= r'5') {
                m += 1
            }
            let dropped = digits.size - nz - keep
            var decExp = exp - fracLen + dropped
            f = Float64(m)
            while (decExp >= 22) {
                f = f * 1e22
                decExp -= 22
            }
            while (decExp <= -22) {
                f = f / 1e22
                decExp += 22
            }
            if (decExp > 0) {
                f = f * jsonPow10[decExp]
            }
            if (decExp < 0) {
                f = f / jsonPow10[-decExp]
            }
        }
        if (neg) {
            f = -f
        }
        return f
    }
}

public func ParseFloatText(text: String): Float64 {
    let p = Parser(text)
    return p.parseFloatText(text)
}

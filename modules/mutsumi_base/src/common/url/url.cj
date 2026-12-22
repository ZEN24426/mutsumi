package mutsumi_base.common.url

import std.collection.ArrayList
import std.collection.HashMap
import std.sort.sort

import mutsumi_base.common.utils

func idxOf(s: String, sub: String): Int64 {
    let r = s.indexOf(sub)
    match (r) {
        case Some(v) =>
            return v
        case None =>
            return -1
    }
}

func lastIdxOf(s: String, sub: String): Int64 {
    let r = s.lastIndexOf(sub)
    match (r) {
        case Some(v) =>
            return v
        case None =>
            return -1
    }
}

public class Userinfo {
    public let username: String
    public let password: Option<String>

    public init(username: String, password: Option<String>) {
        this.username = username
        this.password = password
    }

    public func Username(): String {
        return username
    }

    public func Password(): (String, Bool) {
        if (let Some(p) <- password) {
            return (p, true)
        }
        return ("", false)
    }

    public func String(): String {
        let s = escapeUserPassword(username)
        if (let Some(p) <- password) {
            return s + ":" + escapeUserPassword(p)
        }
        return s
    }
}

public class Values {
    private let m: HashMap<String, ArrayList<String>>

    public init() {
        this.m = HashMap<String, ArrayList<String>>()
    }

    public func Get(key: String): String {
        let v = m.get(key)
        if (let Some(list) <- v) {
            if (list.size > 0) {
                return list[0]
            }
        }
        return ""
    }

    public func Set(key: String, value: String): Unit {
        let list = ArrayList<String>()
        list.add(value)
        m.add(key, list)
    }

    public func Add(key: String, value: String): Unit {
        let v = m.get(key)
        if (let Some(list) <- v) {
            list.add(value)
        } else {
            let list2 = ArrayList<String>()
            list2.add(value)
            m.add(key, list2)
        }
    }

    public func Del(key: String): Unit {
        m.remove(key)
    }

    public func Has(key: String): Bool {
        return m.contains(key)
    }

    public func Values(key: String): Array<String> {
        let v = m.get(key)
        if (let Some(list) <- v) {
            return list.toArray()
        }
        return Array<String>(0, repeat: "")
    }

    public func Encode(): String {
        let keys = ArrayList<String>()
        let it = m.iterator()
        while (true) {
            match (it.next()) {
                case Some(kv) =>
                    keys.add(kv[0])
                case None =>
                    break
            }
        }
        let arr = keys.toArray()
        sort(arr)
        let parts = ArrayList<String>()
        for (k in arr) {
            let list = m.get(k).getOrThrow()
            for (v in list) {
                parts.add(escapeQueryComponent(k) + "=" + escapeQueryComponent(v))
            }
        }
        return String.join(parts.toArray(), delimiter: "&")
    }
}

public class URL {
    public var scheme: String
    public var host: String
    public var path: String
    public var rawPath: String
    public var rawQuery: String
    public var fragment: String
    public var user: Option<Userinfo>

    public init() {
        this.scheme = ""
        this.host = ""
        this.path = ""
        this.rawPath = ""
        this.rawQuery = ""
        this.fragment = ""
        this.user = None
    }

    public func Hostname(): String {
        if (host.startsWith("[")) {
            let i = idxOf(host, "]")
            if (i >= 0) {
                return host[1..i]
            }
        }
        let i = lastIdxOf(host, ":")
        if (i >= 0) {
            return host[0..i]
        }
        return host
    }

    public func Port(): String {
        if (host.startsWith("[")) {
            let i = idxOf(host, "]")
            if (i >= 0) {
                let rest = host[(i + 1)..host.size]
                if (rest.startsWith(":")) {
                    return rest[1..rest.size]
                }
                return ""
            }
        }
        let i = lastIdxOf(host, ":")
        if (i >= 0) {
            return host[(i + 1)..host.size]
        }
        return ""
    }

    public func EscapedPath(): String {
        if (rawPath != "") {
            return rawPath
        }
        return escapePath(path)
    }

    public func Query(): Values {
        return parseQueryImpl(rawQuery, true)
    }

    public func String(): String {
        var s = ""
        if (scheme != "") {
            s += scheme + ":"
        }
        if (host != "" || user.isSome()) {
            s += "//"
            if (let Some(ui) <- user) {
                s += ui.String() + "@"
            }
            s += escapeHost(host)
        }
        let p = EscapedPath()
        if (p != "" && !p.startsWith("/") && host != "") {
            s += "/"
        }
        s += p
        if (rawQuery != "") {
            s += "?" + rawQuery
        }
        if (fragment != "") {
            s += "#" + escapeFragment(fragment)
        }
        return s
    }
}

func cutStr(s: String, sep: String): (String, String, Bool) {
    let i = idxOf(s, sep)
    if (i < 0) {
        return (s, "", false)
    }
    return (s[0..i], s[(i + sep.size)..s.size], true)
}

public func Parse(rawURL: String): URL {
    let u = URL()
    var rest = rawURL
    var frag = ""
    let hi = idxOf(rawURL, "#")
    if (hi >= 0) {
        rest = rawURL[0..hi]
        frag = rawURL[(hi + 1)..rawURL.size]
    }
    let rb = rest.toRuneArray()
    if (rb.size > 0 && isAlphaRune(rb[0])) {
        var i = 0
        while (i < rb.size) {
            let c = rb[i]
            if (isAlphaRune(c) || (c >= r'0' && c <= r'9') || c == r'+' || c == r'-' || c == r'.') {
                i += 1
                continue
            }
            break
        }
        if (i < rb.size && rb[i] == r':') {
            // 对齐 Go net/url：scheme 规范化为小写
            u.scheme = utils.ToLower(String(rb[0..i]))
            rest = rest[(i + 1)..rest.size]
        }
    }
    let qi = idxOf(rest, "?")
    if (qi >= 0) {
        u.rawQuery = rest[(qi + 1)..rest.size]
        rest = rest[0..qi]
    }
    if (rest.startsWith("//")) {
        var authPart = rest[2..rest.size]
        var pathPart = ""
        let si = idxOf(authPart, "/")
        if (si >= 0) {
            pathPart = authPart[si..authPart.size]
            authPart = authPart[0..si]
        }
        var hostPart = authPart
        let at = lastIdxOf(authPart, "@")
        if (at >= 0) {
            let userinfoRaw = authPart[0..at]
            hostPart = authPart[(at + 1)..authPart.size]
            let ci = idxOf(userinfoRaw, ":")
            if (ci >= 0) {
                u.user = Some(Userinfo(PathUnescape(userinfoRaw[0..ci]),
                    Some(PathUnescape(userinfoRaw[(ci + 1)..userinfoRaw.size]))))
            } else {
                u.user = Some(Userinfo(PathUnescape(userinfoRaw), None))
            }
        }
        u.host = parseHost(hostPart)
        setPath(u, pathPart)
    } else {
        if (rest != "") {
            setPath(u, rest)
        }
    }
    u.fragment = PathUnescape(frag)
    return u
}

func isAlphaRune(c: Rune): Bool {
    return (c >= r'a' && c <= r'z') || (c >= r'A' && c <= r'Z')
}

func setPath(u: URL, p: String): Unit {
    let decoded = PathUnescape(p)
    u.path = decoded
    if (escapePath(decoded) == p) {
        u.rawPath = ""
    } else {
        u.rawPath = p
    }
}

func parseHost(host: String): String {
    if (host.startsWith("[")) {
        let i = idxOf(host, "]")
        if (i < 0) {
            throw IllegalArgumentException("missing ']' in host")
        }
        if (!validOptionalPort(host[(i + 1)..host.size])) {
            throw IllegalArgumentException("invalid port after host")
        }
        return host
    }
    let ci = lastIdxOf(host, ":")
    if (ci >= 0) {
        if (!validOptionalPort(host[ci..host.size])) {
            throw IllegalArgumentException("invalid port after host")
        }
    }
    let h = PathUnescape(host)
    if (h.contains(" ")) {
        throw IllegalArgumentException("invalid character ' ' in host")
    }
    return h
}

func validOptionalPort(colonPort: String): Bool {
    if (colonPort == "") {
        return true
    }
    if (!colonPort.startsWith(":")) {
        return false
    }
    let b = colonPort.toArray()
    for (i in 1..b.size) {
        if (b[i] < 0x30 || b[i] > 0x39) {
            return false
        }
    }
    return true
}

public func ParseQuery(query: String): Values {
    return parseQueryImpl(query, false)
}

func parseQueryImpl(query: String, lenient: Bool): Values {
    let v = Values()
    if (query == "") {
        return v
    }
    let parts = query.split("&")
    for (part in parts) {
        if (part == "") {
            continue
        }
        let (key, val, _) = cutStr(part, "=")
        if (lenient) {
            var k = ""
            try {
                k = QueryUnescape(key)
            } catch (e: Exception) {
                continue
            }
            var val2 = ""
            try {
                val2 = QueryUnescape(val)
            } catch (e: Exception) {
                continue
            }
            v.Add(k, val2)
        } else {
            v.Add(QueryUnescape(key), QueryUnescape(val))
        }
    }
    return v
}

public func PathUnescape(s: String): String {
    return unescapeWith(s, false)
}

public func QueryUnescape(s: String): String {
    return unescapeWith(s, true)
}

func unescapeWith(s: String, plusToSpace: Bool): String {
    let b = s.toArray()
    var i = 0
    var j = 0
    let out = Array<Byte>(b.size, repeat: 0)
    while (i < b.size) {
        if (b[i] == 0x25) {
            if (i + 2 >= b.size) {
                throw IllegalArgumentException("invalid URL escape")
            }
            let hi = hexValByte(b[i + 1])
            let lo = hexValByte(b[i + 2])
            if (hi < 0 || lo < 0) {
                throw IllegalArgumentException("invalid URL escape")
            }
            out[j] = UInt8(hi * 16 + lo)
            i += 3
        } else if (plusToSpace && b[i] == 0x2b) {
            out[j] = 0x20
            i += 1
        } else {
            out[j] = b[i]
            i += 1
        }
        j += 1
    }
    return String.fromUtf8(out[0..j])
}

func hexValByte(c: Byte): Int32 {
    if (c >= 0x30 && c <= 0x39) {
        return Int32(c) - 0x30
    }
    if (c >= 0x41 && c <= 0x46) {
        return Int32(c) - 0x41 + 10
    }
    if (c >= 0x61 && c <= 0x66) {
        return Int32(c) - 0x61 + 10
    }
    return -1
}

func isUnreserved(c: Byte): Bool {
    return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) ||
        c == 0x2d || c == 0x2e || c == 0x5f || c == 0x7e
}

func escapeWithMode(s: String, keep: (Byte) -> Bool, plusSpace: Bool): String {
    let b = s.toArray()
    let out = ArrayList<Byte>()
    for (i in 0..b.size) {
        let c = b[i]
        if (keep(c)) {
            out.add(c)
        } else if (plusSpace && c == 0x20) {
            out.add(0x2b)
        } else {
            out.add(0x25)
            out.add(hexByteUpper(Int32(c) >> 4))
            out.add(hexByteUpper(Int32(c) & 15))
        }
    }
    return String.fromUtf8(out.toArray())
}

func hexByteUpper(v: Int32): Byte {
    if (v < 10) {
        return UInt8(v + 0x30)
    }
    return UInt8(v + 0x37)
}

func escapePath(s: String): String {
    return escapeWithMode(s, { c => isUnreserved(c) || c == 0x24 || c == 0x26 || c == 0x2b || c == 0x2c ||
        c == 0x2f || c == 0x3a || c == 0x3b || c == 0x3d || c == 0x40 }, false)
}

func escapeFragment(s: String): String {
    return escapeWithMode(s, { c => isUnreserved(c) || c == 0x24 || c == 0x26 || c == 0x2b || c == 0x2c ||
        c == 0x2f || c == 0x3a || c == 0x3b || c == 0x3d || c == 0x3f || c == 0x40 }, false)
}

func escapeUserPassword(s: String): String {
    return escapeWithMode(s, { c => isUnreserved(c) || c == 0x21 || c == 0x24 || c == 0x26 || c == 0x27 ||
        c == 0x28 || c == 0x29 || c == 0x2a || c == 0x2b || c == 0x2c || c == 0x3b || c == 0x3d }, false)
}

func escapeHost(s: String): String {
    return escapeWithMode(s, { c => isUnreserved(c) || c == 0x21 || c == 0x24 || c == 0x26 || c == 0x27 ||
        c == 0x28 || c == 0x29 || c == 0x2a || c == 0x2b || c == 0x2c || c == 0x3b || c == 0x3d || c == 0x3a ||
        c == 0x5b || c == 0x5d || c == 0x3c || c == 0x3e || c == 0x22 }, false)
}

func escapeQueryComponent(s: String): String {
    return escapeWithMode(s, { c => isUnreserved(c) }, true)
}

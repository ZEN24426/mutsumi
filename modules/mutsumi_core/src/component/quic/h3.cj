package mutsumi_core.component.quic

// 最小 HTTP/3 客户端（Hysteria2 认证用）：
// - 客户端单向流 SETTINGS（QPACK 动态表容量 0）
// - 请求流：HEADERS（QPACK 静态表 + 字面量，不启用动态表）
// - 响应：HEADERS 解析出 :status；不解压动态表
// 未实现：动态 QPACK、服务器推送、重定向、请求体流式发送。

import std.collection.{ArrayList, HashMap}

import mutsumi_base.common.hpack.huffmanDecode

public let H3FrameData: UInt64 = 0x00
public let H3FrameHeaders: UInt64 = 0x01
public let H3FrameSettings: UInt64 = 0x04
public let H3SettingsQpackMaxTable: UInt64 = 0x01
public let H3SettingsMaxFieldSection: UInt64 = 0x06
public let H3SettingsQpackBlockedStreams: UInt64 = 0x07

class QpackStaticEntry {
    let name: String
    let value: String

    init(name: String, value: String) {
        this.name = name
        this.value = value
    }
}

let qpackStatic: Array<QpackStaticEntry> = [
    QpackStaticEntry(":authority", ""),
    QpackStaticEntry(":path", "/"),
    QpackStaticEntry("age", "0"),
    QpackStaticEntry("content-disposition", ""),
    QpackStaticEntry("content-length", "0"),
    QpackStaticEntry("cookie", ""),
    QpackStaticEntry("date", ""),
    QpackStaticEntry("etag", ""),
    QpackStaticEntry("if-modified-since", ""),
    QpackStaticEntry("if-none-match", ""),
    QpackStaticEntry("last-modified", ""),
    QpackStaticEntry("link", ""),
    QpackStaticEntry("location", ""),
    QpackStaticEntry("referer", ""),
    QpackStaticEntry("set-cookie", ""),
    QpackStaticEntry(":method", "CONNECT"),
    QpackStaticEntry(":method", "DELETE"),
    QpackStaticEntry(":method", "GET"),
    QpackStaticEntry(":method", "HEAD"),
    QpackStaticEntry(":method", "OPTIONS"),
    QpackStaticEntry(":method", "POST"),
    QpackStaticEntry(":method", "PUT"),
    QpackStaticEntry(":scheme", "http"),
    QpackStaticEntry(":scheme", "https"),
    QpackStaticEntry(":status", "103"),
    QpackStaticEntry(":status", "200"),
    QpackStaticEntry(":status", "304"),
    QpackStaticEntry(":status", "404"),
    QpackStaticEntry(":status", "503"),
    QpackStaticEntry("accept", "*/*"),
    QpackStaticEntry("accept", "application/dns-message"),
    QpackStaticEntry("accept-encoding", "gzip, deflate, br"),
    QpackStaticEntry("accept-ranges", "bytes"),
    QpackStaticEntry("access-control-allow-headers", "cache-control"),
    QpackStaticEntry("access-control-allow-headers", "content-type"),
    QpackStaticEntry("access-control-allow-origin", "*"),
    QpackStaticEntry("cache-control", "max-age=0"),
    QpackStaticEntry("cache-control", "max-age=2592000"),
    QpackStaticEntry("cache-control", "max-age=604800"),
    QpackStaticEntry("cache-control", "no-cache"),
    QpackStaticEntry("cache-control", "no-store"),
    QpackStaticEntry("cache-control", "public, max-age=31536000"),
    QpackStaticEntry("content-encoding", "br"),
    QpackStaticEntry("content-encoding", "gzip"),
    QpackStaticEntry("content-type", "application/dns-message"),
    QpackStaticEntry("content-type", "application/javascript"),
    QpackStaticEntry("content-type", "application/json"),
    QpackStaticEntry("content-type", "application/x-www-form-urlencoded"),
    QpackStaticEntry("content-type", "image/gif"),
    QpackStaticEntry("content-type", "image/jpeg"),
    QpackStaticEntry("content-type", "image/png"),
    QpackStaticEntry("content-type", "text/css"),
    QpackStaticEntry("content-type", "text/html; charset=utf-8"),
    QpackStaticEntry("content-type", "text/plain"),
    QpackStaticEntry("content-type", "text/plain;charset=utf-8"),
    QpackStaticEntry("range", "bytes=0-"),
    QpackStaticEntry("strict-transport-security", "max-age=31536000"),
    QpackStaticEntry("strict-transport-security", "max-age=31536000; includesubdomains"),
    QpackStaticEntry("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    QpackStaticEntry("vary", "accept-encoding"),
    QpackStaticEntry("vary", "origin"),
    QpackStaticEntry("x-content-type-options", "nosniff"),
    QpackStaticEntry("x-xss-protection", "1; mode=block"),
    QpackStaticEntry(":status", "100"),
    QpackStaticEntry(":status", "204"),
    QpackStaticEntry(":status", "206"),
    QpackStaticEntry(":status", "302"),
    QpackStaticEntry(":status", "400"),
    QpackStaticEntry(":status", "403"),
    QpackStaticEntry(":status", "421"),
    QpackStaticEntry(":status", "425"),
    QpackStaticEntry(":status", "500"),
    QpackStaticEntry("accept-language", ""),
    QpackStaticEntry("access-control-allow-credentials", "FALSE"),
    QpackStaticEntry("access-control-allow-credentials", "TRUE"),
    QpackStaticEntry("access-control-allow-headers", "*"),
    QpackStaticEntry("access-control-allow-methods", "get"),
    QpackStaticEntry("access-control-allow-methods", "get, post, options"),
    QpackStaticEntry("access-control-allow-methods", "options"),
    QpackStaticEntry("access-control-expose-headers", "content-length"),
    QpackStaticEntry("access-control-request-headers", "content-type"),
    QpackStaticEntry("access-control-request-method", "get"),
    QpackStaticEntry("access-control-request-method", "post"),
    QpackStaticEntry("alt-svc", "clear"),
    QpackStaticEntry("authorization", ""),
    QpackStaticEntry("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    QpackStaticEntry("early-data", "1"),
    QpackStaticEntry("expect-ct", ""),
    QpackStaticEntry("forwarded", ""),
    QpackStaticEntry("if-range", ""),
    QpackStaticEntry("origin", ""),
    QpackStaticEntry("purpose", "prefetch"),
    QpackStaticEntry("server", ""),
    QpackStaticEntry("timing-allow-origin", "*"),
    QpackStaticEntry("upgrade-insecure-requests", "1"),
    QpackStaticEntry("user-agent", ""),
    QpackStaticEntry("x-forwarded-for", ""),
    QpackStaticEntry("x-frame-options", "deny"),
    QpackStaticEntry("x-frame-options", "sameorigin")
]

func qpackNameIndex(name: String): Int64 {
    var best: Int64 = -1
    var i: Int64 = 0
    while (i < qpackStatic.size) {
        if (qpackStatic[i].name == name) {
            best = i
            break
        }
        i += 1
    }
    return best
}

func appendPrefixedInt(out: ArrayList<Byte>, base: Byte, prefixBits: Int64, value: Int64): Unit {
    let maxPrefix = (Int64(1) << prefixBits) - 1
    var v = value
    if (v < maxPrefix) {
        out.add(base | UInt8(v))
        return
    }
    out.add(base | UInt8(maxPrefix))
    v -= maxPrefix
    while (v >= 128) {
        out.add(UInt8(0x80 | (v & 0x7f)))
        v = v >> 7
    }
    out.add(UInt8(v))
}

func appendString(out: ArrayList<Byte>, value: String): Unit {
    let b = value.toArray()
    appendPrefixedInt(out, 0x00, 7, Int64(b.size))
    for (x in b) {
        out.add(x)
    }
}

func appendLiteralName(out: ArrayList<Byte>, name: String, value: String): Unit {
    let nb = name.toArray()
    appendPrefixedInt(out, 0x20, 3, Int64(nb.size))
    for (b in nb) {
        out.add(b)
    }
    appendString(out, value)
}

func appendNameRef(out: ArrayList<Byte>, index: Int64, value: String): Unit {
    appendPrefixedInt(out, 0x50, 4, index)
    appendString(out, value)
}

public class H3Header {
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        this.name = name
        this.value = value
    }
}

public func EncodeH3RequestHeaders(headers: Array<H3Header>): Array<Byte> {
    let out = ArrayList<Byte>()
    out.add(0) // Required Insert Count = 0
    out.add(0) // Delta Base = 0
    for (h in headers) {
        // 精确（name,value）静态命中 → Indexed；方法/协议名命中 → Indexed
        var exact: Int64 = -1
        var i: Int64 = 0
        while (i < qpackStatic.size) {
            if (qpackStatic[i].name == h.name && qpackStatic[i].value == h.value) {
                exact = i
                break
            }
            i += 1
        }
        if (exact >= 0) {
            // Indexed Field Line（静态表）：1 T index(6+)，索引可为多字节。
            appendPrefixedInt(out, 0xc0, 6, exact)
            continue
        }
        let ni = qpackNameIndex(h.name)
        if (ni >= 0) {
            appendNameRef(out, ni, h.value)
        } else {
            appendLiteralName(out, h.name, h.value)
        }
    }
    return out.toArray()
}

// 解码 QPACK 字段行（静态表 + 字面量；动态表拒绝）。
public func DecodeH3Headers(block: Array<Byte>): Option<Array<H3Header>> {
    let headers = ArrayList<H3Header>()
    var pos: Int64 = 0
    // Required Insert Count (8-bit) + Delta Base (7-bit sign)
    if (block.size < 2) {
        return None
    }
    let ric = Int64(block[0])
    if (ric != 0) {
        return None
    }
    pos = 2
    while (pos < block.size) {
        let b = block[pos]
        pos += 1
        if ((b & 0x80) != 0) {
            // Indexed Field Line: 1 T index(6+)
            let isStatic = (b & 0x40) != 0
            var idx = Int64(b & 0x3f)
            if (idx >= 63) {
                // 续字节
                var shift: Int64 = 0
                while (pos < block.size) {
                    let c = block[pos]
                    pos += 1
                    idx += Int64(c & 0x7f) << shift
                    if ((c & 0x80) == 0) { break }
                    shift += 7
                }
            }
            if (!isStatic || idx < 0 || idx >= qpackStatic.size) {
                return None
            }
            headers.add(H3Header(qpackStatic[idx].name, qpackStatic[idx].value))
            continue
        }
        if ((b & 0xc0) == 0x40) {
            // Literal Field Line with Name Reference: 01 N T index(4+)
            let isStatic = (b & 0x10) != 0
            var idx = Int64(b & 0x0f)
            if (idx >= 15) {
                var shift: Int64 = 0
                while (pos < block.size) {
                    let c = block[pos]
                    pos += 1
                    idx += Int64(c & 0x7f) << shift
                    if ((c & 0x80) == 0) { break }
                    shift += 7
                }
            }
            if (!isStatic || idx < 0 || idx >= qpackStatic.size) {
                return None
            }
            let vOpt = decodeH3String(block, pos)
            if (vOpt.isNone()) {
                return None
            }
            let (value, p2) = vOpt.getOrThrow()
            pos = p2
            headers.add(H3Header(qpackStatic[idx].name, value))
            continue
        }
        if ((b & 0xe0) == 0x20) {
            // Literal Field Line with Literal Name: 001 N H nameLen(3+)
            let nameHuffman = (b & 0x08) != 0
            var nlen = Int64(b & 0x07)
            if (nlen >= 7) {
                var shift: Int64 = 0
                while (pos < block.size) {
                    let c = block[pos]
                    pos += 1
                    nlen += Int64(c & 0x7f) << shift
                    if ((c & 0x80) == 0) { break }
                    shift += 7
                }
            }
            if (pos + nlen > block.size) {
                return None
            }
            var name: String
            try {
                if (nameHuffman) {
                    name = String.fromUtf8(huffmanDecode(block, pos, nlen))
                } else {
                    name = String.fromUtf8(block[pos..pos + nlen])
                }
            } catch (_: Exception) {
                return None
            }
            pos += nlen
            let vOpt = decodeH3String(block, pos)
            if (vOpt.isNone()) {
                return None
            }
            let (value, p2) = vOpt.getOrThrow()
            pos = p2
            headers.add(H3Header(name, value))
            continue
        }
        // 动态表/后基索引不支持
        return None
    }
    return Some(headers.toArray())
}

func decodeH3String(block: Array<Byte>, start: Int64): Option<(String, Int64)> {
    if (start >= block.size) {
        return None
    }
    let b = block[start]
    let huffman = (b & 0x80) != 0
    var len = Int64(b & 0x7f)
    var pos = start + 1
    if (len >= 127) {
        var shift: Int64 = 0
        while (pos < block.size) {
            let c = block[pos]
            pos += 1
            len += Int64(c & 0x7f) << shift
            if ((c & 0x80) == 0) { break }
            shift += 7
        }
    }
    if (pos + len > block.size) {
        return None
    }
    let raw = block[pos..pos + len]
    pos += len
    if (huffman) {
        try {
            return Some((String.fromUtf8(huffmanDecode(raw, 0, raw.size)), pos))
        } catch (_: Exception) {
            return None
        }
    }
    try {
        return Some((String.fromUtf8(raw), pos))
    } catch (_: Exception) {
        let hx = StringBuilder()
        for (rb in raw) { hx.append(rb.toString()); hx.append(",") }
        return None
    }
}

// 读取 H3 帧头：type + length varint。
public func readH3Frame(data: Array<Byte>, pos: Int64): Option<(UInt64, Int64, Int64)> {
    let t = ReadVarint(data, pos)
    if (t.isNone()) {
        return None
    }
    let (typ, p1) = t.getOrThrow()
    let l = ReadVarint(data, p1)
    if (l.isNone()) {
        return None
    }
    let (len, p2) = l.getOrThrow()
    if (p2 + Int64(len) > data.size) {
        return None
    }
    return Some((typ, p2, p2 + Int64(len)))
}

public func EncodeH3Frame(typ: UInt64, payload: Array<Byte>): Array<Byte> {
    let out = ArrayList<Byte>()
    AppendVarint(typ, out)
    AppendVarint(UInt64(payload.size), out)
    for (b in payload) {
        out.add(b)
    }
    return out.toArray()
}

public func H3SettingsFrame(qpackMaxTable: UInt64): Array<Byte> {
    let payload = ArrayList<Byte>()
    AppendVarint(H3SettingsQpackMaxTable, payload)
    AppendVarint(qpackMaxTable, payload)
    AppendVarint(H3SettingsQpackBlockedStreams, payload)
    AppendVarint(0, payload)
    return EncodeH3Frame(H3FrameSettings, payload.toArray())
}

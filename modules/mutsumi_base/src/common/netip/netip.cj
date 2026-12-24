package mutsumi_base.common.netip

import std.collection.ArrayList

private let hexRunes: Array<Rune> = "0123456789abcdef".toRuneArray()

public struct Addr <: Equatable<Addr> & Hashable & Comparable<Addr> & ToString {
    let hi: UInt64
    let lo: UInt64
    let z: UInt8
    let zone: String

    public init() {
        this.hi = 0
        this.lo = 0
        this.z = 0
        this.zone = ""
    }

    init(hi: UInt64, lo: UInt64, z: UInt8, zone: String) {
        this.hi = hi
        this.lo = lo
        this.z = z
        this.zone = zone
    }

    public func IsValid(): Bool {
        return z != 0
    }

    public func Is4(): Bool {
        return z == 4
    }

    public func Is4In6(): Bool {
        return z == 6 && hi == 0 && (lo >> 32) == 0xffff
    }

    public func Is6(): Bool {
        return z == 6
    }

    public func Zone(): String {
        return zone
    }

    // 零分配读取内部 128 位表示：v4 值为 RawLo() 低 32 位；v6/4in6 为 (RawHi, RawLo)。
    public func RawHi(): UInt64 {
        return hi
    }

    public func RawLo(): UInt64 {
        return lo
    }

    public func BitLen(): Int64 {
        if (z == 4) {
            return 32
        }
        if (z == 6) {
            return 128
        }
        return 0
    }

    public func IsLoopback(): Bool {
        if (Is4In6()) {
            return Unmap().IsLoopback()
        }
        if (z == 4) {
            return (lo >> 24) == 127
        }
        if (z == 6) {
            return hi == 0 && lo == 1
        }
        return false
    }

    public func IsMulticast(): Bool {
        if (Is4In6()) {
            return Unmap().IsMulticast()
        }
        if (z == 4) {
            return ((lo >> 24) & 0xf0) == 0xe0
        }
        if (z == 6) {
            return (hi >> 56) == 0xff
        }
        return false
    }

    public func IsUnspecified(): Bool {
        if (z == 4) {
            return lo == 0
        }
        if (z == 6) {
            return hi == 0 && lo == 0
        }
        return false
    }

    public func IsPrivate(): Bool {
        if (Is4In6()) {
            return Unmap().IsPrivate()
        }
        if (z == 4) {
            let b0 = (lo >> 24) & 0xff
            let b1 = (lo >> 16) & 0xff
            if (b0 == 10) {
                return true
            }
            if (b0 == 172 && (b1 & 0xf0) == 16) {
                return true
            }
            if (b0 == 192 && b1 == 168) {
                return true
            }
            return false
        }
        if (z == 6) {
            return ((hi >> 56) & 0xfe) == 0xfc
        }
        return false
    }

    public func IsLinkLocalUnicast(): Bool {
        if (Is4In6()) {
            return Unmap().IsLinkLocalUnicast()
        }
        if (z == 4) {
            return ((lo >> 24) & 0xff) == 169 && ((lo >> 16) & 0xff) == 254
        }
        if (z == 6) {
            return (hi >> 54) == 0x3fa
        }
        return false
    }

    public func IsGlobalUnicast(): Bool {
        if (!IsValid()) {
            return false
        }
        if (Is4In6()) {
            return Unmap().IsGlobalUnicast()
        }
        if (z == 4) {
            if ((lo & 0xffffffff) == 0xffffffff) {
                return false
            }
            return !IsLoopback() && !IsMulticast() && !IsUnspecified() && !IsLinkLocalUnicast()
        }
        return !IsUnspecified() && !IsLoopback() && !IsMulticast() && !IsLinkLocalUnicast()
    }

    public func Unmap(): Addr {
        if (Is4In6()) {
            return Addr(0, lo & 0xffffffff, 4, "")
        }
        return this
    }

    public func WithZone(newZone: String): Addr {
        if (z != 6) {
            return this
        }
        return Addr(hi, lo, 6, newZone)
    }

    public func As4(): Array<Byte> {
        if (z == 4 || Is4In6()) {
            let out = Array<Byte>(4, repeat: 0)
            out[0] = UInt8((lo >> 24) & 0xff)
            out[1] = UInt8((lo >> 16) & 0xff)
            out[2] = UInt8((lo >> 8) & 0xff)
            out[3] = UInt8(lo & 0xff)
            return out
        }
        throw IllegalArgumentException("As4 called on IPv6 address")
    }

    public func As16(): Array<Byte> {
        if (z == 0) {
            throw IllegalArgumentException("As16 called on invalid address")
        }
        let out = Array<Byte>(16, repeat: 0)
        if (z == 4) {
            out[10] = 0xff
            out[11] = 0xff
            out[12] = UInt8((lo >> 24) & 0xff)
            out[13] = UInt8((lo >> 16) & 0xff)
            out[14] = UInt8((lo >> 8) & 0xff)
            out[15] = UInt8(lo & 0xff)
            return out
        }
        for (i in 0..8) {
            out[i] = UInt8((hi >> UInt64((7 - i) * 8)) & 0xff)
        }
        for (i in 8..16) {
            out[i] = UInt8((lo >> UInt64((15 - i) * 8)) & 0xff)
        }
        return out
    }

    public func AsSlice(): Array<Byte> {
        if (z == 0) {
            return Array<Byte>(0, repeat: 0)
        }
        if (z == 4) {
            return As4()
        }
        return As16()
    }

    public func StringExpanded(): String {
        if (z == 0) {
            return "invalid IP"
        }
        if (z == 4) {
            return dotted4(lo)
        }
        let g = groups16()
        var s = hexPad4(g[0])
        for (i in 1..8) {
            s = s + ":" + hexPad4(g[i])
        }
        if (zone.size > 0) {
            s = s + "%" + zone
        }
        return s
    }

    public func compare(other: Addr): Ordering {
        let c = Compare(other)
        if (c < 0) {
            return Ordering.LT
        }
        if (c > 0) {
            return Ordering.GT
        }
        return Ordering.EQ
    }

    public func Compare(other: Addr): Int64 {
        let f1 = BitLen()
        let f2 = other.BitLen()
        if (f1 < f2) {
            return -1
        }
        if (f1 > f2) {
            return 1
        }
        if (f1 == 0) {
            return 0
        }
        if (hi != other.hi) {
            if (hi < other.hi) {
                return -1
            }
            return 1
        }
        if (lo != other.lo) {
            if (lo < other.lo) {
                return -1
            }
            return 1
        }
        if (zone != other.zone) {
            if (zone < other.zone) {
                return -1
            }
            return 1
        }
        return 0
    }

    public operator func <(other: Addr): Bool {
        return Compare(other) < 0
    }

    public operator func ==(other: Addr): Bool {
        return hi == other.hi && lo == other.lo && z == other.z && zone == other.zone
    }

    public operator func !=(other: Addr): Bool {
        return !(this == other)
    }

    public func hashCode(): Int64 {
        return hi.hashCode() ^ lo.hashCode() ^ Int64(z) ^ zone.hashCode()
    }

    public func ToPrefix(bits: Int64): Prefix {
        if (!IsValid() || bits < 0 || bits > BitLen()) {
            throw IllegalArgumentException("invalid prefix length ${bits}")
        }
        return PrefixFrom(this, bits)
    }

    public func Next(): Addr {
        if (z == 4) {
            let v = lo & 0xffffffff
            if (v == 0xffffffff) {
                return Addr()
            }
            return Addr(0, v + 1, 4, "")
        }
        if (z == 6) {
            if (lo != 0xffffffffffffffff) {
                return Addr(hi, lo + 1, 6, zone)
            }
            if (hi != 0xffffffffffffffff) {
                return Addr(hi + 1, 0, 6, zone)
            }
            return Addr()
        }
        return Addr()
    }

    public func Prev(): Addr {
        if (z == 4) {
            if (lo == 0) {
                return Addr()
            }
            return Addr(0, lo - 1, 4, "")
        }
        if (z == 6) {
            if (lo != 0) {
                return Addr(hi, lo - 1, 6, zone)
            }
            if (hi != 0) {
                return Addr(hi - 1, 0xffffffffffffffff, 6, zone)
            }
            return Addr()
        }
        return Addr()
    }

    private func groups16(): Array<UInt16> {
        let g = Array<UInt16>(8, repeat: 0)
        g[0] = UInt16((hi >> 48) & 0xffff)
        g[1] = UInt16((hi >> 32) & 0xffff)
        g[2] = UInt16((hi >> 16) & 0xffff)
        g[3] = UInt16(hi & 0xffff)
        g[4] = UInt16((lo >> 48) & 0xffff)
        g[5] = UInt16((lo >> 32) & 0xffff)
        g[6] = UInt16((lo >> 16) & 0xffff)
        g[7] = UInt16(lo & 0xffff)
        return g
    }

    public func toString(): String {
        if (z == 0) {
            return "invalid IP"
        }
        if (z == 4) {
            return dotted4(lo)
        }
        if (Is4In6()) {
            var s4 = "::ffff:" + dotted4(lo & 0xffffffff)
            if (zone.size > 0) {
                s4 = s4 + "%" + zone
            }
            return s4
        }
        let g = groups16()
        var bestStart = -1
        var bestLen = 0
        var i = 0
        while (i < 8) {
            if (g[i] == 0) {
                var j = i
                while (j < 8 && g[j] == 0) {
                    j += 1
                }
                if (j - i > bestLen) {
                    bestLen = j - i
                    bestStart = i
                }
                i = j
            } else {
                i += 1
            }
        }
        var s = ""
        if (bestLen < 2) {
            s = hexString(g[0])
            for (k in 1..8) {
                s = s + ":" + hexString(g[k])
            }
        } else {
            var left = ""
            for (k in 0..bestStart) {
                if (k > 0) {
                    left = left + ":"
                }
                left = left + hexString(g[k])
            }
            var right = ""
            for (k in (bestStart + bestLen)..8) {
                if (right.size > 0) {
                    right = right + ":"
                }
                right = right + hexString(g[k])
            }
            s = left + "::" + right
        }
        if (zone.size > 0) {
            s = s + "%" + zone
        }
        return s
    }
}

public func IPv4Unspecified(): Addr {
    return Addr(0, 0, 4, "")
}

public func IPv6Unspecified(): Addr {
    return Addr(0, 0, 6, "")
}

public func AddrFrom4(b: Array<Byte>): Addr {
    if (b.size != 4) {
        throw IllegalArgumentException("AddrFrom4 requires 4 bytes")
    }
    let v = (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
    return Addr(0, UInt64(v), 4, "")
}

public func AddrFrom16(b: Array<Byte>): Addr {
    if (b.size != 16) {
        throw IllegalArgumentException("AddrFrom16 requires 16 bytes")
    }
    var hi: UInt64 = 0
    var lo: UInt64 = 0
    for (i in 0..8) {
        hi = hi | (UInt64(b[i]) << UInt64((7 - i) * 8))
    }
    for (i in 8..16) {
        lo = lo | (UInt64(b[i]) << UInt64((15 - i) * 8))
    }
    return Addr(hi, lo, 6, "")
}

public func AddrFromSlice(b: Array<Byte>): Option<Addr> {
    if (b.size == 4) {
        return Some(AddrFrom4(b))
    }
    if (b.size == 16) {
        return Some(AddrFrom16(b))
    }
    return None
}

public func ParseAddr(s: String): Option<Addr> {
    try {
        return Some(parseAddrBytes(s.toArray()))
    } catch (e: Exception) {
        return None
    }
}

public func MustParseAddr(s: String): Addr {
    return parseAddrBytes(s.toArray())
}

public struct AddrPort <: Equatable<AddrPort> & Hashable & ToString {
    let ip: Addr
    let port: UInt16

    public init(ip: Addr, port: UInt16) {
        this.ip = ip
        this.port = port
    }

    public prop addr: Addr {
        get() {
            ip
        }
    }

    public func Port(): UInt16 {
        return port
    }

    public func IsValid(): Bool {
        return ip.IsValid()
    }

    public operator func ==(other: AddrPort): Bool {
        return ip == other.ip && port == other.port
    }

    public func hashCode(): Int64 {
        return ip.hashCode() ^ (Int64(port) << 16)
    }

    public func toString(): String {
        if (!ip.IsValid()) {
            return "invalid AddrPort"
        }
        if (ip.Is4()) {
            return "${ip}:${port}"
        }
        return "[${ip}]:${port}"
    }
}

public func AddrPortFrom(addr: Addr, port: UInt16): AddrPort {
    return AddrPort(addr, port)
}

public func ParseAddrPort(s: String): Option<AddrPort> {
    let bytes = s.toArray()
    if (bytes.size == 0) {
        return None
    }
    var colon = -1
    for (i in 0..bytes.size) {
        if (bytes[i] == 58) {
            colon = i
        }
    }
    if (colon == -1) {
        return None
    }
    var hostFrom = 0
    var hostTo = colon
    if (bytes[0] == 91) {
        if (colon < 2 || bytes[colon - 1] != 93) {
            return None
        }
        hostFrom = 1
        hostTo = colon - 1
    }
    let hostStr = String.fromUtf8(bytes[hostFrom..hostTo])
    let portStr = String.fromUtf8(bytes[(colon + 1)..bytes.size])
    match (ParseAddr(hostStr)) {
        case Some(a) =>
            match (parseDecStrict(portStr, 65535)) {
                case Some(p) =>
                    return Some(AddrPortFrom(a, UInt16(p)))
                case None =>
                    return None
            }
        case None =>
            return None
    }
}

public func MustParseAddrPort(s: String): AddrPort {
    match (ParseAddrPort(s)) {
        case Some(ap) =>
            return ap
        case None =>
            throw IllegalArgumentException("invalid AddrPort ${s}")
    }
}

public struct Prefix <: Equatable<Prefix> & Hashable & ToString {
    let ip: Addr
    let b: Int64

    init(ip: Addr, b: Int64) {
        this.ip = ip
        this.b = b
    }

    public prop addr: Addr {
        get() {
            ip
        }
    }

    public func Bits(): Int64 {
        return b
    }

    public func IsValid(): Bool {
        return ip.IsValid() && b >= 0 && b <= ip.BitLen()
    }

    public func IsSingleIP(): Bool {
        return IsValid() && b == ip.BitLen()
    }

    public func Masked(): Prefix {
        if (!IsValid()) {
            return Prefix(Addr(0, 0, 0, ""), 0)
        }
        let masked = masked128(ip, b)
        return PrefixFrom(Addr(masked[0], masked[1], ip.z, ip.zone), b)
    }

    public func Contains(ip2: Addr): Bool {
        if (!IsValid() || ip2.Zone().size > 0) {
            return false
        }
        if (ip.BitLen() == 0 || ip2.BitLen() == 0 || ip.BitLen() != ip2.BitLen()) {
            return false
        }
        let m1 = masked128(ip, b)
        let m2 = masked128(ip2, b)
        return m1[0] == m2[0] && m1[1] == m2[1]
    }

    public func Overlaps(o: Prefix): Bool {
        if (!IsValid() || !o.IsValid()) {
            return false
        }
        if (ip.Is4() != o.ip.Is4()) {
            return false
        }
        let minBits = if (b < o.b) { b } else { o.b }
        let m1 = masked128(ip, minBits)
        let m2 = masked128(o.ip, minBits)
        return m1[0] == m2[0] && m1[1] == m2[1]
    }

    public operator func ==(other: Prefix): Bool {
        return ip == other.ip && b == other.b
    }

    public func hashCode(): Int64 {
        return ip.hashCode() ^ b.hashCode()
    }

    public func toString(): String {
        if (!IsValid()) {
            return "invalid Prefix"
        }
        return "${ip}/${b}"
    }
}

public func PrefixFrom(addr: Addr, bits: Int64): Prefix {
    return Prefix(Addr(addr.hi, addr.lo, addr.z, ""), bits)
}

public func ParsePrefix(s: String): Option<Prefix> {
    let bytes = s.toArray()
    var slash = -1
    for (i in 0..bytes.size) {
        if (bytes[i] == 47) {
            slash = i
        }
    }
    if (slash == -1) {
        return None
    }
    let addrStr = String.fromUtf8(bytes[0..slash])
    let bitsStr = String.fromUtf8(bytes[(slash + 1)..bytes.size])
    match (ParseAddr(addrStr)) {
        case Some(a) =>
            if (a.Zone().size > 0) {
                return None
            }
            match (parseDecStrict(bitsStr, 255)) {
                case Some(b) =>
                    let bi = Int64(b)
                    if (bi > a.BitLen()) {
                        return None
                    }
                    return Some(PrefixFrom(a, bi))
                case None =>
                    return None
            }
        case None =>
            return None
    }
}

public func MustParsePrefix(s: String): Prefix {
    match (ParsePrefix(s)) {
        case Some(p) =>
            return p
        case None =>
            throw IllegalArgumentException("invalid Prefix ${s}")
    }
}

private func isDigitByte(b: Byte): Bool {
    return b >= 48 && b <= 57
}

private func isHexByte(b: Byte): Bool {
    return isDigitByte(b) || (b >= 97 && b <= 102) || (b >= 65 && b <= 70)
}

private func hexVal(b: Byte): UInt16 {
    if (b >= 48 && b <= 57) {
        return UInt16(b - 48)
    }
    if (b >= 97 && b <= 102) {
        return UInt16(b - 87)
    }
    return UInt16(b - 55)
}

private func hexString(v: UInt16): String {
    if (v == 0) {
        return "0"
    }
    var x = v
    var out = ""
    while (x > 0) {
        out = String(hexRunes[Int64(x & 0xf)]) + out
        x = x >> 4
    }
    return out
}

private func hexPad4(v: UInt16): String {
    let c0 = String(hexRunes[Int64((v >> 12) & 0xf)])
    let c1 = String(hexRunes[Int64((v >> 8) & 0xf)])
    let c2 = String(hexRunes[Int64((v >> 4) & 0xf)])
    let c3 = String(hexRunes[Int64(v & 0xf)])
    return c0 + c1 + c2 + c3
}

private func dotted4(v: UInt64): String {
    return "${(v >> 24) & 0xff}.${(v >> 16) & 0xff}.${(v >> 8) & 0xff}.${v & 0xff}"
}

private func parseDecStrict(s: String, max: UInt32): Option<UInt32> {
    let bytes = s.toArray()
    if (bytes.size == 0) {
        return None
    }
    var v: UInt32 = 0
    for (i in 0..bytes.size) {
        if (!isDigitByte(bytes[i])) {
            return None
        }
        v = v * 10 + UInt32(bytes[i] - 48)
        if (v > max) {
            return None
        }
    }
    return Some(v)
}

private func parseAddrBytes(bytes: Array<Byte>): Addr {
    var hasColon = false
    for (i in 0..bytes.size) {
        if (bytes[i] == 58) {
            hasColon = true
            break
        }
    }
    if (hasColon) {
        return parseV6Bytes(bytes)
    }
    return parseV4Bytes(bytes)
}

private func parseV4Bytes(bytes: Array<Byte>): Addr {
    let v = parseV4Range(bytes, 0, bytes.size)
    return Addr(0, UInt64(v), 4, "")
}

private func parseV4Range(bytes: Array<Byte>, from: Int64, to: Int64): UInt32 {
    if (to > from && bytes[to - 1] == 46) {
        throw IllegalArgumentException("trailing dot")
    }
    var i = from
    let parts = ArrayList<UInt32>()
    while (i < to) {
        let start = i
        var v: UInt32 = 0
        while (i < to && isDigitByte(bytes[i])) {
            v = v * 10 + UInt32(bytes[i] - 48)
            if (v > 255) {
                throw IllegalArgumentException("invalid IPv4 octet")
            }
            i += 1
        }
        let len = i - start
        if (len == 0 || len > 3) {
            throw IllegalArgumentException("invalid IPv4 octet")
        }
        if (len > 1 && bytes[start] == 48) {
            throw IllegalArgumentException("leading zero in IPv4 octet")
        }
        parts.add(v)
        if (i < to) {
            if (bytes[i] != 46) {
                throw IllegalArgumentException("invalid character in IPv4 address")
            }
            i += 1
            if (i == to) {
                throw IllegalArgumentException("trailing dot")
            }
        }
    }
    if (parts.size != 4) {
        throw IllegalArgumentException("invalid IPv4 address")
    }
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
}

private func parseV6Bytes(bytes: Array<Byte>): Addr {
    var zone = ""
    var to = bytes.size
    for (i in 0..bytes.size) {
        if (bytes[i] == 37) {
            if (i == bytes.size - 1) {
                throw IllegalArgumentException("zone must be non-empty")
            }
            zone = String.fromUtf8(bytes[(i + 1)..bytes.size])
            to = i
            break
        }
    }
    if (to == 0) {
        throw IllegalArgumentException("unable to parse IP")
    }
    var ellipsis = -1
    var last = -1
    var i = 0
    while (i < to - 1) {
        if (bytes[i] == 58 && bytes[i + 1] == 58) {
            if (ellipsis == -1) {
                ellipsis = i
            }
            last = i
        }
        i += 1
    }
    if (ellipsis != last) {
        throw IllegalArgumentException("multiple ellipses")
    }
    if (ellipsis == -1) {
        let g = parseHexGroups(bytes, 0, to, true)
        if (g.size != 8) {
            throw IllegalArgumentException("wrong number of IPv6 groups")
        }
        return addrFromGroups(g, zone)
    }
    var lg: Array<UInt16> = Array<UInt16>(0, repeat: 0)
    if (ellipsis > 0) {
        lg = parseHexGroups(bytes, 0, ellipsis, false)
    }
    var rg: Array<UInt16> = Array<UInt16>(0, repeat: 0)
    if (ellipsis + 2 < to) {
        rg = parseHexGroups(bytes, ellipsis + 2, to, true)
    }
    if (lg.size + rg.size > 7) {
        throw IllegalArgumentException("too many IPv6 groups with ellipsis")
    }
    let g = Array<UInt16>(8, repeat: 0)
    for (k in 0..lg.size) {
        g[k] = lg[k]
    }
    for (k in 0..rg.size) {
        g[8 - rg.size + k] = rg[k]
    }
    return addrFromGroups(g, zone)
}

private func parseHexGroups(bytes: Array<Byte>, from: Int64, to: Int64, allowIPv4: Bool): Array<UInt16> {
    if (to > from && bytes[to - 1] == 58) {
        throw IllegalArgumentException("trailing colon")
    }
    let groups = ArrayList<UInt16>()
    var i = from
    while (i < to) {
        let start = i
        while (i < to && isHexByte(bytes[i])) {
            i += 1
        }
        let tokenLen = i - start
        if (tokenLen == 0 || tokenLen > 4) {
            throw IllegalArgumentException("invalid IPv6 group")
        }
        if (i < to && bytes[i] == 46) {
            if (!allowIPv4) {
                throw IllegalArgumentException("unexpected IPv4 address")
            }
            let v = parseV4Range(bytes, start, to)
            groups.add(UInt16((v >> 16) & 0xffff))
            groups.add(UInt16(v & 0xffff))
            i = to
            continue
        }
        var v: UInt16 = 0
        for (k in start..i) {
            v = v * 16 + hexVal(bytes[k])
        }
        groups.add(v)
        if (i < to) {
            if (bytes[i] != 58) {
                throw IllegalArgumentException("invalid character in IPv6 address")
            }
            i += 1
            if (i == to) {
                throw IllegalArgumentException("trailing colon")
            }
        }
    }
    return groups.toArray()
}

private func addrFromGroups(g: Array<UInt16>, zone: String): Addr {
    let hi = (UInt64(g[0]) << 48) | (UInt64(g[1]) << 32) | (UInt64(g[2]) << 16) | UInt64(g[3])
    let lo = (UInt64(g[4]) << 48) | (UInt64(g[5]) << 32) | (UInt64(g[6]) << 16) | UInt64(g[7])
    return Addr(hi, lo, 6, zone)
}

private func masked128(a: Addr, bits: Int64): (UInt64, UInt64) {
    if (bits <= 0) {
        return (0, 0)
    }
    let bitLen = a.BitLen()
    if (bits >= bitLen) {
        return (a.hi, a.lo)
    }
    if (a.z == 4) {
        return (0, a.lo & (0xffffffffffffffff << UInt64(32 - bits)))
    }
    if (bits <= 64) {
        return (a.hi & (0xffffffffffffffff << UInt64(64 - bits)), 0)
    }
    return (a.hi, a.lo & (0xffffffffffffffff << UInt64(128 - bits)))
}

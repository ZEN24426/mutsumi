package mutsumi_core.component.geodata.router

// 对齐 mihomo component/geodata/router/config.pb.go + config.proto：
// Domain/CIDR/GeoIP/GeoSite/GeoIPList/GeoSiteList 消息结构与字段号。
// proto.Unmarshal 由手写 wire 解码（DecodeGeoIPList/DecodeGeoSiteList 等）等价替代
// （消息集合封闭，仅本项目 geodata loader 使用）。

import std.collection.ArrayList

// Domain_Type 枚举值（proto3，field 1 varint）。
public let Domain_Plain: Int64 = 0
public let Domain_Regex: Int64 = 1
public let Domain_Domain: Int64 = 2
public let Domain_Full: Int64 = 3

// Domain_Attribute 对齐 config.pb.go Domain_Attribute。
public class DomainAttribute {
    public var Key: String = "" // field 1
    public var BoolValue: Option<Bool> = None // field 2（oneof value）
    public var IntValue: Option<Int64> = None // field 3（oneof value）

    public init() {}

    public func GetKey(): String {
        return Key
    }
}

// Domain 对齐 config.pb.go Domain。
public class Domain {
    public var Type: Int64 = Domain_Plain // field 1
    public var Value: String = "" // field 2
    public var Attribute: Array<DomainAttribute> = Array<DomainAttribute>(0, { _ => DomainAttribute() }) // field 3

    public init() {}
}

// CIDR 对齐 config.pb.go CIDR。
public class CIDR {
    public var Ip: Array<UInt8> = Array<UInt8>(0, { _ => 0 }) // field 1 bytes
    public var Prefix: UInt32 = 0 // field 2 varint

    public init() {}
}

// GeoIP 对齐 config.pb.go GeoIP。
public class GeoIP {
    public var CountryCode: String = "" // field 1
    public var Cidr: Array<CIDR> = Array<CIDR>(0, { _ => CIDR() }) // field 2
    public var ReverseMatch: Bool = false // field 3

    public init() {}
}

// GeoIPList 对齐 config.pb.go GeoIPList。
public class GeoIPList {
    public var Entry: Array<GeoIP> = Array<GeoIP>(0, { _ => GeoIP() }) // field 1

    public init() {}
}

// GeoSite 对齐 config.pb.go GeoSite。
public class GeoSite {
    public var CountryCode: String = "" // field 1
    public var Domain: Array<Domain> = Array<Domain>(0, { _ => Domain() }) // field 2

    public init() {}
}

// GeoSiteList 对齐 config.pb.go GeoSiteList。
public class GeoSiteList {
    public var Entry: Array<GeoSite> = Array<GeoSite>(0, { _ => GeoSite() }) // field 1

    public init() {}
}

// === 手写 protobuf wire 解码（等价 proto.Unmarshal） ===

class WireReader {
    let buf: Array<UInt8>
    var pos: Int64 = 0

    init(buf: Array<UInt8>) {
        this.buf = buf
    }

    func readByte(): UInt8 {
        if (pos >= buf.size) {
            throw IllegalArgumentException("unexpected EOF")
        }
        let b = buf[pos]
        pos += 1
        return b
    }

    func readBytes(n: Int64): Array<UInt8> {
        if (n < 0 || pos + n > buf.size) {
            throw IllegalArgumentException("unexpected EOF")
        }
        let out = Array<UInt8>(n, { i => buf[pos + i] })
        pos += n
        return out
    }

    func readVarint(): UInt64 {
        var result = UInt64(0)
        var shift = 0
        while (true) {
            let b = readByte()
            if (shift == 63) {
                result = result | (UInt64(b & 0x7F) << 63)
            } else {
                result = result | (UInt64(b & 0x7F) << UInt64(shift))
            }
            if (b < 128) {
                return result
            }
            shift += 7
            if (shift >= 64) {
                throw IllegalArgumentException("invalid varint")
            }
        }
        return UInt64(0) // 不可达（while(true) 内必 return/throw）
    }

    // readKey 返回 (字段号, wire 类型)。
    func readKey(): (Int64, Int64) {
        let k = readVarint()
        return (Int64(k >> 3), Int64(k & 7))
    }

    // skipUnknown 跳过未知字段。
    func skipUnknown(wireType: Int64): Unit {
        if (wireType == 0) {
            _ = readVarint()
        } else if (wireType == 1) {
            _ = readBytes(8)
        } else if (wireType == 5) {
            _ = readBytes(4)
        } else if (wireType == 2) {
            let len = Int64(readVarint())
            _ = readBytes(len)
        } else {
            throw IllegalArgumentException("unsupported wire type ${wireType}")
        }
    }

    func readString(): String {
        let len = Int64(readVarint())
        return String.fromUtf8(readBytes(len))
    }
}

func decodeDomainAttr(r: WireReader): DomainAttribute {
    let attr = DomainAttribute()
    while (r.pos < r.buf.size) {
        let (field, wt) = r.readKey()
        if (field == 1 && wt == 2) {
            attr.Key = r.readString()
        } else if (field == 2 && wt == 0) {
            attr.BoolValue = Some(r.readVarint() != UInt64(0))
        } else if (field == 3 && wt == 0) {
            attr.IntValue = Some(Int64(r.readVarint()))
        } else {
            r.skipUnknown(wt)
        }
    }
    return attr
}

func decodeDomain(r: WireReader): Domain {
    let d = Domain()
    let attrs = ArrayList<DomainAttribute>()
    while (r.pos < r.buf.size) {
        let (field, wt) = r.readKey()
        if (field == 1 && wt == 0) {
            d.Type = Int64(r.readVarint())
        } else if (field == 2 && wt == 2) {
            d.Value = r.readString()
        } else if (field == 3 && wt == 2) {
            let len = Int64(r.readVarint())
            let sub = WireReader(r.readBytes(len))
            attrs.add(decodeDomainAttr(sub))
        } else {
            r.skipUnknown(wt)
        }
    }
    d.Attribute = attrs.toArray()
    return d
}

func decodeCidr(r: WireReader): CIDR {
    let c = CIDR()
    while (r.pos < r.buf.size) {
        let (field, wt) = r.readKey()
        if (field == 1 && wt == 2) {
            let len = Int64(r.readVarint())
            c.Ip = r.readBytes(len)
        } else if (field == 2 && wt == 0) {
            let v = r.readVarint()
            if (v > UInt64(UInt32.Max)) {
                c.Prefix = UInt32.Max
            } else {
                c.Prefix = UInt32(v)
            }
        } else {
            r.skipUnknown(wt)
        }
    }
    return c
}

func decodeGeoIP(r: WireReader): GeoIP {
    let g = GeoIP()
    let cidrs = ArrayList<CIDR>()
    while (r.pos < r.buf.size) {
        let (field, wt) = r.readKey()
        if (field == 1 && wt == 2) {
            g.CountryCode = r.readString()
        } else if (field == 2 && wt == 2) {
            let len = Int64(r.readVarint())
            let sub = WireReader(r.readBytes(len))
            cidrs.add(decodeCidr(sub))
        } else if (field == 3 && wt == 0) {
            g.ReverseMatch = r.readVarint() != UInt64(0)
        } else {
            r.skipUnknown(wt)
        }
    }
    g.Cidr = cidrs.toArray()
    return g
}

func decodeGeoSite(r: WireReader): GeoSite {
    let g = GeoSite()
    let domains = ArrayList<Domain>()
    while (r.pos < r.buf.size) {
        let (field, wt) = r.readKey()
        if (field == 1 && wt == 2) {
            g.CountryCode = r.readString()
        } else if (field == 2 && wt == 2) {
            let len = Int64(r.readVarint())
            let sub = WireReader(r.readBytes(len))
            domains.add(decodeDomain(sub))
        } else {
            r.skipUnknown(wt)
        }
    }
    g.Domain = domains.toArray()
    return g
}

// DecodeGeoIPList 等价 proto.Unmarshal(data, &GeoIPList{})。
public func DecodeGeoIPList(data: Array<UInt8>): (GeoIPList, Option<Exception>) {
    try {
        let r = WireReader(data)
        let list = GeoIPList()
        let entries = ArrayList<GeoIP>()
        while (r.pos < r.buf.size) {
            let (field, wt) = r.readKey()
            if (field == 1 && wt == 2) {
                let len = Int64(r.readVarint())
                let sub = WireReader(r.readBytes(len))
                entries.add(decodeGeoIP(sub))
            } else {
                r.skipUnknown(wt)
            }
        }
        list.Entry = entries.toArray()
        return (list, None)
    } catch (e: Exception) {
        return (GeoIPList(), Some(e))
    }
}

// DecodeGeoSiteList 等价 proto.Unmarshal(data, &GeoSiteList{})。
public func DecodeGeoSiteList(data: Array<UInt8>): (GeoSiteList, Option<Exception>) {
    try {
        let r = WireReader(data)
        let list = GeoSiteList()
        let entries = ArrayList<GeoSite>()
        while (r.pos < r.buf.size) {
            let (field, wt) = r.readKey()
            if (field == 1 && wt == 2) {
                let len = Int64(r.readVarint())
                let sub = WireReader(r.readBytes(len))
                entries.add(decodeGeoSite(sub))
            } else {
                r.skipUnknown(wt)
            }
        }
        list.Entry = entries.toArray()
        return (list, None)
    } catch (e: Exception) {
        return (GeoSiteList(), Some(e))
    }
}

// DecodeGeoIP 单条 GeoIP 解码（memconservative emitBytes 结果）。
public func DecodeGeoIP(data: Array<UInt8>): (GeoIP, Option<Exception>) {
    try {
        return (decodeGeoIP(WireReader(data)), None)
    } catch (e: Exception) {
        return (GeoIP(), Some(e))
    }
}

// DecodeGeoSite 单条 GeoSite 解码。
public func DecodeGeoSite(data: Array<UInt8>): (GeoSite, Option<Exception>) {
    try {
        return (decodeGeoSite(WireReader(data)), None)
    } catch (e: Exception) {
        return (GeoSite(), Some(e))
    }
}

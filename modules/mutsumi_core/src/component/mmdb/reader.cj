package mutsumi_core.component.mmdb

// 对齐 mihomo component/mmdb/reader.go：IPReader.LookupCode / ASNReader.LookupASN。
// 差异：Go 反射 Lookup 到 struct/string/any，这里改为 MmdbValue 导航取值；
// 解码失败与上游一致按零值处理（空 code / 空 ASN）。

import std.collection.ArrayList

import mutsumi_log.log.Warnln

// databaseType 对齐 reader.go databaseType 常量。
public enum DatabaseType {
    | TypeMaxmind
    | TypeSing
    | TypeMetaV0
}

// IPReader 对齐 reader.go IPReader。
public class IPReader {
    public let Reader: MmdbReader
    private let databaseType: DatabaseType

    public init(reader: MmdbReader, databaseType: DatabaseType) {
        this.Reader = reader
        this.databaseType = databaseType
    }

    // LookupCode 返回 IP 对应国家码列表（小写；未命中返回空）。
    public func LookupCode(ip: Array<UInt8>): Array<String> {
        match (databaseType) {
            case DatabaseType.TypeMaxmind =>
                match (Reader.Lookup(ip)) {
                    case Some(v) =>
                        let iso = getNestedString(v, "country", "iso_code")
                        if (iso == "") {
                            return Array<String>(0, repeat: "")
                        }
                        return [toLowerAscii(iso)]
                    case None =>
                        return Array<String>(0, repeat: "")
                }
            case DatabaseType.TypeSing =>
                match (Reader.Lookup(ip)) {
                    case Some(MmdbValue.Str(code)) =>
                        if (code == "") {
                            return Array<String>(0, repeat: "")
                        }
                        return [code]
                    case _ =>
                        return Array<String>(0, repeat: "")
                }
            case DatabaseType.TypeMetaV0 =>
                match (Reader.Lookup(ip)) {
                    case Some(MmdbValue.Str(code)) =>
                        return [code]
                    case Some(MmdbValue.ArrVal(arr)) =>
                        let result = ArrayList<String>()
                        for (item in arr) {
                            match (item) {
                                case MmdbValue.Str(s) => result.add(s)
                                case _ => () // 上游 item.(string) 强转；非 string 项跳过
                            }
                        }
                        return result.toArray()
                    case _ =>
                        return Array<String>(0, repeat: "")
                }
        }
    }
}

// ASNReader 对齐 reader.go ASNReader。
public class ASNReader {
    public let Reader: MmdbReader

    public init(reader: MmdbReader) {
        this.Reader = reader
    }

    // LookupASN 返回 (asn, aso)；不支持的库类型返回 ("", "")。
    public func LookupASN(ip: Array<UInt8>): (String, String) {
        match (Reader.Metadata.DatabaseType) {
            case "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" =>
                match (Reader.Lookup(ip)) {
                    case Some(v) =>
                        let num = getInt64(v, "autonomous_system_number")
                        let org = getString(v, "autonomous_system_organization")
                        return ("${num}", org)
                    case None =>
                        return ("0", "")
                }
            case "ipinfo generic_asn_free.mmdb" =>
                match (Reader.Lookup(ip)) {
                    case Some(v) =>
                        let asn = getString(v, "asn")
                        let name = getString(v, "name")
                        var asnTrimmed = asn
                        if (asnTrimmed.size >= 2) {
                            asnTrimmed = asnTrimmed[2..]
                        } else {
                            asnTrimmed = ""
                        }
                        return (asnTrimmed, name)
                    case None =>
                        return ("", "")
                }
            case _ =>
                Warnln("Unsupported ASN type: ${Reader.Metadata.DatabaseType}")
                return ("", "")
        }
    }
}

// NewIPReader 依据 Metadata.DatabaseType 构造 IPReader（对齐 mmdb.go switch）。
public func NewIPReader(reader: MmdbReader): IPReader {
    let t = match (reader.Metadata.DatabaseType) {
        case "sing-geoip" => DatabaseType.TypeSing
        case "Meta-geoip0" => DatabaseType.TypeMetaV0
        case _ => DatabaseType.TypeMaxmind
    }
    return IPReader(reader, t)
}

func getNestedString(v: MmdbValue, outer: String, inner: String): String {
    match (v) {
        case MmdbValue.MapVal(m) =>
            match (m.get(outer)) {
                case Some(MmdbValue.MapVal(innerMap)) =>
                    match (innerMap.get(inner)) {
                        case Some(MmdbValue.Str(s)) => return s
                        case _ => return ""
                    }
                case _ => return ""
            }
        case _ => return ""
    }
}

func getString(v: MmdbValue, key: String): String {
    match (v) {
        case MmdbValue.MapVal(m) =>
            match (m.get(key)) {
                case Some(MmdbValue.Str(s)) => return s
                case _ => return ""
            }
        case _ => return ""
    }
}

func getInt64(v: MmdbValue, key: String): Int64 {
    match (v) {
        case MmdbValue.MapVal(m) =>
            match (m.get(key)) {
                case Some(MmdbValue.Uint(u)) =>
                    if (u > UInt64(Int64.Max)) {
                        return Int64.Max
                    }
                    return Int64(u)
                case _ => return 0
            }
        case _ => return 0
    }
}

func toLowerAscii(s: String): String {
    let a = s.toArray()
    let out = Array<UInt8>(a.size, repeat: 0)
    var i = 0
    while (i < a.size) {
        var b = a[i]
        if (b >= 65 && b <= 90) {
            b = b + 32
        }
        out[i] = b
        i += 1
    }
    return String.fromUtf8(out)
}

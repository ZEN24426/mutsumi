// ECHConfigList 解析（对照 mihomo component/ech/echparser/echparser.go，导出自 Go crypto/tls ech.go）
package mutsumi_core.component.ech.echparser

import std.collection.ArrayList

let extensionEncryptedClientHello: UInt16 = 0xfe0d

public class ECHCipher {
    public var KDFID: UInt16 = 0
    public var AEADID: UInt16 = 0

    public init() {}
}

public class ECHExtension {
    public var Type: UInt16 = 0
    public var Data: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}
}

public class ECHConfig {
    public var raw: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public var Version: UInt16 = 0
    public var Length: UInt16 = 0

    public var ConfigID: UInt8 = 0
    public var KemID: UInt16 = 0
    public var PublicKey: Array<UInt8> = Array<UInt8>(0, repeat: 0)
    public var SymmetricCipherSuite: ArrayList<ECHCipher> = ArrayList<ECHCipher>()

    public var MaxNameLength: UInt8 = 0
    public var PublicName: Array<UInt8> = Array<UInt8>(0, repeat: 0)
    public var Extensions: ArrayList<ECHExtension> = ArrayList<ECHExtension>()

    public init() {}
}

// ErrMalformedECHConfigList 哨兵错误
public class ErrMalformedECHConfigList <: Exception {
    public init() {
        super("tls: malformed ECHConfigList")
    }
}

// EchConfigErr 字段级格式错误
public class EchConfigErr <: Exception {
    public init(field: String) {
        super(if (field == "") { "tls: malformed ECHConfig" } else { "tls: malformed ECHConfig, invalid ${field} field" })
    }
}

// 游标读取器（cryptobyte.String 等价物）
class Cursor {
    let data: Array<UInt8>
    var pos: Int64

    init(data: Array<UInt8>) {
        this.data = data
        this.pos = 0
    }

    func remaining(): Int64 {
        return data.size - pos
    }

    func readU8(): Option<UInt8> {
        if (remaining() < 1) {
            return None
        }
        pos += 1
        return Some(data[pos - 1])
    }

    func readU16(): Option<UInt16> {
        if (remaining() < 2) {
            return None
        }
        let v = (UInt16(data[pos]) << 8) | UInt16(data[pos + 1])
        pos += 2
        return Some(v)
    }

    func readBytes(n: Int64): Option<Array<UInt8>> {
        if (n < 0 || remaining() < n) {
            return None
        }
        let out = Array<UInt8>(n, repeat: 0)
        for (i in 0..n) {
            out[i] = data[pos + i]
        }
        pos += n
        return Some(out)
    }
}

// ParseECHConfig 解析单个 ECHConfig；skip=true 表示版本未知应跳过
public func ParseECHConfig(enc: Array<UInt8>): (Bool, Option<ECHConfig>, Option<Exception>) {
    let s = Cursor(enc)
    let ec = ECHConfig()
    ec.raw = enc
    match (s.readU16()) {
        case Some(v) => ec.Version = v
        case None => return (false, None, Some(EchConfigErr("version")))
    }
    match (s.readU16()) {
        case Some(v) => ec.Length = v
        case None => return (false, None, Some(EchConfigErr("length")))
    }
    if (Int64(enc.size) < Int64(ec.Length) + 4) {
        return (false, None, Some(EchConfigErr("length")))
    }
    ec.raw = Array<UInt8>(Int64(ec.Length) + 4, { i => enc[i] })
    if (ec.Version != extensionEncryptedClientHello) {
        s.pos += Int64(ec.Length)
        return (true, None, None)
    }
    match (s.readU8()) {
        case Some(v) => ec.ConfigID = v
        case None => return (false, None, Some(EchConfigErr("config_id")))
    }
    match (s.readU16()) {
        case Some(v) => ec.KemID = v
        case None => return (false, None, Some(EchConfigErr("kem_id")))
    }
    // 2 字节长度前缀的 public key
    match (s.readU16()) {
        case Some(pkLen) =>
            match (s.readBytes(Int64(pkLen))) {
                case Some(pk) => ec.PublicKey = pk
                case None => return (false, None, Some(EchConfigErr("public_key")))
            }
        case None =>
            return (false, None, Some(EchConfigErr("public_key")))
    }
    // 2 字节长度前缀的 cipher suites
    let suitesLen: Int64 = match (s.readU16()) {
        case Some(l) => Int64(l)
        case None => return (false, None, Some(EchConfigErr("cipher_suites")))
    }
    let suitesEnd = s.pos + suitesLen
    if (s.remaining() < suitesLen) {
        return (false, None, Some(EchConfigErr("cipher_suites")))
    }
    while (s.pos < suitesEnd) {
        let c = ECHCipher()
        match (s.readU16()) {
            case Some(v) => c.KDFID = v
            case None => return (false, None, Some(EchConfigErr("cipher_suites kdf_id")))
        }
        match (s.readU16()) {
            case Some(v) => c.AEADID = v
            case None => return (false, None, Some(EchConfigErr("cipher_suites aead_id")))
        }
        ec.SymmetricCipherSuite.add(c)
    }
    match (s.readU8()) {
        case Some(v) => ec.MaxNameLength = v
        case None => return (false, None, Some(EchConfigErr("maximum_name_length")))
    }
    match (s.readU8()) {
        case Some(pnLen) =>
            match (s.readBytes(Int64(pnLen))) {
                case Some(pn) => ec.PublicName = pn
                case None => return (false, None, Some(EchConfigErr("public_name")))
            }
        case None =>
            return (false, None, Some(EchConfigErr("public_name")))
    }
    // 2 字节长度前缀的 extensions
    let extsLen: Int64 = match (s.readU16()) {
        case Some(l) => Int64(l)
        case None => return (false, None, Some(EchConfigErr("extensions")))
    }
    let extsEnd = s.pos + extsLen
    if (s.remaining() < extsLen) {
        return (false, None, Some(EchConfigErr("extensions")))
    }
    while (s.pos < extsEnd) {
        let e = ECHExtension()
        match (s.readU16()) {
            case Some(v) => e.Type = v
            case None => return (false, None, Some(EchConfigErr("extensions type")))
        }
        match (s.readU16()) {
            case Some(dLen) =>
                match (s.readBytes(Int64(dLen))) {
                    case Some(d) => e.Data = d
                    case None => return (false, None, Some(EchConfigErr("extensions data")))
                }
            case None =>
                return (false, None, Some(EchConfigErr("extensions data")))
        }
        ec.Extensions.add(e)
    }
    return (false, Some(ec), None)
}

// ParseECHConfigList 解析 draft-ietf-tls-esni-18 ECHConfigList
public func ParseECHConfigList(data: Array<UInt8>): (Array<ECHConfig>, Option<Exception>) {
    let s = Cursor(data)
    let length: UInt16 = match (s.readU16()) {
        case Some(l) => l
        case None => return (Array<ECHConfig>(), Some(ErrMalformedECHConfigList()))
    }
    if (Int64(length) != Int64(data.size) - 2) {
        return (Array<ECHConfig>(), Some(ErrMalformedECHConfigList()))
    }
    let configs = ArrayList<ECHConfig>()
    while (s.remaining() > 0) {
        if (s.remaining() < 4) {
            return (Array<ECHConfig>(), Some(Exception("tls: malformed ECHConfig")))
        }
        let configLen = (UInt16(data[s.pos + 2]) << 8) | UInt16(data[s.pos + 3])
        let chunk = Array<UInt8>(s.remaining(), { i => data[s.pos + i] })
        let (skip, ec, err) = ParseECHConfig(chunk)
        if (err.isSome()) {
            return (Array<ECHConfig>(), err)
        }
        s.pos += Int64(configLen) + 4
        if (!skip) {
            configs.add(ec.getOrThrow())
        }
    }
    return (configs.toArray(), None)
}

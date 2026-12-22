package mutsumi_core.component.geodata

// 对齐 mihomo component/geodata/memconservative/{decode,cache,memc}.go：
// 仅解码目标 country/list 的 proto 字节流（emitBytes），失败时回退全量解码。
// 差异：std.fs 无 bufio+Seek 组合，统一全量读入内存后以游标扫描
// （错误语义与 Go 逐字节一致，内存换实现）。

import std.collection.{ArrayList, HashMap}
import std.fs

import mutsumi_base.common.utils.{EqualsFold, ToLower, SafeFromUtf8}
import mutsumi_contract.constant
import mutsumi_log.log.Warnln
import mutsumi_core.component.geodata.router

// ---- decode.go：类型化错误 ----

public class ErrFailedToReadBytes <: Exception {
    public init() {
        super("failed to read bytes")
    }
}

public class ErrFailedToReadExpectedLenBytes <: Exception {
    public init() {
        super("failed to read expected length of bytes")
    }
}

public class ErrInvalidGeodataFile <: Exception {
    public init() {
        super("invalid geodata file")
    }
}

public class ErrInvalidGeodataVarintLength <: Exception {
    public init() {
        super("invalid geodata varint length")
    }
}

public class ErrCodeNotFound <: Exception {
    public init() {
        super("code not found")
    }
}

// 游标：替代 bufio.Reader（EOF 语义 = readByte 返回 None）。
private class Cursor {
    let buf: Array<UInt8>
    var pos: Int64

    init(buf: Array<UInt8>) {
        this.buf = buf
        this.pos = 0
    }

    func readByte(): Option<UInt8> {
        if (pos >= buf.size) {
            return None
        }
        let b = buf[pos]
        pos += 1
        return Some(b)
    }
}

// readLength 对齐 emitBytes 内 readLength（含 varint 原始字节回传）。
// 对齐上游：循环内不设字节上限（lengthBytes 为可增长缓冲），
// 终止字节到达后按 protowire.ConsumeVarint 语义校验（>10 字节 →
// errInvalidGeodataVarintLength）；EOF → errCodeNotFound。
private func readLength(c: Cursor): (UInt64, Array<UInt8>, Option<Exception>) {
    let bytes = ArrayList<UInt8>()
    while (true) {
        match (c.readByte()) {
            case None =>
                return (0, bytes.toArray(), Some(ErrCodeNotFound()))
            case Some(b) =>
                bytes.add(b)
                if (b < 128) {
                    if (bytes.size > 10) {
                        return (0, bytes.toArray(), Some(ErrInvalidGeodataVarintLength()))
                    }
                    var n = UInt64(0)
                    var i: Int64 = 0
                    var shift = UInt64(0)
                    while (i < bytes.size) {
                        n |= UInt64(bytes[i] & 0x7F) << shift
                        shift += UInt64(7)
                        i += 1
                    }
                    return (n, bytes.toArray(), None)
                }
        }
    }
    return (UInt64(0), Array<UInt8>(0, { _ => 0 }), None) // 不可达（循环内必 return）
}

// emitBytes 对齐 emitBytes：扫描 repeated entry(1) 消息，命中 code 后重组
// 单条 GeoIP/GeoSite 消息字节（[tag=10] + codeLength varint + name + 其余字段）。
private func emitBytes(buf: Array<UInt8>, code: String): (Array<UInt8>, Option<Exception>) {
    let empty = Array<UInt8>(0, { _ => 0 })
    let c = Cursor(buf)
    while (true) {
        // entry tag
        match (c.readByte()) {
            case None =>
                return (empty, Some(ErrCodeNotFound()))
            case Some(tag) =>
                if (tag != 10) {
                    return (empty, Some(ErrInvalidGeodataFile()))
                }
        }
        // entry 消息长度
        let (length, _, e1) = readLength(c)
        if (e1.isSome()) {
            return (empty, e1)
        }
        // country_code tag
        match (c.readByte()) {
            case None =>
                return (empty, Some(ErrCodeNotFound()))
            case Some(tag2) =>
                if (tag2 != 10) {
                    return (empty, Some(ErrInvalidGeodataFile()))
                }
        }
        // code 长度与内容
        let (codeLength, codeLenVarint, e2) = readLength(c)
        if (e2.isSome()) {
            return (empty, e2)
        }
        let name: Array<UInt8>
        if (codeLength == 0) {
            name = empty
        } else {
            if (c.pos >= buf.size) {
                return (empty, Some(ErrCodeNotFound())) // io.ReadFull 0 字节 → io.EOF
            }
            if (codeLength > UInt64(buf.size - c.pos)) {
                return (empty, Some(ErrFailedToReadExpectedLenBytes()))
            }
            name = Array<UInt8>(Int64(codeLength), { i => buf[c.pos + i] })
            c.pos += Int64(codeLength)
        }
        let prefixLength = UInt64(1) + UInt64(codeLenVarint.size) + codeLength
        if (EqualsFold(SafeFromUtf8(name), code)) {
            // result = [10] + codeLength varint + name + 其余，总长 = length
            if (length < prefixLength || length > 0x7FFFFFFFFFFFFFFF) {
                // Go: make([]byte, length) / result[n:] 越界 panic；此处转错误
                return (empty, Some(ErrInvalidGeodataFile()))
            }
            let filled = Int64(prefixLength)
            let needRest = Int64(length) - filled
            if (c.pos + needRest > buf.size) {
                return (empty, Some(ErrFailedToReadExpectedLenBytes()))
            }
            let result = Array<UInt8>(Int64(length), { _ => 0 })
            result[0] = 10
            var i = 1
            for (vb in codeLenVarint) {
                result[i] = vb
                i += 1
            }
            for (nb in name) {
                result[i] = nb
                i += 1
            }
            var k = c.pos
            while (i < Int64(length)) {
                result[i] = buf[k]
                i += 1
                k += 1
            }
            c.pos = k
            return (result, None)
        }
        // 未命中：跳过该 entry 剩余字节
        if (length < prefixLength) {
            return (empty, Some(ErrFailedToReadBytes())) // Go: Seek 负偏移失败
        }
        let offset = length - prefixLength
        if (offset > 0x7FFFFFFFFFFFFFFF) {
            return (empty, Some(ErrFailedToReadBytes()))
        }
        c.pos += Int64(offset) // 超出文件长度时下一轮 readByte → EOF → errCodeNotFound
    }
    return (empty, None) // 不可达（循环内必 return）
}

// DecodeMemConservative 对齐 memconservative.Decode。
public func DecodeMemConservative(filename: String, code: String): (Array<UInt8>, Option<Exception>) {
    let buf: Array<UInt8>
    try {
        buf = fs.File.readFrom(filename)
    } catch (e: Exception) {
        return (Array<UInt8>(0, { _ => 0 }),
            Some(IllegalStateException("failed to open file: ${filename}, base error: ${e.message}")))
    }
    return emitBytes(buf, code)
}

// ---- memc.go + cache.go：loader 与缓存 ----

// MemConservativeLoader 对齐 memConservativeLoader（缓存仅本实例内有效，
// 与 Go 一致：GetGeoDataLoader 每次返回新实例）。
public class MemConservativeLoader <: LoaderImplementation {
    private let geoipCache: HashMap<String, router.GeoIP> = HashMap<String, router.GeoIP>()
    private let geositeCache: HashMap<String, router.GeoSite> = HashMap<String, router.GeoSite>()

    public init() {}

    // unmarshalGeoIP 对齐 GeoIPCache.Unmarshal。
    private func unmarshalGeoIP(filename: String, code: String): (router.GeoIP, Option<Exception>) {
        let asset = constant.Path.GetAssetLocation(filename)
        let idx = ToLower(asset + ":" + code)
        match (geoipCache.get(idx)) {
            case Some(g) =>
                return (g, None)
            case None =>
                ()
        }
        let (geoipBytes, derr) = DecodeMemConservative(asset, code)
        match (derr) {
            case None =>
                let (geoip, perr) = router.DecodeGeoIP(geoipBytes)
                if (perr.isSome()) {
                    return (geoip, perr)
                }
                geoipCache.add(idx, geoip)
                return (geoip, None)
            case Some(e) =>
                if (e is ErrCodeNotFound) {
                    return (router.GeoIP(), Some(IllegalStateException("country code ${code} not found in ${filename}")))
                }
                if (e is ErrFailedToReadBytes || e is ErrFailedToReadExpectedLenBytes ||
                    e is ErrInvalidGeodataFile || e is ErrInvalidGeodataVarintLength) {
                    Warnln("failed to decode geoip file: ${filename}, fallback to the original ReadFile method")
                    return fallbackGeoIP(asset, idx, filename, code)
                }
                return (router.GeoIP(), Some(e))
        }
    }

    private func fallbackGeoIP(asset: String, idx: String, filename: String, code: String): (router.GeoIP, Option<Exception>) {
        let geoipBytes: Array<UInt8>
        try {
            geoipBytes = fs.File.readFrom(asset)
        } catch (e: Exception) {
            return (router.GeoIP(), Some(e))
        }
        let (list, perr) = router.DecodeGeoIPList(geoipBytes)
        if (perr.isSome()) {
            return (router.GeoIP(), perr)
        }
        for (geoip in list.Entry) {
            if (EqualsFold(code, geoip.CountryCode)) {
                geoipCache.add(idx, geoip)
                return (geoip, None)
            }
        }
        return (router.GeoIP(), Some(IllegalStateException("country code ${code} not found in ${filename}")))
    }

    // unmarshalGeoSite 对齐 GeoSiteCache.Unmarshal。
    private func unmarshalGeoSite(filename: String, code: String): (router.GeoSite, Option<Exception>) {
        let asset = constant.Path.GetAssetLocation(filename)
        let idx = ToLower(asset + ":" + code)
        match (geositeCache.get(idx)) {
            case Some(g) =>
                return (g, None)
            case None =>
                ()
        }
        let (geositeBytes, derr) = DecodeMemConservative(asset, code)
        match (derr) {
            case None =>
                let (geosite, perr) = router.DecodeGeoSite(geositeBytes)
                if (perr.isSome()) {
                    return (geosite, perr)
                }
                geositeCache.add(idx, geosite)
                return (geosite, None)
            case Some(e) =>
                if (e is ErrCodeNotFound) {
                    return (router.GeoSite(), Some(IllegalStateException("list ${code} not found in ${filename}")))
                }
                if (e is ErrFailedToReadBytes || e is ErrFailedToReadExpectedLenBytes ||
                    e is ErrInvalidGeodataFile || e is ErrInvalidGeodataVarintLength) {
                    Warnln("failed to decode geosite file: ${filename}, fallback to the original ReadFile method")
                    return fallbackGeoSite(asset, idx, filename, code)
                }
                return (router.GeoSite(), Some(e))
        }
    }

    private func fallbackGeoSite(asset: String, idx: String, filename: String, code: String): (router.GeoSite, Option<Exception>) {
        let geositeBytes: Array<UInt8>
        try {
            geositeBytes = fs.File.readFrom(asset)
        } catch (e: Exception) {
            return (router.GeoSite(), Some(e))
        }
        let (list, perr) = router.DecodeGeoSiteList(geositeBytes)
        if (perr.isSome()) {
            return (router.GeoSite(), perr)
        }
        for (geosite in list.Entry) {
            if (EqualsFold(code, geosite.CountryCode)) {
                geositeCache.add(idx, geosite)
                return (geosite, None)
            }
        }
        return (router.GeoSite(), Some(IllegalStateException("list ${code} not found in ${filename}")))
    }

    public func LoadIPByPath(filename: String, country: String): (Array<router.CIDR>, Option<Exception>) {
        let (geoip, err) = unmarshalGeoIP(filename, country)
        if (err.isSome()) {
            return (geoip.Cidr,
                Some(IllegalStateException("failed to decode geodata file: ${filename}, base error: ${err.getOrThrow().message}")))
        }
        return (geoip.Cidr, None)
    }

    public func LoadIPByBytes(geoipBytes: Array<UInt8>, country: String): (Array<router.CIDR>, Option<Exception>) {
        return (Array<router.CIDR>(0, { _ => router.CIDR() }),
            Some(IllegalStateException("memConservative do not support LoadIPByBytes")))
    }

    public func LoadSiteByPath(filename: String, list: String): (Array<router.Domain>, Option<Exception>) {
        let (geosite, err) = unmarshalGeoSite(filename, list)
        if (err.isSome()) {
            return (geosite.Domain,
                Some(IllegalStateException("failed to decode geodata file: ${filename}, base error: ${err.getOrThrow().message}")))
        }
        return (geosite.Domain, None)
    }

    public func LoadSiteByBytes(geositeBytes: Array<UInt8>, list: String): (Array<router.Domain>, Option<Exception>) {
        return (Array<router.Domain>(0, { _ => router.Domain() }),
            Some(IllegalStateException("memConservative do not support LoadSiteByBytes")))
    }
}

// NewMemConservativeLoader 对齐 newMemConservativeLoader。
public func NewMemConservativeLoader(): LoaderImplementation {
    return MemConservativeLoader()
}

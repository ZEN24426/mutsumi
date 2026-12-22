package mutsumi_core.component.mmdb

// 独立实现，对齐 oschwald/maxminddb-golang v1.12.0 核心读取能力
// （FromBytes/metadata/搜索树 24-28-32/数据段解码），供 component/mmdb 使用。
// 与上游库差异（mihomo 移植约束）：
//   1. 无反射：Lookup 解码为动态 MmdbValue（mihomo 的四类消费
//      geoip2Country/string/any/GeoLite2/IPInfo 均可经导航取值覆盖）；
//   2. Lookup 未命中或库损坏/解码错误一律返回 None（对齐 mihomo 侧
//      `_ = r.Lookup(...)` 的吞错语义）；
//   3. uint128 解码为 BytesV（消费方无 big.Int 场景）；
//   4. Open/mmap 未实现，统一整文件读入后 FromBytes；
//   5. LookupNetwork/LookupOffset/Decode(uintptr)/deserializer 未移植
//      （mihomo 未使用）。

import std.collection.{ArrayList, HashMap}
import std.math.pow

// MmdbValue 为数据段解码的动态值（对齐 Go 侧 any 解码结果）。
public enum MmdbValue {
    | Str(String)
    | BytesV(Array<UInt8>)
    | Uint(UInt64)
    | Int32Val(Int32)
    | BoolVal(Bool)
    | F64Val(Float64)
    | F32Val(Float32)
    | MapVal(HashMap<String, MmdbValue>)
    | ArrVal(ArrayList<MmdbValue>)
}

// MmdbMetadata 对齐 maxminddb.Metadata（仅保留 mihomo 用到的字段语义）。
// 命名加前缀避免与 MmdbReader.Metadata 成员名遮蔽。
public class MmdbMetadata {
    public var DatabaseType: String = ""
    public var IPVersion: Int64 = 0
    public var NodeCount: Int64 = 0
    public var RecordSize: Int64 = 0
    public var BinaryFormatMajorVersion: Int64 = 0
    public var BinaryFormatMinorVersion: Int64 = 0
    public var BuildEpoch: Int64 = 0

    public init() {}
}

// 数据段类型编号（对齐 decoder.go dataType）。
private let TYPE_POINTER: Int64 = 1
private let TYPE_STRING: Int64 = 2
private let TYPE_FLOAT64: Int64 = 3
private let TYPE_BYTES: Int64 = 4
private let TYPE_UINT16: Int64 = 5
private let TYPE_UINT32: Int64 = 6
private let TYPE_MAP: Int64 = 7
private let TYPE_INT32: Int64 = 8
private let TYPE_UINT64: Int64 = 9
private let TYPE_UINT128: Int64 = 10
private let TYPE_SLICE: Int64 = 11
private let TYPE_BOOL: Int64 = 14
private let TYPE_FLOAT32: Int64 = 15

private let MAX_DATA_STRUCTURE_DEPTH: Int64 = 512
private let DATA_SECTION_SEPARATOR_SIZE: Int64 = 16

private func buildMarker(): Array<UInt8> {
    let out = ArrayList<UInt8>()
    out.add(0xAB)
    out.add(0xCD)
    out.add(0xEF)
    for (b in "MaxMind.com".toArray()) {
        out.add(b)
    }
    return out.toArray()
}

// metadataStartMarker 对齐 "\xAB\xCD\xEFMaxMind.com"。
private let MARKER: Array<UInt8> = buildMarker()

private func lastIndexOfBytes(buffer: Array<UInt8>, pattern: Array<UInt8>): Int64 {
    let n = buffer.size
    let m = pattern.size
    if (m == 0 || n < m) {
        return -1
    }
    var i = n - m
    while (i >= 0) {
        var matched = true
        var j = 0
        while (j < m) {
            if (buffer[i + j] != pattern[j]) {
                matched = false
                break
            }
            j += 1
        }
        if (matched) {
            return i
        }
        i -= 1
    }
    return -1
}

// f64FromBits 手工 IEEE754 双精度解码（Cangjie 无 frombits API）。
private func f64FromBits(bits: UInt64): Float64 {
    let s = if ((bits >> 63) == UInt64(1)) { -1.0 } else { 1.0 }
    let e = (bits >> 52) & UInt64(0x7FF)
    let frac = bits & UInt64(0xFFFFFFFFFFFFF)
    if (e == UInt64(0x7FF)) {
        let inf = 1e308 * 10.0
        if (frac == UInt64(0)) {
            return s * inf
        }
        return inf - inf // NaN
    }
    let m = Float64(frac) / 4503599627370496.0
    if (e == UInt64(0)) {
        return s * m * pow(2.0, -1022.0)
    }
    return s * (1.0 + m) * pow(2.0, Float64(e) - 1023.0)
}

// f32FromBits 手工 IEEE754 单精度解码（双精度计算后截断，非正规边界可能双舍入）。
private func f32FromBits(bits: UInt32): Float32 {
    let s = if ((bits >> 31) == UInt32(1)) { -1.0 } else { 1.0 }
    let e = (bits >> 23) & UInt32(0xFF)
    let frac = bits & UInt32(0x7FFFFF)
    if (e == UInt32(0xFF)) {
        let inf = 1e308 * 10.0
        if (frac == UInt32(0)) {
            return Float32(s * inf)
        }
        return Float32(inf - inf)
    }
    let m = Float64(frac) / 8388608.0
    if (e == UInt32(0)) {
        return Float32(s * m * pow(2.0, -126.0))
    }
    return Float32(s * (1.0 + m) * pow(2.0, Float64(e) - 127.0))
}

// MmdbDecoder 为数据段解码器（offset 一律为 buffer 绝对偏移，作用域 [lo, hi)）。
private class MmdbDecoder {
    let buf: Array<UInt8>
    let lo: Int64
    let hi: Int64

    init(buf: Array<UInt8>, lo: Int64, hi: Int64) {
        this.buf = buf
        this.lo = lo
        this.hi = hi
    }

    // decodeValue 解码 offset 处的值为动态 MmdbValue，返回 (值, 新偏移)。
    func decodeValue(offset: Int64, depth: Int64): (MmdbValue, Int64) {
        if (depth > MAX_DATA_STRUCTURE_DEPTH) {
            throw IllegalArgumentException("exceeded maximum data structure depth; database is likely corrupt")
        }
        let (typeNum, size, newOffset) = decodeCtrlData(offset)
        return decodeFromType(typeNum, size, newOffset, depth + 1)
    }

    // decodeCtrlData 对齐 decoder.go decodeCtrlData：控制字节 → (类型, 大小, 数据偏移)。
    func decodeCtrlData(offset: Int64): (Int64, Int64, Int64) {
        if (offset >= hi) {
            throw IllegalArgumentException("unexpected end of database")
        }
        let ctrlByte = buf[offset]
        var newOffset = offset + 1
        var typeNum = Int64(ctrlByte >> 5)
        if (typeNum == 0) { // _Extended
            if (newOffset >= hi) {
                throw IllegalArgumentException("unexpected end of database")
            }
            typeNum = Int64(buf[newOffset]) + 7
            newOffset += 1
        }
        let (size, off2) = sizeFromCtrlByte(ctrlByte, newOffset, typeNum)
        return (typeNum, size, off2)
    }

    // sizeFromCtrlByte 对齐 decoder.go sizeFromCtrlByte（29/30/31 扩展大小编码）。
    func sizeFromCtrlByte(ctrlByte: UInt8, offset: Int64, typeNum: Int64): (Int64, Int64) {
        var size = Int64(ctrlByte & 0x1f)
        if (typeNum == 0) {
            return (size, offset)
        }
        if (size < 29) {
            return (size, offset)
        }
        let bytesToRead = size - 28
        if (offset + bytesToRead > hi) {
            throw IllegalArgumentException("unexpected end of database")
        }
        if (size == 29) {
            return (29 + Int64(buf[offset]), offset + 1)
        }
        var v = Int64(0)
        var i = 0
        while (i < bytesToRead) {
            v = (v << 8) | Int64(buf[offset + i])
            i += 1
        }
        if (size == 30) {
            size = 285 + v
        } else {
            size = 65821 + v
        }
        return (size, offset + bytesToRead)
    }

    // decodePointer 对齐 decoder.go decodePointer。
    func decodePointer(size: Int64, offset: Int64): (Int64, Int64) {
        let pointerSize = ((size >> 3) & 0x3) + 1
        if (offset + pointerSize > hi) {
            throw IllegalArgumentException("unexpected end of database")
        }
        var prefix = Int64(0)
        if (pointerSize != 4) {
            prefix = size & 0x7
        }
        var unpacked = prefix
        var i = 0
        while (i < pointerSize) {
            unpacked = (unpacked << 8) | Int64(buf[offset + i])
            i += 1
        }
        var pointerValueOffset = Int64(0)
        if (pointerSize == 2) {
            pointerValueOffset = 2048
        } else if (pointerSize == 3) {
            pointerValueOffset = 526336
        }
        return (unpacked + pointerValueOffset, offset + pointerSize)
    }

    // decodeKey 对齐 decoder.go decodeKey（map key，仅 string/pointer-to-string）。
    func decodeKey(offset: Int64): (String, Int64) {
        let (typeNum, size, dataOffset) = decodeCtrlData(offset)
        if (typeNum == TYPE_POINTER) {
            let (pointer, ptrOffset) = decodePointer(size, dataOffset)
            let (key, _) = decodeKey(lo + pointer)
            return (key, ptrOffset)
        }
        if (typeNum != TYPE_STRING) {
            throw IllegalArgumentException("unexpected type when decoding string: ${typeNum}")
        }
        if (dataOffset + size > hi) {
            throw IllegalArgumentException("unexpected end of database")
        }
        return (stringAt(dataOffset, size), dataOffset + size)
    }

    // 注意：Cangjie match 模式不支持 let 常量标识符（会被解析为绑定模式），
    // 故此处用 if/else 链对齐 decodeFromType 的 switch。
    func decodeFromType(dtype: Int64, size: Int64, offset: Int64, depth: Int64): (MmdbValue, Int64) {
        if (dtype == TYPE_POINTER) {
            let (pointer, newOffset) = decodePointer(size, offset)
            let (v, _) = decodeValue(lo + pointer, depth)
            return (v, newOffset)
        } else if (dtype == TYPE_BOOL) {
            if (size > 1) {
                throw IllegalArgumentException("the MaxMind DB file's data section contains bad data (bool size of ${size})")
            }
            return (MmdbValue.BoolVal(size != 0), offset)
        } else if (dtype == TYPE_MAP) {
            var map = HashMap<String, MmdbValue>()
            var off = offset
            var i = 0
            while (i < size) {
                let (key, off2) = decodeKey(off)
                off = off2
                let (v, off3) = decodeValue(off, depth)
                off = off3
                map.add(key, v)
                i += 1
            }
            return (MmdbValue.MapVal(map), off)
        } else if (dtype == TYPE_SLICE) {
            let arr = ArrayList<MmdbValue>()
            var off = offset
            var i = 0
            while (i < size) {
                let (v, off2) = decodeValue(off, depth)
                off = off2
                arr.add(v)
                i += 1
            }
            return (MmdbValue.ArrVal(arr), off)
        } else if (dtype == TYPE_STRING) {
            checkRange(offset, size)
            return (MmdbValue.Str(stringAt(offset, size)), offset + size)
        } else if (dtype == TYPE_BYTES) {
            checkRange(offset, size)
            return (MmdbValue.BytesV(bytesAt(offset, size)), offset + size)
        } else if (dtype == TYPE_UINT16 || dtype == TYPE_UINT32 || dtype == TYPE_UINT64) {
            checkRange(offset, size)
            var v = UInt64(0)
            var i = 0
            while (i < size) {
                v = (v << 8) | UInt64(buf[offset + i])
                i += 1
            }
            return (MmdbValue.Uint(v), offset + size)
        } else if (dtype == TYPE_UINT128) {
            checkRange(offset, size)
            return (MmdbValue.BytesV(bytesAt(offset, size)), offset + size)
        } else if (dtype == TYPE_INT32) {
            if (size > 4) {
                throw IllegalArgumentException("the MaxMind DB file's data section contains bad data (int32 size of ${size})")
            }
            checkRange(offset, size)
            var v = Int32(0)
            var i = 0
            while (i < size) {
                v = (v << 8) | Int32(buf[offset + i])
                i += 1
            }
            return (MmdbValue.Int32Val(v), offset + size)
        } else if (dtype == TYPE_FLOAT64) {
            if (size != 8) {
                throw IllegalArgumentException("the MaxMind DB file's data section contains bad data (float 64 size of ${size})")
            }
            checkRange(offset, size)
            var bits = UInt64(0)
            var i = 0
            while (i < 8) {
                bits = (bits << 8) | UInt64(buf[offset + i])
                i += 1
            }
            return (MmdbValue.F64Val(f64FromBits(bits)), offset + size)
        } else if (dtype == TYPE_FLOAT32) {
            if (size != 4) {
                throw IllegalArgumentException("the MaxMind DB file's data section contains bad data (float 32 size of ${size})")
            }
            checkRange(offset, size)
            var bits = UInt32(0)
            var i = 0
            while (i < 4) {
                bits = (bits << 8) | UInt32(buf[offset + i])
                i += 1
            }
            return (MmdbValue.F32Val(f32FromBits(bits)), offset + size)
        }
        throw IllegalArgumentException("unknown type: ${dtype}")
    }

    func checkRange(offset: Int64, size: Int64): Unit {
        if (offset + size > hi) {
            throw IllegalArgumentException("unexpected end of database")
        }
    }

    func bytesAt(offset: Int64, size: Int64): Array<UInt8> {
        return Array<UInt8>(size, { i => buf[offset + i] })
    }

    func stringAt(offset: Int64, size: Int64): String {
        return String.fromUtf8(bytesAt(offset, size))
    }
}

// MmdbReader 对齐 maxminddb.Reader（FromBytes 构建，线程安全共享）。
public class MmdbReader {
    public let Metadata: MmdbMetadata
    private let buffer: Array<UInt8>
    private let recordSize: Int64
    private let searchTreeSize: Int64
    private var ipv4Start: Int64
    private let nodeOffsetMult: Int64
    private let decoder: MmdbDecoder

    private init(buffer: Array<UInt8>, metadata: MmdbMetadata, searchTreeSize: Int64, dataSectionEnd: Int64) {
        this.buffer = buffer
        this.Metadata = metadata
        this.recordSize = metadata.RecordSize
        this.searchTreeSize = searchTreeSize
        this.ipv4Start = 0
        this.nodeOffsetMult = metadata.RecordSize / 4
        this.decoder = MmdbDecoder(buffer, searchTreeSize + DATA_SECTION_SEPARATOR_SIZE, dataSectionEnd)
    }

    // FromBytes 对齐 maxminddb.FromBytes；非法数据库抛 IllegalArgumentException。
    public static func FromBytes(buffer: Array<UInt8>): MmdbReader {
        let markerStart = lastIndexOfBytes(buffer, MARKER)
        if (markerStart < 0) {
            throw IllegalArgumentException("error opening database: invalid MaxMind DB file")
        }
        let metaDecoder = MmdbDecoder(buffer, markerStart + MARKER.size, buffer.size)
        let (metaValue, _) = metaDecoder.decodeValue(markerStart + MARKER.size, 0)
        let metadata = metadataFromValue(metaValue)

        let searchTreeSize = metadata.NodeCount * metadata.RecordSize / 4
        let dataSectionStart = searchTreeSize + DATA_SECTION_SEPARATOR_SIZE
        if (dataSectionStart > markerStart) {
            throw IllegalArgumentException("the MaxMind DB contains invalid metadata")
        }
        if (metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32) {
            throw IllegalArgumentException("unknown record size: ${metadata.RecordSize}")
        }
        let reader = MmdbReader(buffer, metadata, searchTreeSize, markerStart)
        reader.setIPv4Start()
        return reader
    }

    private func setIPv4Start(): Unit {
        if (Metadata.IPVersion != 6) {
            return
        }
        var node = Int64(0)
        var i = Int64(0)
        while (i < 96 && node < Metadata.NodeCount) {
            node = readLeft(node * nodeOffsetMult)
            i += 1
        }
        ipv4Start = node
    }

    // Lookup 对齐 Reader.Lookup 语义（mihomo 吞错）：命中返回解码值，未命中/错误返回 None。
    public func Lookup(ip: Array<UInt8>): Option<MmdbValue> {
        try {
            let (pointer, _) = lookupPointer(ip)
            if (pointer == 0) {
                return None
            }
            return Some(resolveAndDecode(pointer))
        } catch (_) {
            return None
        }
    }

    private func resolveAndDecode(pointer: Int64): MmdbValue {
        let resolved = pointer - Metadata.NodeCount - DATA_SECTION_SEPARATOR_SIZE
        let dataLen = decoder.hi - decoder.lo
        if (resolved < 0 || resolved >= dataLen) {
            throw IllegalArgumentException("the MaxMind DB file's search tree is corrupt")
        }
        let (v, _) = decoder.decodeValue(decoder.lo + resolved, 0)
        return v
    }

    private func lookupPointer(ip: Array<UInt8>): (Int64, Int64) {
        if (ip.size == 0) {
            throw IllegalArgumentException("IP passed to Lookup cannot be nil")
        }
        var b = ip
        if (b.size == 16) {
            if (is4in6(b)) {
                let src = b
                b = Array<UInt8>(4, { i => src[i + 12] })
            } else if (Metadata.IPVersion == 4) {
                throw IllegalArgumentException("error looking up: you attempted to look up an IPv6 address in an IPv4-only database")
            }
        }
        let bitCount = b.size * 8
        var node = Int64(0)
        if (bitCount == 32) {
            node = ipv4Start
        }
        var i = Int64(0)
        while (i < bitCount && node < Metadata.NodeCount) {
            let bit = (Int64(b[i >> 3]) >> (7 - (i % 8))) & 1
            let offset = node * nodeOffsetMult
            node = if (bit == 0) { readLeft(offset) } else { readRight(offset) }
            i += 1
        }
        if (node == Metadata.NodeCount) {
            return (0, i)
        } else if (node > Metadata.NodeCount) {
            return (node, i)
        }
        throw IllegalArgumentException("invalid node in search tree")
    }

    private func is4in6(b: Array<UInt8>): Bool {
        var i = 0
        while (i < 10) {
            if (b[i] != 0) {
                return false
            }
            i += 1
        }
        return b[10] == 0xFF && b[11] == 0xFF
    }

    // 搜索树节点读取（对齐 node.go nodeReader24/28/32；offset 已乘 nodeOffsetMult）。
    private func readLeft(offset: Int64): Int64 {
        match (recordSize) {
            case 24 =>
                return (Int64(buffer[offset]) << 16) | (Int64(buffer[offset + 1]) << 8) | Int64(buffer[offset + 2])
            case 28 =>
                return ((Int64(buffer[offset + 3]) & 0xF0) << 20) | (Int64(buffer[offset]) << 16) |
                    (Int64(buffer[offset + 1]) << 8) | Int64(buffer[offset + 2])
            case 32 =>
                return (Int64(buffer[offset]) << 24) | (Int64(buffer[offset + 1]) << 16) |
                    (Int64(buffer[offset + 2]) << 8) | Int64(buffer[offset + 3])
            case _ =>
                throw IllegalArgumentException("unknown record size: ${recordSize}")
        }
    }

    private func readRight(offset: Int64): Int64 {
        match (recordSize) {
            case 24 =>
                return (Int64(buffer[offset + 3]) << 16) | (Int64(buffer[offset + 4]) << 8) | Int64(buffer[offset + 5])
            case 28 =>
                return ((Int64(buffer[offset + 3]) & 0x0F) << 24) | (Int64(buffer[offset + 4]) << 16) |
                    (Int64(buffer[offset + 5]) << 8) | Int64(buffer[offset + 6])
            case 32 =>
                return (Int64(buffer[offset + 4]) << 24) | (Int64(buffer[offset + 5]) << 16) |
                    (Int64(buffer[offset + 6]) << 8) | Int64(buffer[offset + 7])
            case _ =>
                throw IllegalArgumentException("unknown record size: ${recordSize}")
        }
    }
}

private func metadataFromValue(v: MmdbValue): MmdbMetadata {
    let m = MmdbMetadata()
    match (v) {
        case MmdbValue.MapVal(map) =>
            m.DatabaseType = metaGetString(map, "database_type")
            m.IPVersion = metaGetInt(map, "ip_version")
            m.NodeCount = metaGetInt(map, "node_count")
            m.RecordSize = metaGetInt(map, "record_size")
            m.BinaryFormatMajorVersion = metaGetInt(map, "binary_format_major_version")
            m.BinaryFormatMinorVersion = metaGetInt(map, "binary_format_minor_version")
            m.BuildEpoch = metaGetInt(map, "build_epoch")
        case _ =>
            throw IllegalArgumentException("the MaxMind DB contains invalid metadata")
    }
    return m
}

private func metaGetString(map: HashMap<String, MmdbValue>, key: String): String {
    match (map.get(key)) {
        case Some(MmdbValue.Str(s)) => return s
        case _ => return ""
    }
}

private func metaGetInt(map: HashMap<String, MmdbValue>, key: String): Int64 {
    match (map.get(key)) {
        case Some(MmdbValue.Uint(u)) =>
            if (u > UInt64(Int64.Max)) {
                return Int64.Max
            }
            return Int64(u)
        case _ => return 0
    }
}

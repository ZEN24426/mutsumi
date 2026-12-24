package mutsumi_core.rules.mrule

// .mrule 镜像头（64B）与段表项（32B）的格式与前置校验。
// 所有多字节字段均为小端；任何字段在用于指针偏移前都先通过大小/对齐/边界校验。

public let MRuleMagicBytes: Array<Byte> = [b'M', b'R', b'U', b'L']
public let MRuleFmtVersion: Int64 = 1
public let MRuleHeaderSize: Int64 = 64
public let MRuleSectionEntrySize: Int64 = 32
public let MRuleEndianLittle: Int64 = 0x01
public let MRuleEndianBig: Int64 = 0xFE
public let MRuleFlagsEmbeddedIndex: Int64 = 4

public let SecDomainSet: Int64 = 1
public let SecIp4Range: Int64 = 2
public let SecIp6Range: Int64 = 3
public let SecKeyword: Int64 = 4
public let SecStrPool: Int64 = 5
public let SecRuleIndex: Int64 = 6
public let SecKeywordAC: Int64 = 7
public let SecGeoIndex: Int64 = 8
public let SecWarnLog: Int64 = 9

public func ReadU16Le(b: Array<Byte>, off: Int64): Int64 {
    return Int64(b[off]) | (Int64(b[off + 1]) << 8)
}

public func ReadU32Le(b: Array<Byte>, off: Int64): UInt32 {
    return UInt32(b[off]) | (UInt32(b[off + 1]) << 8) | (UInt32(b[off + 2]) << 16) | (UInt32(b[off + 3]) << 24)
}

public func ReadU64Le(b: Array<Byte>, off: Int64): UInt64 {
    var u: UInt64 = 0
    var i: Int64 = 0
    while (i < 8) {
        u = u | (UInt64(b[off + i]) << UInt64(i * 8))
        i += 1
    }
    return u
}

public func ReadI64Le(b: Array<Byte>, off: Int64): Int64 {
    return Int64(ReadU64Le(b, off))
}

public func PutU16Le(p: CPointer<UInt8>, off: Int64, v: Int64): Unit {
    unsafe {
        (p + off).write(UInt8(v & 0xff))
        (p + off + 1).write(UInt8((v >> 8) & 0xff))
    }
}

public func PutU32Le(p: CPointer<UInt8>, off: Int64, v: UInt32): Unit {
    unsafe {
        (p + off).write(UInt8(v & 0xff))
        (p + off + 1).write(UInt8((v >> 8) & 0xff))
        (p + off + 2).write(UInt8((v >> 16) & 0xff))
        (p + off + 3).write(UInt8((v >> 24) & 0xff))
    }
}

public func PutU64Le(p: CPointer<UInt8>, off: Int64, v: UInt64): Unit {
    unsafe {
        var i: Int64 = 0
        while (i < 8) {
            (p + off + i).write(UInt8((v >> UInt64(i * 8)) & 0xff))
            i += 1
        }
    }
}

public func PutI64Le(p: CPointer<UInt8>, off: Int64, v: Int64): Unit {
    PutU64Le(p, off, UInt64(v))
}

private func makeCrc32cTable(): Array<UInt32> {
    let t = Array<UInt32>(256, repeat: 0)
    let poly: UInt32 = 0x82F63B78
    var i: Int64 = 0
    while (i < 256) {
        var c = UInt32(i)
        var k: Int64 = 0
        while (k < 8) {
            if ((c & 1) != 0) {
                c = (c >> 1) ^ poly
            } else {
                c = c >> 1
            }
            k += 1
        }
        t[i] = c
        i += 1
    }
    return t
}

private let Crc32cTable: Array<UInt32> = makeCrc32cTable()

public func Crc32cBytes(b: Array<Byte>, start: Int64, end: Int64): UInt32 {
    var c: UInt32 = 0xFFFFFFFF
    var i = start
    while (i < end) {
        c = Crc32cTable[Int64((c ^ UInt32(b[i])) & 0xFF)] ^ (c >> 8)
        i += 1
    }
    return c ^ 0xFFFFFFFF
}

// 全镜像 CRC32C：按规范把 header 的 crc32c 字段（偏移 40..44）视作 0。
public func Crc32cImageZeroField(p: CPointer<UInt8>, imageSize: Int64): UInt32 {
    var c: UInt32 = 0xFFFFFFFF
    unsafe {
        var i: Int64 = 0
        while (i < imageSize) {
            let b: UInt32 = if (i >= 40 && i < 44) {
                0
            } else {
                UInt32((p + i).read())
            }
            c = Crc32cTable[Int64((c ^ b) & 0xFF)] ^ (c >> 8)
            i += 1
        }
    }
    return c ^ 0xFFFFFFFF
}

public class MRuleHeader {
    public let sourceHash: UInt64
    public let sourceMtimeNs: Int64
    public let ruleCount: Int64
    public let imageSize: Int64
    public let crc32c: UInt32
    public let sectionTableOff: Int64
    public let sectionCount: Int64
    public let maxAlignLog2: Int64

    init(sourceHash: UInt64, sourceMtimeNs: Int64, ruleCount: Int64, imageSize: Int64,
        crc32c: UInt32, sectionTableOff: Int64, sectionCount: Int64, maxAlignLog2: Int64) {
        this.sourceHash = sourceHash
        this.sourceMtimeNs = sourceMtimeNs
        this.ruleCount = ruleCount
        this.imageSize = imageSize
        this.crc32c = crc32c
        this.sectionTableOff = sectionTableOff
        this.sectionCount = sectionCount
        this.maxAlignLog2 = maxAlignLog2
    }
}

// 仅校验 64B 头本身（魔数→版本→header_crc32c→端序→对齐/边界字段）；
// 通过后才允许读段表或计算映射偏移。
public func ParseMRuleHeader(hdr: Array<Byte>): Option<MRuleHeader> {
    return ParseMRuleHeaderDiag(hdr)[0]
}

// 带判据名的头校验：失败时第二项为具体拒绝原因（供日志点名，不改变 None 语义）。
public func ParseMRuleHeaderDiag(hdr: Array<Byte>): (Option<MRuleHeader>, String) {
    if (hdr.size < 64) {
        return (None, "header_short")
    }
    if (hdr[0] != b'M' || hdr[1] != b'R' || hdr[2] != b'U' || hdr[3] != b'L') {
        return (None, "magic")
    }
    let ver = ReadU16Le(hdr, 4)
    if (ver != MRuleFmtVersion) {
        return (None, "fmt_version")
    }
    let hdrCrc = ReadU32Le(hdr, 44)
    let hh = Array<Byte>(44, repeat: 0)
    var z: Int64 = 0
    while (z < 44) {
        hh[z] = hdr[z]
        z += 1
    }
    z = 40
    while (z < 44) {
        hh[z] = 0
        z += 1
    }
    if (Crc32cBytes(hh, 0, 44) != hdrCrc) {
        return (None, "header_crc32c")
    }
    let endian = Int64(hdr[6])
    if (endian != MRuleEndianLittle) {
        return (None, "endian_tag")
    }
    let flags = Int64(hdr[7])
    if ((flags & MRuleFlagsEmbeddedIndex) == 0) {
        return (None, "flags_embedded_index")
    }
    let sourceHash = ReadU64Le(hdr, 8)
    let sourceMtimeNs = ReadI64Le(hdr, 16)
    let ruleCount = ReadI64Le(hdr, 24)
    let imageSize = ReadI64Le(hdr, 32)
    let crc32c = ReadU32Le(hdr, 40)
    let sectionTableOff = ReadI64Le(hdr, 48)
    let sectionCount = ReadU16Le(hdr, 56)
    let maxAlignLog2 = ReadU16Le(hdr, 58)
    let reserved = ReadU32Le(hdr, 60)
    if (reserved != 0) {
        return (None, "reserved")
    }
    if (maxAlignLog2 != 3) {
        return (None, "max_align_log2")
    }
    if (sectionCount <= 0 || sectionCount > 32) {
        return (None, "section_count")
    }
    if (ruleCount < 0 || imageSize < MRuleHeaderSize) {
        return (None, "rule_count_or_image_size")
    }
    if ((sectionTableOff & 7) != 0 || sectionTableOff < MRuleHeaderSize || sectionTableOff > imageSize) {
        return (None, "section_table_off")
    }
    let tableBytes = sectionCount * MRuleSectionEntrySize
    if (tableBytes > imageSize - sectionTableOff) {
        return (None, "section_table_bounds")
    }
    return (Some(MRuleHeader(sourceHash, sourceMtimeNs, ruleCount, imageSize, crc32c,
        sectionTableOff, sectionCount, maxAlignLog2)), "ok")
}

public class MRuleSection {
    public let kind: Int64
    public let flags: Int64
    public let off: Int64
    public let size: Int64
    public let elemCount: Int64

    init(kind: Int64, flags: Int64, off: Int64, size: Int64, elemCount: Int64) {
        this.kind = kind
        this.flags = flags
        this.off = off
        this.size = size
        this.elemCount = elemCount
    }
}

public func ParseMRuleSections(table: Array<Byte>, count: Int64, imageSize: Int64): Option<Array<MRuleSection>> {
    return ParseMRuleSectionsDiag(table, count, imageSize)[0]
}

public func ParseMRuleSectionsDiag(table: Array<Byte>, count: Int64, imageSize: Int64): (Option<Array<MRuleSection>>, String) {
    if (count <= 0 || count > 32 || table.size < count * MRuleSectionEntrySize) {
        return (None, "section_table_short")
    }
    let out = Array<MRuleSection>(count, repeat: MRuleSection(0, 0, 0, 0, 0))
    var i: Int64 = 0
    while (i < count) {
        let base = i * MRuleSectionEntrySize
        let kind = Int64(ReadU32Le(table, base))
        let flags = Int64(ReadU32Le(table, base + 4))
        let off = ReadI64Le(table, base + 8)
        let size = ReadI64Le(table, base + 16)
        let ec = ReadI64Le(table, base + 24)
        if (kind < SecDomainSet || kind > SecWarnLog) {
            return (None, "section_kind")
        }
        if (off < MRuleHeaderSize || off > imageSize || (off & 7) != 0) {
            return (None, "section_off_align_or_bounds")
        }
        if (size < 0 || size > imageSize - off) {
            return (None, "section_size_bounds")
        }
        if (ec < 0) {
            return (None, "section_elem_count")
        }
        out[i] = MRuleSection(kind, flags, off, size, ec)
        i += 1
    }
    return (Some(out), "ok")
}

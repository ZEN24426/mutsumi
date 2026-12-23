package mutsumi_core.component.quic

// RFC 9000 §16 QUIC 可变长整数（2bit 前缀决定 1/2/4/8 字节）。

import std.collection.ArrayList

public func AppendVarint(value: UInt64, out: ArrayList<Byte>): Unit {
    if (value <= 0x3f) {
        out.add(UInt8(value))
    } else if (value <= 0x3fff) {
        out.add(UInt8(0x40 | UInt8(value >> 8)))
        out.add(UInt8(value & 0xff))
    } else if (value <= 0x3fffffff) {
        out.add(UInt8(0x80 | UInt8(value >> 24)))
        out.add(UInt8((value >> 16) & 0xff))
        out.add(UInt8((value >> 8) & 0xff))
        out.add(UInt8(value & 0xff))
    } else {
        out.add(UInt8(0xc0 | UInt8(value >> 56)))
        var shift: UInt64 = 48
        while (shift > 0) {
            out.add(UInt8((value >> shift) & 0xff))
            shift -= 8
        }
        out.add(UInt8(value & 0xff))
    }
}

public func VarintLen(value: UInt64): Int64 {
    if (value <= 0x3f) {
        return 1
    }
    if (value <= 0x3fff) {
        return 2
    }
    if (value <= 0x3fffffff) {
        return 4
    }
    return 8
}

// ReadVarint 从 buf[pos] 读取一个 varint，返回 (value, nextPos)。
public func ReadVarint(buf: Array<Byte>, pos: Int64): Option<(UInt64, Int64)> {
    if (pos < 0 || pos >= buf.size) {
        return None
    }
    let first = buf[pos]
    let len = Int64(1) << Int64(first >> 6)
    if (pos + len > buf.size) {
        return None
    }
    var value = UInt64(first & 0x3f)
    var i: Int64 = 1
    while (i < len) {
        value = (value << 8) | UInt64(buf[pos + i])
        i += 1
    }
    return Some((value, pos + len))
}

// ReadVarintInto：写入调用方复用的 out=[value,nextPos]，热路径不分配 Option/元组。
public func ReadVarintInto(buf: Array<Byte>, pos: Int64, out: Array<Int64>): Bool {
    if (pos < 0 || pos >= buf.size) {
        return false
    }
    let first = buf[pos]
    let len = Int64(1) << Int64(first >> 6)
    if (pos + len > buf.size) {
        return false
    }
    var value = UInt64(first & 0x3f)
    var i: Int64 = 1
    while (i < len) {
        value = (value << 8) | UInt64(buf[pos + i])
        i += 1
    }
    out[0] = Int64(value)
    out[1] = pos + len
    return true
}

public func EncodeVarint(value: UInt64): Array<Byte> {
    let out = ArrayList<Byte>()
    AppendVarint(value, out)
    return out.toArray()
}
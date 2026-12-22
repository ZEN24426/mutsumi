package mutsumi_base.common.crypto

/// FNV-1a 32 位（对齐 Go hash/fnv New32a 的 Sum32）。
/// vmess 认证头校验用（transport/vmess/conn.go padding 校验）。
public func fnv1a32(data: Array<Byte>): UInt32 {
    var h: UInt32 = 0x811c9dc5
    for (b in data) {
        h ^= UInt32(b)
        // FNV 素数乘法须 mod 2^32（Cangjie * 溢出抛异常，进 UInt64 域）
        h = UInt32((UInt64(h) * 16777619) & 0xffffffff)
    }
    return h
}

/// fnv1a32 的 4 字节小端输出形态（对齐 Go fnv1a.Sum32() 后 binary 小端写入场景）。
public func fnv1a32BytesLE(data: Array<Byte>): Array<Byte> {
    let v = fnv1a32(data)
    return [UInt8(v & 0xff), UInt8((v >> 8) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 24) & 0xff)]
}

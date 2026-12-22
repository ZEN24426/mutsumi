package mutsumi_base.common.crypto

// CRC-32 IEEE 802.3（反射多项式 0xEDB88320），对齐 Go hash/crc32.ChecksumIEEE。
// vmess createAuthID（transport/vmess/header.go）用。

// 惰性构建查找表（顶层 let 按声明序初始化）。
private let crc32Table: Array<UInt32> = buildCrc32Table()

private func buildCrc32Table(): Array<UInt32> {
    let table = Array<UInt32>(256, repeat: 0)
    for (i in 0..256) {
        var c = UInt32(i)
        for (_ in 0..8) {
            if ((c & 1) != 0) {
                c = 0xedb88320 ^ (c >> 1)
            } else {
                c = c >> 1
            }
        }
        table[i] = c
    }
    return table
}

/// CRC-32（IEEE），初值/终值翻转 0xffffffff，表驱动。
public func crc32IEEE(data: Array<Byte>): UInt32 {
    var crc: UInt32 = 0xffffffff
    for (b in data) {
        let idx = Int64((crc ^ UInt32(b)) & 0xff)
        crc = (crc >> 8) ^ crc32Table[idx]
    }
    return crc ^ 0xffffffff
}

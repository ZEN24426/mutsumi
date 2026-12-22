package mutsumi_base.common.utils

import mutsumi_base.common.md5.MD5

private func hexDigitValue(b: Byte): Int64 {
    if (b >= 48 && b <= 57) {
        return Int64(b - 48)
    }
    if (b >= 97 && b <= 102) {
        return Int64(b - 97) + 10
    }
    if (b >= 65 && b <= 70) {
        return Int64(b - 65) + 10
    }
    throw IllegalArgumentException("invalid hex digit")
}

public func HexEncode(data: Array<Byte>): String {
    let digits = "0123456789abcdef".toRuneArray()
    let out = Array<Rune>(data.size * 2, repeat: r'0')
    for (i in 0..data.size) {
        out[i * 2] = digits[Int64(data[i] >> 4)]
        out[i * 2 + 1] = digits[Int64(data[i] & 0xf)]
    }
    return String(out)
}

public func HexDecode(s: String): Array<Byte> {
    let raw = s.toArray()
    if (raw.size % 2 != 0) {
        throw IllegalArgumentException("odd length hex string")
    }
    let out = Array<Byte>(raw.size / 2, repeat: 0)
    for (i in 0..raw.size / 2) {
        let hi = hexDigitValue(raw[i * 2])
        let lo = hexDigitValue(raw[i * 2 + 1])
        out[i] = UInt8(hi * 16 + lo)
    }
    return out
}

public struct HashType <: ToString {
    let md5: Array<Byte>

    init(md5: Array<Byte>) {
        this.md5 = md5
    }

    public func Equal(other: HashType): Bool {
        for (i in 0..md5.size) {
            if (md5[i] != other.md5[i]) {
                return false
            }
        }
        return true
    }

    public func Bytes(): Array<Byte> {
        let out = Array<Byte>(md5.size, repeat: 0)
        for (i in 0..md5.size) {
            out[i] = md5[i]
        }
        return out
    }

    public func toString(): String {
        return HexEncode(md5)
    }

    public func Len(): Int64 {
        return md5.size
    }

    public func IsValid(): Bool {
        for (i in 0..md5.size) {
            if (md5[i] != 0) {
                return true
            }
        }
        return false
    }
}

public func MakeHash(data: Array<Byte>): HashType {
    let m = MD5()
    m.write(data)
    return HashType(m.finish())
}

public func EmptyHash(): HashType {
    return HashType(Array<Byte>(16, repeat: 0))
}

public func HashTypeFromString(text: String): HashType {
    // 对齐 Go UnmarshalText：hex.DecodedLen(len(data)) != md5.Size 则报 "invalid hash length"
    if (text.size != 32) {
        throw IllegalArgumentException("invalid hash length")
    }
    return HashType(HexDecode(text))
}

public func HashTypeFromBytes(data: Array<Byte>): HashType {
    if (data.size != 16) {
        throw IllegalArgumentException("invalid hash length")
    }
    return HashType(data)
}

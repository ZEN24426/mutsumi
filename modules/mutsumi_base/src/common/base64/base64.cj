package mutsumi_base.common.base64

public class Base64Encoding {
    private let encodeTable: Array<Byte>
    private let decodeTable: Array<Int32>
    private let padded: Bool

    public init(alphabet: String, padded: Bool) {
        this.padded = padded
        let runes = alphabet.toRuneArray()
        if (runes.size != 64) {
            throw IllegalArgumentException("base64 alphabet must have 64 characters")
        }
        this.encodeTable = Array<Byte>(64, { i => UInt8(UInt32(runes[i])) })
        this.decodeTable = Array<Int32>(256, { _ => -1 })
        for (i in 0..64) {
            this.decodeTable[Int64(UInt32(runes[i]))] = Int32(i)
        }
    }

    public func encode(data: Array<Byte>): String {
        let n = data.size
        var outLen = (n / 3) * 4
        let rem = n % 3
        if (rem == 1) {
            outLen += 2
            if (padded) {
                outLen += 2
            }
        } else if (rem == 2) {
            outLen += 3
            if (padded) {
                outLen += 1
            }
        }
        let out = Array<Byte>(outLen, repeat: 0)
        var oi = 0
        var i = 0
        while (i + 3 <= n) {
            let v = (UInt32(data[i]) << 16) | (UInt32(data[i + 1]) << 8) | UInt32(data[i + 2])
            out[oi] = encodeTable[Int64((v >> 18) & 63)]
            out[oi + 1] = encodeTable[Int64((v >> 12) & 63)]
            out[oi + 2] = encodeTable[Int64((v >> 6) & 63)]
            out[oi + 3] = encodeTable[Int64(v & 63)]
            oi += 4
            i += 3
        }
        let rem2 = n - i
        if (rem2 == 1) {
            let v = UInt32(data[i]) << 16
            out[oi] = encodeTable[Int64((v >> 18) & 63)]
            out[oi + 1] = encodeTable[Int64((v >> 12) & 63)]
            if (padded) {
                out[oi + 2] = 0x3d
                out[oi + 3] = 0x3d
            }
        } else if (rem2 == 2) {
            let v = (UInt32(data[i]) << 16) | (UInt32(data[i + 1]) << 8)
            out[oi] = encodeTable[Int64((v >> 18) & 63)]
            out[oi + 1] = encodeTable[Int64((v >> 12) & 63)]
            out[oi + 2] = encodeTable[Int64((v >> 6) & 63)]
            if (padded) {
                out[oi + 3] = 0x3d
            }
        }
        return String.fromUtf8(out)
    }

    public func decode(s: String): Array<Byte> {
        let b = s.toArray()
        let n = b.size
        if (padded && n % 4 != 0) {
            throw IllegalArgumentException("illegal base64 data")
        }
        var padCount = 0
        if (padded && n > 0 && b[n - 1] == 0x3d) {
            if (n >= 2 && b[n - 2] == 0x3d) {
                padCount = 2
            } else {
                padCount = 1
            }
        }
        let dataChars = n - padCount
        var i = 0
        while (i < dataChars) {
            if (b[i] == 0x3d) {
                throw IllegalArgumentException("illegal base64 data")
            }
            i += 1
        }
        if (dataChars % 4 == 1) {
            throw IllegalArgumentException("illegal base64 data")
        }
        var outLen = (dataChars / 4) * 3
        let rem = dataChars % 4
        if (rem == 2) {
            outLen += 1
        } else if (rem == 3) {
            outLen += 2
        }
        let out = Array<Byte>(outLen, repeat: 0)
        var oi = 0
        i = 0
        while (i + 4 <= dataChars) {
            let d0 = val6(b[i])
            let d1 = val6(b[i + 1])
            let d2 = val6(b[i + 2])
            let d3 = val6(b[i + 3])
            let v = (d0 << 18) | (d1 << 12) | (d2 << 6) | d3
            out[oi] = UInt8((v >> 16) & 0xff)
            out[oi + 1] = UInt8((v >> 8) & 0xff)
            out[oi + 2] = UInt8(v & 0xff)
            oi += 3
            i += 4
        }
        let rem2 = dataChars - i
        if (rem2 == 2) {
            let d0 = val6(b[i])
            let d1 = val6(b[i + 1])
            out[oi] = UInt8(((d0 << 18) | (d1 << 12)) >> 16)
        } else if (rem2 == 3) {
            let d0 = val6(b[i])
            let d1 = val6(b[i + 1])
            let d2 = val6(b[i + 2])
            let v = (d0 << 18) | (d1 << 12) | (d2 << 6)
            out[oi] = UInt8(v >> 16)
            out[oi + 1] = UInt8((v >> 8) & 0xff)
        }
        return out
    }

    func val6(c: Byte): UInt32 {
        let v = decodeTable[Int64(c)]
        if (v < 0) {
            throw IllegalArgumentException("illegal base64 data")
        }
        return UInt32(v)
    }
}

private let stdAlphabet: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

private let urlAlphabet: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

public let StdEncoding: Base64Encoding = Base64Encoding(stdAlphabet, true)

public let RawStdEncoding: Base64Encoding = Base64Encoding(stdAlphabet, false)

public let URLEncoding: Base64Encoding = Base64Encoding(urlAlphabet, true)

public let RawURLEncoding: Base64Encoding = Base64Encoding(urlAlphabet, false)

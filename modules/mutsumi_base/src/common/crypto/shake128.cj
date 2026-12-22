package mutsumi_base.common.crypto

// SHAKE128 XOF（Keccak-f[1600]，rate=168B，domain 0x1F）。
// 用途：vmess AEAD chunk masking（长度 ^ SHAKE128(nonce) 流，sing-vmess
// RequestOptionChunkMasking）。支持增量 squeeze（每 chunk 取 2 字节）。

func keccakRotl(x: UInt64, n: Int64): UInt64 {
    if (n == 0) {
        return x
    }
    return (x << UInt64(n)) | (x >> UInt64(64 - n))
}

let keccakRC: Array<UInt64> = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
]

let keccakROTC: Array<Int64> = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
]

let keccakPILN: Array<Int64> = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
]

func keccakF1600(a: Array<UInt64>): Unit {
    let bc = Array<UInt64>(5, repeat: 0)
    for (round in 0..24) {
        // theta
        for (i in 0..5) {
            bc[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20]
        }
        for (i in 0..5) {
            let t = bc[(i + 4) % 5] ^ keccakRotl(bc[(i + 1) % 5], 1)
            for (j0 in 0..5) {
                let j = j0 * 5
                a[j + i] = a[j + i] ^ t
            }
        }
        // rho + pi
        var t = a[1]
        for (i in 0..24) {
            let j = keccakPILN[i]
            let tmp = a[j]
            a[j] = keccakRotl(t, keccakROTC[i])
            t = tmp
        }
        // chi
        for (j0 in 0..5) {
            let j = j0 * 5
            for (i in 0..5) {
                bc[i] = a[j + i]
            }
            for (i in 0..5) {
                a[j + i] = a[j + i] ^ ((bc[(i + 1) % 5] ^ 0xFFFFFFFFFFFFFFFF) & bc[(i + 2) % 5])
            }
        }
        // iota
        a[0] = a[0] ^ keccakRC[round]
    }
}

public class Shake128 {
    private let rate: Int64 = 168
    private var lanes = Array<UInt64>(25, repeat: 0)
    private var pos: Int64 = 0
    private var squeezing: Bool = false

    public init(seed: Array<Byte>) {
        for (b in seed) {
            this.xorByte(this.pos, b)
            this.pos += 1
            if (this.pos == this.rate) {
                keccakF1600(this.lanes)
                this.pos = 0
            }
        }
    }

    private func xorByte(i: Int64, v: Byte): Unit {
        let shift = UInt64((i % 8) * 8)
        this.lanes[i / 8] = this.lanes[i / 8] ^ (UInt64(v) << shift)
    }

    private func laneByte(i: Int64): Byte {
        let shift = UInt64((i % 8) * 8)
        return UInt8((this.lanes[i / 8] >> shift) & 0xFF)
    }

    private func nextByte(): Byte {
        if (!this.squeezing) {
            this.xorByte(this.pos, 0x1F)
            this.xorByte(this.rate - 1, 0x80)
            keccakF1600(this.lanes)
            this.pos = 0
            this.squeezing = true
        }
        if (this.pos == this.rate) {
            keccakF1600(this.lanes)
            this.pos = 0
        }
        let b = this.laneByte(this.pos)
        this.pos += 1
        return b
    }

    // ReadU16：大端取两字节（sing-vmess binary.Read BigEndian 语义）。
    public func ReadU16(): UInt16 {
        let hi = UInt16(this.nextByte())
        let lo = UInt16(this.nextByte())
        return (hi << 8) | lo
    }

    public func Read(out: Array<Byte>): Unit {
        for (i in 0..out.size) {
            out[i] = this.nextByte()
        }
    }
}
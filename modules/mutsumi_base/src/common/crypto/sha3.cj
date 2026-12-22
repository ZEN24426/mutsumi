package mutsumi_base.common.crypto

// SHA3-256/SHA3-512 摘要与 SHAKE256 XOF（批 154-I，ML-KEM-768 的前置原语）。
//
// 与 shake128.cj 共用 keccakF1600，只差 rate 与填充域：
//   SHA3-256   rate=136  域 0x06  摘要 32B
//   SHA3-512   rate=72   域 0x06  摘要 64B
//   SHAKE256   rate=136  域 0x1F  任意长度挤压
// FIPS 203 里 H=SHA3-256、G=SHA3-512、J=SHAKE256、PRF=SHAKE256、XOF=SHAKE128。
// 已有的 Shake128 只做增量挤压（vmess chunk masking），这里把同样的骨架参数化。

let keccakDomainSha3: Byte = 0x06
let keccakDomainShake: Byte = 0x1F

class KeccakState {
    private let rate: Int64
    private let domain: Byte
    private var lanes = Array<UInt64>(25, repeat: 0)
    private var pos: Int64 = 0
    private var squeezed: Bool = false

    init(rate: Int64, domain: Byte) {
        this.rate = rate
        this.domain = domain
    }

    private func xorByte(i: Int64, v: Byte): Unit {
        let shift = UInt64((i % 8) * 8)
        this.lanes[i / 8] = this.lanes[i / 8] ^ (UInt64(v) << shift)
    }

    private func laneByte(i: Int64): Byte {
        let shift = UInt64((i % 8) * 8)
        return UInt8((this.lanes[i / 8] >> shift) & 0xFF)
    }

    func absorb(data: Array<Byte>): Unit {
        for (b in data) {
            this.xorByte(this.pos, b)
            this.pos += 1
            if (this.pos == this.rate) {
                keccakF1600(this.lanes)
                this.pos = 0
            }
        }
    }

    private func finalize(): Unit {
        if (this.squeezed) {
            return
        }
        this.xorByte(this.pos, this.domain)
        this.xorByte(this.rate - 1, 0x80)
        keccakF1600(this.lanes)
        this.pos = 0
        this.squeezed = true
    }

    func squeeze(out: Array<Byte>): Unit {
        this.finalize()
        for (i in 0..out.size) {
            if (this.pos == this.rate) {
                keccakF1600(this.lanes)
                this.pos = 0
            }
            out[i] = this.laneByte(this.pos)
            this.pos += 1
        }
    }

    func digest(n: Int64): Array<Byte> {
        let out = Array<Byte>(n, repeat: 0)
        this.squeeze(out)
        return out
    }
}

public func sha3_256(data: Array<Byte>): Array<Byte> {
    let k = KeccakState(136, keccakDomainSha3)
    k.absorb(data)
    return k.digest(32)
}

// 两段输入的 G/哈希拼接（避免构造临时数组）：等价于 sha3_512(a ++ b)。
public func sha3_512_2(a: Array<Byte>, b: Array<Byte>): Array<Byte> {
    let k = KeccakState(72, keccakDomainSha3)
    k.absorb(a)
    k.absorb(b)
    return k.digest(64)
}

public func sha3_512(data: Array<Byte>): Array<Byte> {
    let k = KeccakState(72, keccakDomainSha3)
    k.absorb(data)
    return k.digest(64)
}

public func sha3_256_2(a: Array<Byte>, b: Array<Byte>): Array<Byte> {
    let k = KeccakState(136, keccakDomainSha3)
    k.absorb(a)
    k.absorb(b)
    return k.digest(32)
}

/// SHAKE256 XOF：支持增量挤压（ML-KEM 的 PRF/J 都是按需取字节）。
public class Shake256 {
    private let k: KeccakState

    public init(seed: Array<Byte>) {
        k = KeccakState(136, keccakDomainShake)
        k.absorb(seed)
    }

    public init(parts: Array<Array<Byte>>) {
        k = KeccakState(136, keccakDomainShake)
        for (p in parts) {
            k.absorb(p)
        }
    }

    public func Read(out: Array<Byte>): Unit {
        k.squeeze(out)
    }

    // 取 n 个字节（每次调用继续上一次的位置）。
    public func take(n: Int64): Array<Byte> {
        let out = Array<Byte>(n, repeat: 0)
        k.squeeze(out)
        return out
    }
}

/// SHAKE128 的多段吸收版（ML-KEM 的 XOF：rho || x || y）。
/// 与 shake128.cj 的 Shake128 同一构造，只是允许分段吸收。
public class Shake128Xof {
    private let k: KeccakState

    public init(parts: Array<Array<Byte>>) {
        k = KeccakState(168, keccakDomainShake)
        for (p in parts) {
            k.absorb(p)
        }
    }

    public func Read(out: Array<Byte>): Unit {
        k.squeeze(out)
    }
}

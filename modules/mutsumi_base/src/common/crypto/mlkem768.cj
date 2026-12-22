package mutsumi_base.common.crypto

// ML-KEM-768（FIPS 203）纯仓颉实现（批 154-I）。
//
// 动机：uTLS/Go 的客户端在所有 Auto 指纹（chrome/safari/firefox/randomized/…）
// 里都会为 X25519MLKEM768(0x11ec) 生成一条 **1216 字节**的 key_share
// （= encapsulationKey 1184 || x25519 公钥 32）。此前本实现只能剥掉该条目，
// 导致发出的 ClientHello 比上游短约 1220 字节；且服务端若回 0x11ec 只能失败。
// 随机填充的 1216 字节过不了 Go 侧 ByteDecode₁₂ 的模数检查（256 个 12-bit
// 系数全部 < q 的概率约 e^-48），必须是真的 ML-KEM 密钥。
//
// 逐算法对照 Go 参考实现（crypto/internal/fips140/mlkem/{mlkem768,field}.go，
// 该文件本身按 FIPS 203 算法编号注释）：
//   Algorithm 5/6  ByteEncode/ByteDecode₁₂  -> mlkemEncode12 / mlkemDecode12
//   Definition 4.7/4.8 Compress/Decompress  -> mlkemCompress / mlkemDecompress
//   Algorithm 7    GenerateA                -> mlkemSampleNtt（A[i*k+j]=XOF(rho,j,i)）
//   Algorithm 8    SamplePolyCBD            -> mlkemSampleCbd
//   Algorithm 9/10 NTT / NTT⁻¹              -> mlkemNtt / mlkemInvNtt
//   Algorithm 11   MultiplyNTTs             -> mlkemNttMul
//   Algorithm 13   K-PKE.KeyGen             -> Mlkem768.generateKey
//   Algorithm 14   K-PKE.Encrypt            -> pkeEncrypt
//   Algorithm 15   K-PKE.Decrypt            -> pkeDecrypt
//   Algorithm 16/17/18 ML-KEM.KeyGen/Encaps/Decaps -> generateKey/encapsulate/decapsulate
// 域内算术照搬 Go 的 Barrett 常数（multiplier=5039=⌈2²⁴/q⌉、shift=24、
// 128⁻¹ mod q=3303）与 zetas/gammas 表（由 Go 源机器提取，见 HANDOVER 生成纪律），
// 因此与 Go 逐位一致，而不只是统计一致。

// ---- 参数（ML-KEM-768：n=256, q=3329, k=3） ----

const mlkemN: Int64 = 256
const mlkemQ: Int64 = 3329
const mlkemK: Int64 = 3

/// 对外尺寸：ek=3*384+32=1184，ct=3*320+128=1088，共享密钥 32。
public const MLKEM768_SHARED_KEY_SIZE: Int64 = 32
public const MLKEM768_SEED_SIZE: Int64 = 64
public const MLKEM768_EK_SIZE: Int64 = 1184
public const MLKEM768_CT_SIZE: Int64 = 1088
/// TLS key_share 里 0x11ec 条目的长度（X25519MLKEM768：ek || x25519）。
public const MLKEM768_HYBRID_SHARE_SIZE: Int64 = 1216
/// 服务端回包里的条目长度（ciphertext || x25519）。
public const MLKEM768_HYBRID_REPLY_SIZE: Int64 = 1120

// ---- FIPS 203 Appendix A 预计算表（由 Go field.go 机器提取，勿手改） ----

let mlkemGammas: Array<Int64> = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680,
    1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096,
    756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540,
    1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941,
    733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109,
    375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572,
    2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303,
    1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
    2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
]
let mlkemZetas: Array<Int64> = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848,
    1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333,
    1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055,
    650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100,
    1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687,
    939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645,
    1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886,
    1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
]

// ---- 域算术（元素恒为 [0, q) 的 Int64） ----

/// fieldReduceOnce：输入 a < 2q，按 Go 的 uint16 回绕写法等价实现。
func mlkemReduceOnce(a: Int64): Int64 {
    var x = (a - mlkemQ) & 0xFFFF
    if (((x >> 15) & 1) == 1) {
        x += mlkemQ
    }
    x & 0xFFFF
}

func mlkemFAdd(a: Int64, b: Int64): Int64 {
    mlkemReduceOnce(a + b)
}

func mlkemFSub(a: Int64, b: Int64): Int64 {
    mlkemReduceOnce(a + mlkemQ - b)
}

/// fieldReduce：a < 2q² 的 Barrett 归约（与 Go 同用 5039/24）。
func mlkemFReduce(a: Int64): Int64 {
    let quo = (a * 5039) >> 24
    mlkemReduceOnce((a - quo * mlkemQ) & 0xFFFF)
}

func mlkemFMul(a: Int64, b: Int64): Int64 {
    mlkemFReduce(a * b)
}

/// fieldMulSub：a * (b - c)，减法与乘法融合（省一次归约）。
func mlkemFMulSub(a: Int64, b: Int64, c: Int64): Int64 {
    mlkemFReduce(a * (b + mlkemQ - c))
}

/// fieldAddMul：a*b + c*d。
func mlkemFAddMul(a: Int64, b: Int64, c: Int64, d: Int64): Int64 {
    mlkemFReduce(a * b + c * d)
}

/// Compress（FIPS 203 Definition 4.7）：四舍五入取整，0.5 向上。
func mlkemCompress(x: Int64, d: Int64): Int64 {
    let dividend = x << d
    var quo = (dividend * 5039) >> 24
    let rem = dividend - quo * mlkemQ
    if (rem > mlkemQ / 2) {
        quo += 1
    }
    if (rem > mlkemQ + mlkemQ / 2) {
        quo += 1
    }
    quo & ((1 << d) - 1)
}

/// Decompress（FIPS 203 Definition 4.8）。
func mlkemDecompress(y: Int64, d: Int64): Int64 {
    let dividend = y * mlkemQ
    (dividend >> d) + ((dividend >> (d - 1)) & 1)
}

// ---- 多项式工具 ----

func mlkemNewPoly(): Array<Int64> {
    Array<Int64>(mlkemN, repeat: 0)
}

func mlkemCopyPoly(p: Array<Int64>): Array<Int64> {
    let o = mlkemNewPoly()
    for (i in 0..mlkemN) {
        o[i] = p[i]
    }
    o
}

/// a[i] += b[i]
func mlkemAddInto(a: Array<Int64>, b: Array<Int64>): Unit {
    for (i in 0..mlkemN) {
        a[i] = mlkemFAdd(a[i], b[i])
    }
}

/// a[i] -= b[i]
func mlkemSubInto(a: Array<Int64>, b: Array<Int64>): Unit {
    for (i in 0..mlkemN) {
        a[i] = mlkemFSub(a[i], b[i])
    }
}

func mlkemSlice(b: Array<Byte>, from: Int64, to: Int64): Array<Byte> {
    Array<Byte>(to - from, { i => b[from + i] })
}

// ---- ByteEncode/ByteDecode（Algorithm 5/6） ----

/// ByteEncode₁₂：128 对系数打包成 384 字节（little-endian 拼 24 位）。
func mlkemEncode12(f: Array<Int64>, out: Array<Byte>, off: Int64): Unit {
    for (i in 0..128) {
        let x = f[2 * i] | (f[2 * i + 1] << 12)
        out[off + 3 * i] = UInt8(x & 0xff)
        out[off + 3 * i + 1] = UInt8((x >> 8) & 0xff)
        out[off + 3 * i + 2] = UInt8((x >> 16) & 0xff)
    }
}

/// ByteDecode₁₂ + 模数检查（>q 的系数让整把 ek 作废，对应 Go parseEK 的报错）。
func mlkemDecode12(b: Array<Byte>, off: Int64): Option<Array<Int64>> {
    let f = mlkemNewPoly()
    for (i in 0..128) {
        let d = Int64(b[off + 3 * i]) | (Int64(b[off + 3 * i + 1]) << 8) |
          (Int64(b[off + 3 * i + 2]) << 16)
        let c0 = d & 0xFFF
        let c1 = d >> 12
        if (c0 >= mlkemQ || c1 >= mlkemQ) {
            return None
        }
        f[2 * i] = c0
        f[2 * i + 1] = c1
    }
    Some(f)
}

/// Compress₁ ∘ ByteEncode₁：256 个系数 → 32 字节（消息 μ 的编码）。
func mlkemEncodeMsg1(f: Array<Int64>, out: Array<Byte>, off: Int64): Unit {
    for (i in 0..32) {
        out[off + i] = 0
    }
    for (i in 0..mlkemN) {
        let bit = mlkemCompress(f[i], 1) << (i % 8)
        out[off + i / 8] = UInt8(Int64(out[off + i / 8]) | bit)
    }
}

/// ByteDecode₁ ∘ Decompress₁：1 → ⌈q/2⌋。
func mlkemDecodeMsg1(b: Array<Byte>, off: Int64): Array<Int64> {
    let f = mlkemNewPoly()
    let halfQ = (mlkemQ + 1) / 2
    for (i in 0..mlkemN) {
        let bit = (Int64(b[off + i / 8]) >> (i % 8)) & 1
        f[i] = bit * halfQ
    }
    f
}

/// Compress₁₀ ∘ ByteEncode₁₀：每 4 系数 5 字节 → 320 字节。
func mlkemEncode10(f: Array<Int64>, out: Array<Byte>, off: Int64): Unit {
    for (i in 0..64) {
        var x: Int64 = 0
        for (c in 0..4) {
            x |= mlkemCompress(f[4 * i + c], 10) << (10 * c)
        }
        for (b in 0..5) {
            out[off + 5 * i + b] = UInt8((x >> (8 * b)) & 0xff)
        }
    }
}

/// ByteDecode₁₀ ∘ Decompress₁₀。
func mlkemDecode10(b: Array<Byte>, off: Int64): Array<Int64> {
    let f = mlkemNewPoly()
    for (i in 0..64) {
        var x: Int64 = 0
        for (k in 0..5) {
            x |= Int64(b[off + 5 * i + k]) << (8 * k)
        }
        for (c in 0..4) {
            f[4 * i + c] = mlkemDecompress((x >> (10 * c)) & 0x3FF, 10)
        }
    }
    f
}

/// Compress₄ ∘ ByteEncode₄：每 2 系数 1 字节 → 128 字节。
func mlkemEncode4(f: Array<Int64>, out: Array<Byte>, off: Int64): Unit {
    for (i in 0..128) {
        out[off + i] = UInt8(mlkemCompress(f[2 * i], 4) |
          (mlkemCompress(f[2 * i + 1], 4) << 4))
    }
}

/// ByteDecode₄ ∘ Decompress₄。
func mlkemDecode4(b: Array<Byte>, off: Int64): Array<Int64> {
    let f = mlkemNewPoly()
    for (i in 0..128) {
        f[2 * i] = mlkemDecompress(Int64(b[off + i]) & 0x0F, 4)
        f[2 * i + 1] = mlkemDecompress(Int64(b[off + i]) >> 4, 4)
    }
    f
}

// ---- NTT（Algorithm 9/10）与 base-case 乘法（Algorithm 11） ----

/// NTT：原地。调用方传入自己拥有的数组（Go 里是值拷贝，这里显式约束）。
func mlkemNtt(f: Array<Int64>): Unit {
    var kk = 1
    var ln = 128
    while (ln >= 2) {
        var start = 0
        while (start < 256) {
            let zeta = mlkemZetas[kk]
            kk += 1
            for (j in 0..ln) {
                let lo = start + j
                let hi = start + ln + j
                let a = f[lo]
                let t = mlkemFMul(zeta, f[hi])
                f[hi] = mlkemFSub(a, t)
                f[lo] = mlkemFAdd(a, t)
            }
            start += 2 * ln
        }
        ln /= 2
    }
}

/// NTT⁻¹：原地，末尾乘 128⁻¹ mod q（=3303）。
func mlkemInvNtt(f: Array<Int64>): Unit {
    var kk = 127
    var ln = 2
    while (ln <= 128) {
        var start = 0
        while (start < 256) {
            let zeta = mlkemZetas[kk]
            kk -= 1
            for (j in 0..ln) {
                let lo = start + j
                let hi = start + ln + j
                let t = f[lo]
                f[lo] = mlkemFAdd(t, f[hi])
                f[hi] = mlkemFMulSub(zeta, f[hi], t)
            }
            start += 2 * ln
        }
        ln *= 2
    }
    for (i in 0..mlkemN) {
        f[i] = mlkemFMul(f[i], 3303)
    }
}

/// MultiplyNTTs：逐项 base-case 乘法，系数对 (2i, 2i+1) 共享 gammas[i]。
func mlkemNttMul(f: Array<Int64>, g: Array<Int64>): Array<Int64> {
    let h = mlkemNewPoly()
    for (i in 0..128) {
        let a0 = f[2 * i]
        let a1 = f[2 * i + 1]
        let b0 = g[2 * i]
        let b1 = g[2 * i + 1]
        h[2 * i] = mlkemFAddMul(a0, b0, mlkemFMul(a1, b1), mlkemGammas[i])
        h[2 * i + 1] = mlkemFAddMul(a0, b1, a1, b0)
    }
    h
}

// ---- 采样 ----

/// SampleNTT（Algorithm 7 的内层）：从 SHAKE128(rho || x || y) 取 12-bit 值，
/// 拒绝 >= q。Go 每次读 3 字节得到 d1/d2 两个候选，这里保持同样的读取步长，
/// 因此消费字节数与 Go 完全一致（off 只会取 0,3,…,21，越界不可能）。
func mlkemSampleNtt(rho: Array<Byte>, x: Int64, y: Int64): Array<Int64> {
    let b = Shake128Xof([rho, [UInt8(x & 0xff), UInt8(y & 0xff)]])
    let a = mlkemNewPoly()
    let buf = Array<Byte>(24, repeat: 0)
    var j = 0
    var off = 24
    while (true) {
        if (off >= 24) {
            b.Read(buf)
            off = 0
        }
        let d1 = (Int64(buf[off]) | (Int64(buf[off + 1]) << 8)) & 0xFFF
        let d2 = (Int64(buf[off + 1]) | (Int64(buf[off + 2]) << 8)) >> 4
        off += 3
        if (d1 < mlkemQ) {
            a[j] = d1
            j += 1
        }
        if (j >= mlkemN) {
            break
        }
        if (d2 < mlkemQ) {
            a[j] = d2
            j += 1
        }
        if (j >= mlkemN) {
            break
        }
    }
    a
}

/// SamplePolyCBD（Algorithm 8，η=2）：PRF=SHAKE256(seed||n)，每系数 4 bit，
/// 低 2 bit 之和减高 2 bit 之和（f[i] 用 bit0..3，f[i+1] 用 bit4..7）。
func mlkemSampleCbd(seed: Array<Byte>, n: Int64): Array<Int64> {
    let prf = Shake256([seed, [UInt8(n & 0xff)]])
    let b = Array<Byte>(128, repeat: 0)
    prf.Read(b)
    let f = mlkemNewPoly()
    for (i in 0..128) {
        let v = Int64(b[i])
        let b0 = v & 1
        let b1 = (v >> 1) & 1
        let b2 = (v >> 2) & 1
        let b3 = (v >> 3) & 1
        let b4 = (v >> 4) & 1
        let b5 = (v >> 5) & 1
        let b6 = (v >> 6) & 1
        let b7 = (v >> 7) & 1
        f[2 * i] = mlkemFSub(b0 + b1, b2 + b3)
        f[2 * i + 1] = mlkemFSub(b4 + b5, b6 + b7)
    }
    f
}

// ---- K-PKE / ML-KEM ----

/// ML-KEM-768 的一把密钥（客户端生成后保留展开态，decaps 需要用它重加密验签）。
public class Mlkem768 {
    // A_hat[i*k+j] = SampleNTT(rho, x=j, y=i)
    private let aHat = Array<Array<Int64>>(
        mlkemK * mlkemK, { _ => mlkemNewPoly() })
    private let tHat = Array<Array<Int64>>(mlkemK, { _ => mlkemNewPoly() })
    private let sHat = Array<Array<Int64>>(mlkemK, { _ => mlkemNewPoly() })
    private var h: Array<Byte> = Array<Byte>(32, repeat: 0)
    private var z: Array<Byte> = Array<Byte>(32, repeat: 0)
    private var rho: Array<Byte> = Array<Byte>(32, repeat: 0)
    private var ekBytes: Array<Byte> = Array<Byte>(MLKEM768_EK_SIZE, repeat: 0)

    /// 公开封装密钥（1184 字节，TLS key_share 的前半段）。
    public func encapsulationKey(): Array<Byte> {
        mlkemCopy(ekBytes)
    }

    /// ML-KEM.KeyGen_internal（Algorithm 16）+ K-PKE.KeyGen（Algorithm 13）。
    /// seed 必须是 64 字节 d||z（对应 Go crypto/mlkem.NewDecapsulationKey768）。
    public static func generateKey(seed: Array<Byte>): Option<Mlkem768> {
        if (seed.size != MLKEM768_SEED_SIZE) {
            return None
        }
        let m = Mlkem768()
        let d = mlkemSlice(seed, 0, 32)
        m.z = mlkemSlice(seed, 32, 64)
        // G(d || k)：k 作为域分隔（Go: g.Write([]byte{k})）
        let g = sha3_512_2(d, [UInt8(mlkemK)])
        m.rho = mlkemSlice(g, 0, 32)
        let sigma = mlkemSlice(g, 32, 64)
        for (i in 0..mlkemK) {
            for (j in 0..mlkemK) {
                m.aHat[i * mlkemK + j] = mlkemSampleNtt(m.rho, j, i)
            }
        }
        var n = 0
        let e = Array<Array<Int64>>(mlkemK, { _ => mlkemNewPoly() })
        for (i in 0..mlkemK) {
            m.sHat[i] = mlkemSampleCbd(sigma, n)
            mlkemNtt(m.sHat[i])
            n += 1
        }
        for (i in 0..mlkemK) {
            e[i] = mlkemSampleCbd(sigma, n)
            mlkemNtt(e[i])
            n += 1
        }
        for (i in 0..mlkemK) {
            m.tHat[i] = mlkemCopyPoly(e[i]) // t = A ∘ s + e
            for (j in 0..mlkemK) {
                mlkemAddInto(m.tHat[i], mlkemNttMul(m.aHat[i * mlkemK + j], m.sHat[j]))
            }
        }
        m.buildEk()
        Some(m)
    }

    /// 从对端的 ek 字节恢复封装能力（parseEK / K-PKE.Encrypt 的前半，Algorithm 14）。
    /// 无 z，只能 encapsulate（服务端用）。ek 非法（长度或模数检查）返回 None。
    public static func fromEncapsulationKey(ek: Array<Byte>): Option<Mlkem768> {
        if (ek.size != MLKEM768_EK_SIZE) {
            return None
        }
        let m = Mlkem768()
        m.ekBytes = mlkemCopy(ek)
        m.h = sha3_256(ek)
        for (i in 0..mlkemK) {
            match (mlkemDecode12(ek, 384 * i)) {
                case None => return None
                case Some(f) => m.tHat[i] = f
            }
        }
        m.rho = mlkemSlice(ek, 384 * mlkemK, 384 * mlkemK + 32)
        for (i in 0..mlkemK) {
            for (j in 0..mlkemK) {
                m.aHat[i * mlkemK + j] = mlkemSampleNtt(m.rho, j, i)
            }
        }
        Some(m)
    }

    /// ek = ByteEncode₁₂(t) || rho，h = H(ek)。
    func buildEk(): Unit {
        let ek = Array<Byte>(MLKEM768_EK_SIZE, repeat: 0)
        for (i in 0..mlkemK) {
            mlkemEncode12(tHat[i], ek, 384 * i)
        }
        for (i in 0..32) {
            ek[384 * mlkemK + i] = rho[i]
        }
        ekBytes = ek
        h = sha3_256(ek)
    }

    /// ML-KEM.Encaps_internal（Algorithm 17），去随机版（oracle 对拍用）：
    /// m 是 32 字节消息，K||r = G(m || h)。
    public func encapsulateWith(m: Array<Byte>): (Array<Byte>, Array<Byte>) {
        let g = sha3_512_2(m, h)
        let kOut = mlkemSlice(g, 0, 32)
        let r = mlkemSlice(g, 32, 64)
        (kOut, pkeEncrypt(m, r))
    }

    /// 随机消息封装（客户端/服务端真实调用）。
    public func encapsulate(): (Array<Byte>, Array<Byte>) {
        encapsulateWith(cryptoRand(32))
    }

    /// K-PKE.Encrypt（Algorithm 14）。rnd = 32 字节随机带（G 的后半）。
    func pkeEncrypt(m: Array<Byte>, rnd: Array<Byte>): Array<Byte> {
        let ct = Array<Byte>(MLKEM768_CT_SIZE, repeat: 0)
        let r = Array<Array<Int64>>(mlkemK, { _ => mlkemNewPoly() })
        let e1 = Array<Array<Int64>>(mlkemK, { _ => mlkemNewPoly() })
        var n = 0
        for (i in 0..mlkemK) {
            r[i] = mlkemSampleCbd(rnd, n)
            mlkemNtt(r[i])
            n += 1
        }
        for (i in 0..mlkemK) {
            e1[i] = mlkemSampleCbd(rnd, n)
            n += 1
        }
        let e2 = mlkemSampleCbd(rnd, n)
        // u = NTT⁻¹(Aᵗ ∘ r) + e1
        for (i in 0..mlkemK) {
            let uHat = mlkemNewPoly()
            for (j in 0..mlkemK) {
                // 转置：A[j*k+i]
                mlkemAddInto(uHat, mlkemNttMul(aHat[j * mlkemK + i], r[j]))
            }
            mlkemInvNtt(uHat)
            mlkemAddInto(uHat, e1[i])
            mlkemEncode10(uHat, ct, 320 * i)
        }
        // v = tᵗ ∘ r 反映射 + e2 + Decompress₁(m)
        let v = mlkemNewPoly()
        for (i in 0..mlkemK) {
            mlkemAddInto(v, mlkemNttMul(tHat[i], r[i]))
        }
        mlkemInvNtt(v)
        mlkemAddInto(v, e2)
        mlkemAddInto(v, mlkemDecodeMsg1(m, 0))
        mlkemEncode4(v, ct, 320 * mlkemK)
        ct
    }

    /// K-PKE.Decrypt（Algorithm 15）：返回 32 字节消息（Compress₁ 后编码）。
    func pkeDecrypt(ct: Array<Byte>): Array<Byte> {
        let v = mlkemDecode4(ct, 320 * mlkemK)
        let mask = mlkemNewPoly()
        for (i in 0..mlkemK) {
            let ui = mlkemDecode10(ct, 320 * i)
            mlkemNtt(ui)
            mlkemAddInto(mask, mlkemNttMul(sHat[i], ui))
        }
        mlkemInvNtt(mask)
        mlkemSubInto(v, mask)
        let m = Array<Byte>(32, repeat: 0)
        mlkemEncodeMsg1(v, m, 0)
        m
    }

    /// ML-KEM.Decaps_internal（Algorithm 18）：重加密一致则用 K'=G(m||h)，
    /// 否则走隐式拒绝 K̃=J(z||c)。返回 32 字节共享密钥；ct 长度非法返回 None。
    public func decapsulate(ct: Array<Byte>): Option<Array<Byte>> {
        if (ct.size != MLKEM768_CT_SIZE) {
            return None
        }
        let m = pkeDecrypt(ct)
        let g = sha3_512_2(m, h)
        let kPrime = mlkemSlice(g, 0, 32)
        let r = mlkemSlice(g, 32, 64)
        // 隐式拒绝：K̃ = Shake256(z || c) 前 32 字节
        var out = Shake256([z, ct]).take(32)
        let c1 = pkeEncrypt(m, r)
        let eq = constantTimeCompare(ct, c1)
        let mask: Byte = if (eq == 1) { 0xFF } else { 0x00 }
        for (i in 0..32) {
            out[i] = out[i] ^ ((out[i] ^ kPrime[i]) & mask)
        }
        Some(out)
    }
}

func mlkemCopy(b: Array<Byte>): Array<Byte> {
    Array<Byte>(b.size, { i => b[i] })
}

/// 便捷入口：由 64 字节种子生成 (ek, 状态)。
public func mlkem768KeyPair(seed: Array<Byte>): Option<(Array<Byte>, Mlkem768)> {
    match (Mlkem768.generateKey(seed)) {
        case None => None
        case Some(m) => Some((m.encapsulationKey(), m))
    }
}

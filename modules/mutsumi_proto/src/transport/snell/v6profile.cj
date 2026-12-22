package mutsumi_proto.transport.snell

// 对照 mihomo transport/snell/v6_profile.go（Snell v6 shaped profile）。
// PSK → BLAKE2b-256(seed||psk) secret → 7 个命名空间 → 记录前缀长度/padding 方案/
// salt 散布置换/填充混插/发送尺寸节律。常量与推导顺序与上游逐字一致。
// 注意：所有 UInt64 运算均 @OverflowWrapping（PRF 乘法/旋转溢出属预期）。

import mutsumi_base.common.crypto.blake2b

let v6GoldenGamma: UInt64 = 0x9e3779b97f4a7c15

let v6LabelPadding: Int64 = 0
let v6LabelBitPercent: Int64 = 1
let v6LabelMotif: Int64 = 2
let v6LabelMixOffset: Int64 = 3
let v6LabelPaddingAlias: Int64 = 3
let v6LabelProfileID: Int64 = 5
let v6LabelGenerator: Int64 = 6
let v6LabelPadMin: Int64 = 7
let v6LabelPadMax: Int64 = 8
let v6LabelPadCount: Int64 = 9
let v6LabelPadInterval: Int64 = 10
let v6LabelSmallLimit: Int64 = 11
let v6LabelBitMin: Int64 = 12
let v6LabelBitMax: Int64 = 13
let v6LabelPrefixMin: Int64 = 14
let v6LabelPrefixMax: Int64 = 15
let v6LabelMixMode: Int64 = 16
let v6LabelMixRounds: Int64 = 17
let v6LabelMixStride: Int64 = 18
let v6LabelMixOffsetBase: Int64 = 19
let v6LabelMixBlock: Int64 = 20
let v6LabelChunkPolicy: Int64 = 21
let v6LabelChunkInitial: Int64 = 22
let v6LabelChunkFirstCap: Int64 = 22
let v6LabelChunkMax: Int64 = 23
let v6LabelChunkStep: Int64 = 24
let v6LabelChunkJitter: Int64 = 25
let v6LabelChunkBucket: Int64 = 26
let v6LabelIdleReset: Int64 = 27
let v6LabelWritePolicy: Int64 = 28
let v6LabelWriteFirst: Int64 = 29
let v6LabelWriteBucket: Int64 = 30
let v6LabelWriteSeq: Int64 = 31
let v6LabelWriteJitter: Int64 = 32
let v6LabelRecordPrefix: Int64 = 33
let v6LabelPayloadPad: Int64 = 34
let v6LabelWriteTarget: Int64 = 35
let v6LabelWriteJitterV: Int64 = 36
let v6LabelWriteNext: Int64 = 37
let v6LabelChunkSize: Int64 = 38
let v6LabelChunkJitterV: Int64 = 39

let v6HandshakeDomain: UInt32 = 0x7053
let v6MixHandshakeDomain: UInt32 = 0x51a7
let v6ChunkInitialDomain: UInt32 = 0xf17c

let v6NSSeedProfile: UInt64 = 0xb46c2e7d9a1538f1
let v6NSSeedPrefix: UInt64 = 0x5d9217c083e64ab9
let v6NSSeedMotif: UInt64 = 0xa71f0c54d8396e2b
let v6NSSeedSalt: UInt64 = 0x3e8a91b52740f6cd
let v6NSSeedMix: UInt64 = 0xc9f4260b7d1e835a
let v6NSSeedChunk: UInt64 = 0x62d0b5e19c4a783f
let v6NSSeedWrite: UInt64 = 0x917b3c48e6a205d4

let v6DomainMul: UInt64 = 0xd6e8feb86659fd93
let v6NamespaceAdd: UInt64 = 0xa0761d6478bd642f
let v6CoefB: UInt64 = 0x589965cc75374cc3
let v6AddB: UInt64 = 0x33a213ec50ffe2e9
let v6CoefA: UInt64 = 0xe7037ed1a0b428db
let v6AddA: UInt64 = 0x8f3907f7b2b80c35
let v6SaltNSXor: UInt64 = 0xdaa66d2c7ddf743f
let v6MaxExtraPadding: Int64 = 0x02da

let v6ProfileSeed: Array<Byte> = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94,
    0x33, 0x18, 0xc0, 0x6e, 0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac]

let v6BitRotateTable: Array<Byte> = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f]

@OverflowWrapping
func v6SplitMix64(x0: UInt64): UInt64 {
    var x = x0
    x = x ^ (x >> 30)
    x = x * 0xbf58476d1ce4e5b9
    x = x ^ (x >> 27)
    x = x * 0x94d049bb133111eb
    x = x ^ (x >> 31)
    return x
}

@OverflowWrapping
func v6PRF32Fold(namespace: UInt64, label: Int64, a: UInt64, b: UInt64): UInt32 {
    let x = namespace ^ (b * v6CoefB + v6AddB) ^ (UInt64(label) * v6GoldenGamma) ^
        (a * v6CoefA + v6AddA)
    let y = v6SplitMix64(x)
    return UInt32((y ^ (y >> 32)) & 0xffffffff)
}

func v6Pick(raw: UInt32, lo: Int64, hi: Int64): Int64 {
    return lo + Int64(UInt64(raw) % UInt64(hi - lo + 1))
}

func v6PickU32(raw: UInt32, lo: UInt32, hi: UInt32): UInt32 {
    return lo + raw % (hi - lo + 1)
}

func v6Rotl64(x: UInt64, n: Int64): UInt64 {
    let k = UInt64(n & 63)
    if (k == 0) {
        return x
    }
    return (x << k) | (x >> (64 - k))
}

func v6Rotr64(x: UInt64, n: Int64): UInt64 {
    let k = UInt64(n & 63)
    if (k == 0) {
        return x
    }
    return (x >> k) | (x << (64 - k))
}

func v6Rotl8(x: Byte, n: Int64): Byte {
    let k = UInt32(n & 7)
    if (k == 0) {
        return x
    }
    let v = UInt32(x)
    return UInt8(((v << k) | (v >> (8 - k))) & 0xff)
}

func v6U64LE(b: Array<Byte>, off: Int64): UInt64 {
    var v: UInt64 = 0
    for (i in 0..8) {
        v = v | (UInt64(b[off + i]) << UInt64(8 * i))
    }
    return v
}

class V6Namespaces {
    let profile: UInt64
    let prefix: UInt64
    let motif: UInt64
    let salt: UInt64
    let mix: UInt64
    let chunk: UInt64
    let write: UInt64

    init(profile: UInt64, prefix: UInt64, motif: UInt64, salt: UInt64, mix: UInt64,
        chunk: UInt64, write: UInt64) {
        this.profile = profile
        this.prefix = prefix
        this.motif = motif
        this.salt = salt
        this.mix = mix
        this.chunk = chunk
        this.write = write
    }

    func forLabel(label: Int64): UInt64 {
        if (label == v6LabelPadding || label == v6LabelBitPercent ||
            label == v6LabelPrefixMin || label == v6LabelPrefixMax ||
            label == v6LabelRecordPrefix || label == v6LabelPayloadPad) {
            return prefix
        }
        if (label == v6LabelMotif) {
            return motif
        }
        if (label == v6LabelMixOffset || label == v6LabelMixMode ||
            label == v6LabelMixRounds || label == v6LabelMixStride ||
            label == v6LabelMixOffsetBase || label == v6LabelMixBlock) {
            return mix
        }
        if (label == v6LabelChunkPolicy || label == v6LabelChunkInitial ||
            label == v6LabelChunkMax || label == v6LabelChunkStep ||
            label == v6LabelChunkJitter || label == v6LabelChunkBucket ||
            label == v6LabelChunkSize || label == v6LabelChunkJitterV) {
            return chunk
        }
        if (label == v6LabelWritePolicy || label == v6LabelWriteFirst ||
            label == v6LabelWriteBucket || label == v6LabelWriteSeq ||
            label == v6LabelWriteJitter || label == v6LabelWriteTarget ||
            label == v6LabelWriteJitterV || label == v6LabelWriteNext) {
            return write
        }
        return profile
    }

    func prf32(label: Int64, a: UInt32, b: UInt32): UInt32 {
        return v6PRF32Fold(forLabel(label), label, UInt64(a), UInt64(b))
    }

    @OverflowWrapping
    func prfBytes(label: Int64, a: UInt32, output: Array<Byte>): Unit {
        var seed = forLabel(label) ^
            (UInt64(a) * v6DomainMul + 0xb57de1f3f82cb33f) ^
            (UInt64(label) * 0xa24baed4963ee407) ^
            (UInt64(output.size) * 0x165667b19e3779f9 + 0x0d4cd3e7b14a36d7)
        var off: Int64 = 0
        while (off < output.size) {
            seed = seed + v6GoldenGamma
            let block = v6SplitMix64(seed)
            var shift: Int64 = 0
            while (shift < 64 && off < output.size) {
                output[off] = UInt8((block >> UInt64(shift)) & 0xff)
                off += 1
                shift += 8
            }
        }
    }

    func prfStatic(label: Int64, domain: UInt32): UInt32 {
        return v6PRF32Fold(forLabel(label), label, 0, UInt64(domain))
    }
}

@OverflowWrapping
func v6DeriveNamespace(secret: Array<Byte>, label: Int64, seedConst: UInt64): UInt64 {
    let s0 = v6U64LE(secret, 0)
    let s1 = v6U64LE(secret, 8)
    let s2 = v6U64LE(secret, 16)
    let s3 = v6U64LE(secret, 24)
    let mixed = UInt64(label) * v6DomainMul ^
        (seedConst + v6NamespaceAdd) ^
        s0 ^
        (s1 + v6GoldenGamma) ^
        v6Rotl64(s2, 17) ^
        v6Rotr64(s3, 11)
    return v6SplitMix64(mixed)
}

func v6ProfileSecret(psk: Array<Byte>): Array<Byte> {
    let input = Array<Byte>(v6ProfileSeed.size + psk.size, repeat: 0)
    input[0..v6ProfileSeed.size] = v6ProfileSeed[0..v6ProfileSeed.size]
    input[v6ProfileSeed.size..input.size] = psk[0..psk.size]
    return blake2b(input, 32)
}

// V6Profile：shaped profile 参数（全部由 PSK 推导）。
public class V6Profile {
    let ns: V6Namespaces
    let generator: UInt32
    let padMin: Int64
    let padMax: Int64
    let padCount: UInt32
    let padInterval: UInt32
    let smallLimit: Int64
    let bitMin: UInt32
    let bitMax: UInt32
    let prefixMinRecord: Int64
    let prefixMaxRecord: Int64
    let mixMode: UInt32
    let mixRounds: UInt32
    let mixStride: Int64
    let mixOffsetBase: Int64
    let mixBlock: Int64
    let chunkPolicy: UInt32
    let chunkInitial: Int64
    let firstRecordCap: Int64
    let chunkMax: Int64
    let chunkStep: Int64
    let chunkJitter: Int64
    let idleResetSec: Int64
    let writePolicy: UInt32
    let writeFirst: UInt32
    let chunkBuckets: Array<Int64>
    let writeBuckets: Array<Int64>
    let writeSeq: Array<Int64>
    let writeJitter: Int64
    let writeJitterPct: Int64
    let g1: Int64
    let g2: Int64
    let g3: Int64
    let g4: Int64
    let g5: Int64
    let g6: Int64
    let saltBlockLen: Int64
    let mixStrideHandshake: Int64
    let mixRoundsHandshake: UInt32

    public init(psk: Array<Byte>) {
        let secret = v6ProfileSecret(psk)
        let ns = V6Namespaces(
            v6DeriveNamespace(secret, v6LabelProfileID, v6NSSeedProfile),
            v6DeriveNamespace(secret, v6LabelPadding, v6NSSeedPrefix),
            v6DeriveNamespace(secret, v6LabelMotif, v6NSSeedMotif),
            v6DeriveNamespace(secret, v6LabelPaddingAlias, v6NSSeedSalt),
            v6DeriveNamespace(secret, v6LabelMixMode, v6NSSeedMix),
            v6DeriveNamespace(secret, v6LabelChunkPolicy, v6NSSeedChunk),
            v6DeriveNamespace(secret, v6LabelWritePolicy, v6NSSeedWrite))
        this.ns = ns

        let padMin = v6Pick(ns.prfStatic(v6LabelPadMin, 0), 0x18, 0xa0)
        let padMax = min64(padMin + v6Pick(ns.prfStatic(v6LabelPadMax, 0), 0xa0, 0x3c0),
            v6MaxExtraPadding)
        let prefixMinHS = v6Pick(ns.prfStatic(v6LabelPrefixMin, v6HandshakeDomain), 0x10, 0x60)
        let prefixMaxHS = min64(prefixMinHS +
            v6Pick(ns.prfStatic(v6LabelPrefixMax, v6HandshakeDomain), 0x10, 0xa0), 0x80)
        let pminHS = min64(prefixMinHS, prefixMaxHS)
        let saltPrefixLen = v6Pick(ns.prfStatic(v6LabelRecordPrefix, v6HandshakeDomain),
            pminHS, prefixMaxHS)
        let saltBlockLen = v6SaltSize + saltPrefixLen

        let mixRoundsHS = v6PickU32(ns.prfStatic(v6LabelMixRounds, v6MixHandshakeDomain), 1, 4)
        let mixStrideHS = v6Pick(ns.prfStatic(v6LabelMixStride, v6MixHandshakeDomain), 0x11, 0xfb)

        let prefixMinRec0 = v6Pick(ns.prfStatic(v6LabelPrefixMin, 0), 0x08, 0x50)
        let prefixMaxRec = min64(prefixMinRec0 +
            v6Pick(ns.prfStatic(v6LabelPrefixMax, 0), 0x10, 0xa0), 0x80)
        let prefixMinRec = min64(prefixMinRec0, prefixMaxRec)

        let chunkInitial = max64(0x60,
            min64(v6Pick(ns.prfStatic(v6LabelChunkInitial, 0), 0x200, 0x05b4), 0x05b4))
        let firstRecordCap = max64(0x100,
            min64(v6Pick(ns.prfStatic(v6LabelChunkFirstCap, v6ChunkInitialDomain), 0x100, 0x300),
                min64(chunkInitial, 0x300)))
        let chunkMax = max64(v6Pick(ns.prfStatic(v6LabelChunkMax, 0), 0x2000, 0x3fff),
            chunkInitial)

        this.generator = ns.prfStatic(v6LabelGenerator, 0) & 3
        this.padMin = padMin
        this.padMax = padMax
        this.padCount = v6PickU32(ns.prfStatic(v6LabelPadCount, 0), 2, 8)
        this.padInterval = v6PickU32(ns.prfStatic(v6LabelPadInterval, 0), 2, 0x0b)
        this.smallLimit = v6Pick(ns.prfStatic(v6LabelSmallLimit, 0), 0x60, 0x300)
        this.bitMin = v6PickU32(ns.prfStatic(v6LabelBitMin, 0), 0x18, 0x29)
        this.bitMax = v6PickU32(ns.prfStatic(v6LabelBitMax, 0), 0x3a, 0x4c)
        this.prefixMinRecord = prefixMinRec
        this.prefixMaxRecord = prefixMaxRec
        this.mixMode = ns.prfStatic(v6LabelMixMode, 0) % 3
        this.mixRounds = v6PickU32(ns.prfStatic(v6LabelMixRounds, 0), 1, 3)
        this.mixStride = v6Pick(ns.prfStatic(v6LabelMixStride, 0), 2, 13)
        this.mixOffsetBase = v6Pick(ns.prfStatic(v6LabelMixOffsetBase, 0), 0, 15)
        this.mixBlock = v6Pick(ns.prfStatic(v6LabelMixBlock, 0), 8, 0x40)
        this.chunkPolicy = ns.prfStatic(v6LabelChunkPolicy, 0) % 3
        this.chunkInitial = chunkInitial
        this.firstRecordCap = firstRecordCap
        this.chunkMax = chunkMax
        this.chunkStep = min64(v6Pick(ns.prfStatic(v6LabelChunkStep, 0), 0x400, 0x1000), 0x0b68)
        this.chunkJitter = min64(v6Pick(ns.prfStatic(v6LabelChunkJitter, 0), 0x10, 0xc0), 0x0b6)
        this.idleResetSec = v6Pick(ns.prfStatic(v6LabelIdleReset, 0), 0x0c, 0x5a)
        this.writePolicy = ns.prfStatic(v6LabelWritePolicy, 0) % 3
        this.writeFirst = v6PickU32(ns.prfStatic(v6LabelWriteFirst, 0), 4, 8)
        this.writeJitter = v6Pick(ns.prfStatic(v6LabelWriteJitter, 0), 0x08, 0x60)
        this.writeJitterPct = v6Pick(ns.prfStatic(v6LabelWritePolicy, 0x504c), 8, 0x30)
        this.g1 = v6Pick(ns.prfStatic(v6LabelGenerator, 1), 0x18, 0x80)
        this.g2 = v6Pick(ns.prfStatic(v6LabelGenerator, 2), 0x10, 0x60)
        this.g3 = v6Pick(ns.prfStatic(v6LabelGenerator, 3), 0x10, 0x60)
        this.g4 = v6Pick(ns.prfStatic(v6LabelGenerator, 4), 0x00, 0x09)
        this.g5 = v6Pick(ns.prfStatic(v6LabelGenerator, 5), 0x01, 0x08)
        this.g6 = v6Pick(ns.prfStatic(v6LabelGenerator, 6), 0x07, 0x17)
        this.saltBlockLen = saltBlockLen
        this.mixStrideHandshake = mixStrideHS
        this.mixRoundsHandshake = mixRoundsHS

        let cb = Array<Int64>(8, repeat: 0)
        let wb = Array<Int64>(8, repeat: 0)
        let ws = Array<Int64>(8, repeat: 0)
        for (i in 0..8) {
            cb[i] = v6Pick(ns.prfStatic(v6LabelChunkBucket, UInt32(i)), 0x1000, chunkMax)
            wb[i] = v6Pick(ns.prfStatic(v6LabelWriteBucket, UInt32(i)), 0x140, 0x05b4)
            ws[i] = v6Pick(ns.prfStatic(v6LabelWriteSeq, UInt32(i)), 0x168, 0x05b4)
        }
        this.chunkBuckets = cb
        this.writeBuckets = wb
        this.writeSeq = ws
    }

    public func RecordPrefixLen(seq: UInt32): Int64 {
        return v6Pick(ns.prf32(v6LabelRecordPrefix, seq, 0), prefixMinRecord, prefixMaxRecord)
    }

    public func ChunkPayloadLimit(seq: UInt32, chunkSize0: Int64): Int64 {
        var chunkSize = chunkSize0
        if (chunkSize == 0) {
            chunkSize = chunkInitial
        }
        if (chunkPolicy == 1) {
            let idx = Int64(ns.prf32(v6LabelChunkSize, seq, UInt32(chunkSize)) % 8)
            chunkSize = chunkBuckets[idx]
        } else if (chunkPolicy == 2) {
            let rawJitter = ns.prf32(v6LabelChunkJitterV, seq, UInt32(chunkSize))
            chunkSize += Int64(UInt64(rawJitter) % UInt64(chunkJitter * 2 + 1)) - chunkJitter
        }
        return max64(0x40, min64(chunkSize, chunkMax))
    }

    public func NextChunkSize(chunkSize: Int64): Int64 {
        if (chunkSize == 0) {
            return chunkInitial
        }
        return min64(chunkSize + chunkStep, chunkMax)
    }

    public func PaddingLen(seq: UInt32, payloadLen: Int64, prefixLen: Int64,
        saltPrefixLen: Int64, totalLen: Int64): Int64 {
        var paddingLen: Int64 = 0
        if (seq < padCount || (payloadLen > 0 && payloadLen <= smallLimit) ||
            (padInterval > 0 && seq % padInterval == 0)) {
            paddingLen = v6Pick(ns.prf32(v6LabelPayloadPad, seq, UInt32(payloadLen)),
                padMin, padMax)
        }
        var payloadTagLen: Int64 = 0
        if (payloadLen > 0) {
            payloadTagLen = v6TagSize
        }
        let frameLen = totalLen + prefixLen + v6HeaderPlainSize + v6TagSize + paddingLen +
            payloadLen + payloadTagLen
        let targetLen = WriteTarget(seq, frameLen)
        if (targetLen > frameLen) {
            paddingLen += min64(targetLen - frameLen, v6MaxExtraPadding)
        }
        if (totalLen > 0) {
            paddingLen = FirstRecordPaddingLen(paddingLen, prefixLen, saltPrefixLen, payloadLen)
        }
        return min64(paddingLen, 0xffff)
    }

    public func WriteTarget(seq: UInt32, frameLen: Int64): Int64 {
        if (frameLen > 0x05b3) {
            if (frameLen <= 0xffff) {
                return frameLen
            }
            return 0xffff
        }
        var targetLen: Int64 = 0
        if (seq < writeFirst) {
            targetLen = writeSeq[Int64(seq)]
        } else {
            let idx = Int64(ns.prf32(v6LabelWriteTarget, seq, UInt32(frameLen)) % 8)
            targetLen = writeBuckets[idx]
        }
        if (writePolicy == 2) {
            let rawJitter = ns.prf32(v6LabelWriteJitterV, seq, 0)
            let jitter = Int64(UInt64(rawJitter) % UInt64(writeJitter * 2 + 1)) - writeJitter
            targetLen = max64(targetLen + jitter, 1)
        }
        let spread = min64(v6MaxExtraPadding,
            Int64(UInt64(frameLen) * UInt64(writeJitterPct) / 100))
        if ((ns.prf32(v6LabelWriteTarget, seq, UInt32(spread)) & 1) == 0) {
            if (targetLen + spread <= 0xffff) {
                targetLen += spread
            } else {
                targetLen = 0xffff
            }
        } else {
            let halfSpread = spread >> 1
            if (targetLen > halfSpread) {
                targetLen -= halfSpread
            }
        }
        while (targetLen >= 0 && frameLen > targetLen) {
            let idx = Int64(ns.prf32(v6LabelWriteNext, seq, UInt32(targetLen)) % 8)
            var nextLen = writeBuckets[idx]
            if (nextLen <= targetLen) {
                nextLen = targetLen + padMax
                if (nextLen > 0xffff) {
                    return 0xffff
                }
            }
            targetLen = nextLen
        }
        return targetLen
    }

    public func FirstRecordPaddingLen(paddingLen0: Int64, prefixLen: Int64,
        saltPrefixLen: Int64, payloadLen: Int64): Int64 {
        var paddingLen = paddingLen0
        let overheadLen = saltPrefixLen + prefixLen + paddingLen
        var thresholdInput = payloadLen + 0x37
        if (payloadLen == 0) {
            thresholdInput = payloadLen + 0x27
        }
        let threshold = max64((thresholdInput * 25 + 0x4a) / 75, 0xc0)
        if (overheadLen >= threshold) {
            return paddingLen
        }
        var targetPaddingLen = threshold - saltPrefixLen - prefixLen
        let maxPaddingLen = padMax + v6MaxExtraPadding
        if (maxPaddingLen <= targetPaddingLen) {
            targetPaddingLen = maxPaddingLen
        }
        if (targetPaddingLen > 0xfffe) {
            return paddingLen
        }
        return targetPaddingLen
    }

    public func FillPadding(seq: UInt32, output: Array<Byte>): Unit {
        if (output.size == 0) {
            return
        }
        ns.prfBytes(v6LabelPadding, seq, output)
        if (generator == 0) {
            let bitCount = v6PickU32(ns.prf32(v6LabelBitPercent, seq, 0), bitMin, bitMax)
            var rotate: Int64 = 1
            let scaled = Int64(bitCount) * 8
            if (scaled > 0x31) {
                rotate = 7
                if (scaled <= 0x02ed) {
                    rotate = (scaled + 0x32) / 100
                }
            }
            for (i in 0..output.size) {
                let value = output[i]
                let raw = UInt8((UInt32(value) + UInt32(i)) & 0xff)
                let tableRow = max64(rotate, 1)
                let tv = v6BitRotateTable[tableRow * 16 + Int64((raw ^ value) & 0x0f)]
                output[i] = v6Rotl8(tv, Int64((raw ^ (value >> 4)) & 7))
            }
        } else if (generator == 1) {
            for (i in 0..output.size) {
                let value = output[i]
                let bucket = Int64(value) % (g1 + g2 + g3)
                if (bucket < g1) {
                    output[i] = UInt8(v6Pick(UInt32((UInt32(value) + UInt32(i)) & 0xff),
                        0x20, 0x7e))
                } else if (bucket < g1 + g2) {
                    output[i] = UInt8(v6Pick(UInt32(value ^ UInt8(i & 0xff)), 0x80, 0xbf))
                } else {
                    output[i] = UInt8(v6Pick(UInt32((UInt32(value) + UInt32(i * 7)) & 0xff),
                        0xc0, 0xff))
                }
            }
        } else if (generator == 2) {
            for (i in 0..output.size) {
                let value = output[i]
                let low = (Int64(value & 0x0f) + g4 + (i & 1)) % 10
                let high = (Int64(value) + ((i & 3) << 4) + 0x30) & 0xf0
                output[i] = UInt8((high | low) & 0xff)
            }
        } else {
            let motif = Array<Byte>(32, repeat: 0)
            ns.prfBytes(v6LabelMotif, seq, motif)
            var motifLen = g5 * 4
            if (motifLen == 0) {
                motifLen = 4
            }
            let period = max64(g6, 5)
            var blockOffset: Int64 = 0
            var motifOffset: Int64 = 0
            for (i in 0..output.size) {
                if (blockOffset < period - 3) {
                    output[i] = UInt8(((g5 + 3) * i) & 0xff) ^ motif[motifOffset % motif.size]
                } else if (blockOffset < period - 1) {
                    output[i] = UInt8(0x30 | (Int64(output[i]) % 10))
                }
                blockOffset += 1
                if (blockOffset == period) {
                    blockOffset = 0
                }
                motifOffset += 1
                if (motifOffset == motifLen) {
                    motifOffset = 0
                }
            }
        }
    }

    // ---- 测试/对拍辅助 ----

    public func DebugVectors(): String {
        var out = ""
        out += "generator ${generator} padMin ${padMin} padMax ${padMax} padCount ${padCount} padInterval ${padInterval} smallLimit ${smallLimit}\n"
        out += "bitMin ${bitMin} bitMax ${bitMax} prefixMin ${prefixMinRecord} prefixMax ${prefixMaxRecord}\n"
        out += "mixMode ${mixMode} mixRounds ${mixRounds} mixStride ${mixStride} mixOffsetBase ${mixOffsetBase} mixBlock ${mixBlock}\n"
        out += "chunkPolicy ${chunkPolicy} chunkInitial ${chunkInitial} firstRecordCap ${firstRecordCap} chunkMax ${chunkMax} chunkStep ${chunkStep} chunkJitter ${chunkJitter} idleResetSec ${idleResetSec}\n"
        out += "writePolicy ${writePolicy} writeFirst ${writeFirst} writeJitter ${writeJitter} writeJitterPct ${writeJitterPct}\n"
        out += "g1 ${g1} g2 ${g2} g3 ${g3} g4 ${g4} g5 ${g5} g6 ${g6}\n"
        out += "saltBlockLen ${saltBlockLen} mixStrideHS ${mixStrideHandshake} mixRoundsHS ${mixRoundsHandshake}\n"
        out += "prefixSeq0 ${RecordPrefixLen(0)} prefixSeq1 ${RecordPrefixLen(1)} prefixSeq2 ${RecordPrefixLen(2)}\n"
        return out
    }

    public func SaltBlockForFixedSalt(): Array<Byte> {
        let salt = Array<Byte>(v6SaltSize, repeat: 0)
        for (i in 0..v6SaltSize) {
            salt[i] = UInt8((i * 7 + 1) & 0xff)
        }
        let block = Array<Byte>(saltBlockLen, repeat: 0)
        FillPadding(0xffffffff, block)
        WriteSaltBlock(salt, block)
        return block
    }

    // ---- salt 散布 ----

    @OverflowWrapping
    func saltShufflePRF(domain: UInt32, index: UInt32): UInt32 {
        let rdx = UInt64(index) * v6CoefB + v6AddB
        let rdi = ns.salt ^ v6SaltNSXor
        let rsi = UInt64(domain) * v6CoefA + v6AddA
        let y = v6SplitMix64((rdx ^ rdi) ^ rsi)
        return UInt32((y ^ (y >> 32)) & 0xffffffff)
    }

    func shufflePerm(rounds0: UInt8, length: Int64): Array<Byte> {
        let out = Array<Byte>(length, repeat: 0)
        for (i in 0..length) {
            out[i] = UInt8(i & 0xff)
        }
        if (length == 0) {
            return out
        }
        var rounds: UInt32 = UInt32(rounds0)
        if (rounds == 0) {
            rounds = 1
        }
        var round: UInt32 = 0
        while (round < rounds) {
            let domain = UInt32(v6MixHandshakeDomain + round)
            var i: Int64 = 0
            while (i < length) {
                let span = UInt64(length - i)
                let raw = UInt64(saltShufflePRF(domain, UInt32(i)))
                let j = i + Int64(raw % span)
                let tmp = out[i]
                out[i] = out[j]
                out[j] = tmp
                i += 1
            }
            round += 1
        }
        return out
    }

    func saltMask(index: UInt32): Byte {
        let prf = v6PRF32Fold(ns.salt, v6LabelMotif, UInt64(v6MixHandshakeDomain), UInt64(index))
        return UInt8((UInt32(UInt8(index & 0xff)) * UInt32(UInt8(mixStrideHandshake & 0xff)) ^
            UInt32(UInt8(prf & 0xff))) & 0xff)
    }

    public func ExtractSalt(block: Array<Byte>): Array<Byte> {
        let perm = shufflePerm(UInt8(mixRoundsHandshake & 0xff), block.size)
        let out = Array<Byte>(v6SaltSize, repeat: 0)
        for (i in 0..v6SaltSize) {
            out[i] = UInt8((UInt32(saltMask(UInt32(i))) ^ UInt32(block[Int64(perm[i])])) & 0xff)
        }
        return out
    }

    public func WriteSaltBlock(salt: Array<Byte>, block: Array<Byte>): Unit {
        let perm = shufflePerm(UInt8(mixRoundsHandshake & 0xff), block.size)
        for (i in 0..v6SaltSize) {
            block[Int64(perm[i])] = UInt8((UInt32(saltMask(UInt32(i))) ^ UInt32(salt[i])) & 0xff)
        }
    }

    // ---- padding/密文混插 ----

    public func MixPaddingPayload(seq: UInt32, padding: Array<Byte>,
        payloadCipher: Array<Byte>): Unit {
        var n = padding.size
        if (payloadCipher.size < n) {
            n = payloadCipher.size
        }
        if (n == 0) {
            return
        }
        var round: UInt32 = 0
        while (round < mixRounds) {
            if (mixMode == 0) {
                mixFixedStride(round, padding, payloadCipher, n)
            } else if (mixMode == 1) {
                mixAlternatingBlock(round, padding, payloadCipher, n)
            } else {
                mixPRFStride(seq, round, padding, payloadCipher, n)
            }
            round += 1
        }
    }

    func swapAt(a: Array<Byte>, b: Array<Byte>, off: Int64): Unit {
        let t = a[off]
        a[off] = b[off]
        b[off] = t
    }

    func mixFixedStride(round: UInt32, padding: Array<Byte>, payloadCipher: Array<Byte>,
        n: Int64): Unit {
        let stride = max64(mixStride + Int64(round % 3), 1)
        if (stride == 1) {
            for (i in 0..n) {
                swapAt(padding, payloadCipher, i)
            }
            return
        }
        var off = mixOffsetBase % stride
        while (off < n) {
            swapAt(padding, payloadCipher, off)
            off += stride
        }
    }

    func mixAlternatingBlock(round: UInt32, padding: Array<Byte>,
        payloadCipher: Array<Byte>, n: Int64): Unit {
        let block = mixBlock
        var off = Int64(round & 1) * block
        while (off + block <= n) {
            var i = off
            while (i < off + block) {
                swapAt(padding, payloadCipher, i)
                i += 1
            }
            off += block * 2
        }
    }

    func mixPRFStride(seq: UInt32, round: UInt32, padding: Array<Byte>,
        payloadCipher: Array<Byte>, n: Int64): Unit {
        let stride = max64(mixStride + Int64(round % 3), 1)
        var off = Int64((UInt64(ns.prf32(v6LabelMixOffset, seq, round)) +
            UInt64(mixOffsetBase)) % UInt64(stride))
        if (stride == 1) {
            for (i in 0..n) {
                swapAt(padding, payloadCipher, i)
            }
            return
        }
        while (off < n) {
            swapAt(padding, payloadCipher, off)
            off += stride
        }
    }
}

func min64(a: Int64, b: Int64): Int64 {
    return if (a < b) { a } else { b }
}

func max64(a: Int64, b: Int64): Int64 {
    return if (a > b) { a } else { b }
}
package mutsumi_base.common.crypto

// Argon2id（RFC 9106）——Snell KDF（argon2.IDKey(psk, salt, 3, 8, 1, 32)）所需子集。
// 范围：lanes=1（Snell 固定 p=1）；secret/ad 可选（测试向量用）；version 0x13。
// 参考 golang.org/x/crypto/argon2（本机 OpenSSL 4.1 无 ARGON2ID KDF）。

import std.collection.ArrayList

let argon2Version: Int64 = 0x13
let argon2ModeID: Int64 = 2
let argon2BlockLength: Int64 = 128
let argon2SyncPoints: Int64 = 4

func le64(v: UInt64): Array<Byte> {
    let b = Array<Byte>(8, repeat: 0)
    for (i in 0..8) {
        b[i] = UInt8((v >> UInt64(8 * i)) & 0xff)
    }
    return b
}

func appendBytes(dst: ArrayList<Byte>, src: Array<Byte>): Unit {
    for (b in src) {
        dst.add(b)
    }
}

func blockFromBytes(b: Array<Byte>): Array<UInt64> {
    let out = Array<UInt64>(argon2BlockLength, repeat: 0)
    for (i in 0..argon2BlockLength) {
        out[i] = leU64(b, i * 8)
    }
    return out
}

func blockToBytes(b: Array<UInt64>): Array<Byte> {
    let out = Array<Byte>(argon2BlockLength * 8, repeat: 0)
    for (i in 0..argon2BlockLength) {
        putLeU64(out, i * 8, b[i])
    }
    return out
}

// blamkaMix：Argon2 的 BlaMka G（16 个 64 位字原地混合）。
@OverflowWrapping
func blamkaMix(t: Array<UInt64>, i00: Int64, i01: Int64, i02: Int64, i03: Int64,
    i04: Int64, i05: Int64, i06: Int64, i07: Int64,
    i08: Int64, i09: Int64, i10: Int64, i11: Int64,
    i12: Int64, i13: Int64, i14: Int64, i15: Int64): Unit {
    var v00 = t[i00]
    var v01 = t[i01]
    var v02 = t[i02]
    var v03 = t[i03]
    var v04 = t[i04]
    var v05 = t[i05]
    var v06 = t[i06]
    var v07 = t[i07]
    var v08 = t[i08]
    var v09 = t[i09]
    var v10 = t[i10]
    var v11 = t[i11]
    var v12 = t[i12]
    var v13 = t[i13]
    var v14 = t[i14]
    var v15 = t[i15]

    v00 = v00 + v04 + 2 * UInt64(UInt32(v00)) * UInt64(UInt32(v04))
    v12 = rotr64(v12 ^ v00, 32)
    v08 = v08 + v12 + 2 * UInt64(UInt32(v08)) * UInt64(UInt32(v12))
    v04 = rotr64(v04 ^ v08, 24)
    v00 = v00 + v04 + 2 * UInt64(UInt32(v00)) * UInt64(UInt32(v04))
    v12 = rotr64(v12 ^ v00, 16)
    v08 = v08 + v12 + 2 * UInt64(UInt32(v08)) * UInt64(UInt32(v12))
    v04 = rotr64(v04 ^ v08, 63)

    v01 = v01 + v05 + 2 * UInt64(UInt32(v01)) * UInt64(UInt32(v05))
    v13 = rotr64(v13 ^ v01, 32)
    v09 = v09 + v13 + 2 * UInt64(UInt32(v09)) * UInt64(UInt32(v13))
    v05 = rotr64(v05 ^ v09, 24)
    v01 = v01 + v05 + 2 * UInt64(UInt32(v01)) * UInt64(UInt32(v05))
    v13 = rotr64(v13 ^ v01, 16)
    v09 = v09 + v13 + 2 * UInt64(UInt32(v09)) * UInt64(UInt32(v13))
    v05 = rotr64(v05 ^ v09, 63)

    v02 = v02 + v06 + 2 * UInt64(UInt32(v02)) * UInt64(UInt32(v06))
    v14 = rotr64(v14 ^ v02, 32)
    v10 = v10 + v14 + 2 * UInt64(UInt32(v10)) * UInt64(UInt32(v14))
    v06 = rotr64(v06 ^ v10, 24)
    v02 = v02 + v06 + 2 * UInt64(UInt32(v02)) * UInt64(UInt32(v06))
    v14 = rotr64(v14 ^ v02, 16)
    v10 = v10 + v14 + 2 * UInt64(UInt32(v10)) * UInt64(UInt32(v14))
    v06 = rotr64(v06 ^ v10, 63)

    v03 = v03 + v07 + 2 * UInt64(UInt32(v03)) * UInt64(UInt32(v07))
    v15 = rotr64(v15 ^ v03, 32)
    v11 = v11 + v15 + 2 * UInt64(UInt32(v11)) * UInt64(UInt32(v15))
    v07 = rotr64(v07 ^ v11, 24)
    v03 = v03 + v07 + 2 * UInt64(UInt32(v03)) * UInt64(UInt32(v07))
    v15 = rotr64(v15 ^ v03, 16)
    v11 = v11 + v15 + 2 * UInt64(UInt32(v11)) * UInt64(UInt32(v15))
    v07 = rotr64(v07 ^ v11, 63)

    v00 = v00 + v05 + 2 * UInt64(UInt32(v00)) * UInt64(UInt32(v05))
    v15 = rotr64(v15 ^ v00, 32)
    v10 = v10 + v15 + 2 * UInt64(UInt32(v10)) * UInt64(UInt32(v15))
    v05 = rotr64(v05 ^ v10, 24)
    v00 = v00 + v05 + 2 * UInt64(UInt32(v00)) * UInt64(UInt32(v05))
    v15 = rotr64(v15 ^ v00, 16)
    v10 = v10 + v15 + 2 * UInt64(UInt32(v10)) * UInt64(UInt32(v15))
    v05 = rotr64(v05 ^ v10, 63)

    v01 = v01 + v06 + 2 * UInt64(UInt32(v01)) * UInt64(UInt32(v06))
    v12 = rotr64(v12 ^ v01, 32)
    v11 = v11 + v12 + 2 * UInt64(UInt32(v11)) * UInt64(UInt32(v12))
    v06 = rotr64(v06 ^ v11, 24)
    v01 = v01 + v06 + 2 * UInt64(UInt32(v01)) * UInt64(UInt32(v06))
    v12 = rotr64(v12 ^ v01, 16)
    v11 = v11 + v12 + 2 * UInt64(UInt32(v11)) * UInt64(UInt32(v12))
    v06 = rotr64(v06 ^ v11, 63)

    v02 = v02 + v07 + 2 * UInt64(UInt32(v02)) * UInt64(UInt32(v07))
    v13 = rotr64(v13 ^ v02, 32)
    v08 = v08 + v13 + 2 * UInt64(UInt32(v08)) * UInt64(UInt32(v13))
    v07 = rotr64(v07 ^ v08, 24)
    v02 = v02 + v07 + 2 * UInt64(UInt32(v02)) * UInt64(UInt32(v07))
    v13 = rotr64(v13 ^ v02, 16)
    v08 = v08 + v13 + 2 * UInt64(UInt32(v08)) * UInt64(UInt32(v13))
    v07 = rotr64(v07 ^ v08, 63)

    v03 = v03 + v04 + 2 * UInt64(UInt32(v03)) * UInt64(UInt32(v04))
    v14 = rotr64(v14 ^ v03, 32)
    v09 = v09 + v14 + 2 * UInt64(UInt32(v09)) * UInt64(UInt32(v14))
    v04 = rotr64(v04 ^ v09, 24)
    v03 = v03 + v04 + 2 * UInt64(UInt32(v03)) * UInt64(UInt32(v04))
    v14 = rotr64(v14 ^ v03, 16)
    v09 = v09 + v14 + 2 * UInt64(UInt32(v09)) * UInt64(UInt32(v14))
    v04 = rotr64(v04 ^ v09, 63)

    t[i00] = v00
    t[i01] = v01
    t[i02] = v02
    t[i03] = v03
    t[i04] = v04
    t[i05] = v05
    t[i06] = v06
    t[i07] = v07
    t[i08] = v08
    t[i09] = v09
    t[i10] = v10
    t[i11] = v11
    t[i12] = v12
    t[i13] = v13
    t[i14] = v14
    t[i15] = v15
}

// argon2ProcessBlock：out = in1 ^ in2 ^ P(in1 ^ in2)（xor=true 时 out 再异或累积）。
func argon2ProcessBlock(out: Array<UInt64>, in1: Array<UInt64>, in2: Array<UInt64>,
    xor: Bool): Unit {
    let t = Array<UInt64>(argon2BlockLength, repeat: 0)
    for (i in 0..argon2BlockLength) {
        t[i] = in1[i] ^ in2[i]
    }
    var i: Int64 = 0
    while (i < argon2BlockLength) {
        blamkaMix(t, i, i + 1, i + 2, i + 3, i + 4, i + 5, i + 6, i + 7,
            i + 8, i + 9, i + 10, i + 11, i + 12, i + 13, i + 14, i + 15)
        i += 16
    }
    i = 0
    while (i < argon2BlockLength / 8) {
        blamkaMix(t, i, i + 1, 16 + i, 16 + i + 1, 32 + i, 32 + i + 1, 48 + i, 48 + i + 1,
            64 + i, 64 + i + 1, 80 + i, 80 + i + 1, 96 + i, 96 + i + 1,
            112 + i, 112 + i + 1)
        i += 2
    }
    for (j in 0..argon2BlockLength) {
        if (xor) {
            out[j] ^= in1[j] ^ in2[j] ^ t[j]
        } else {
            out[j] = in1[j] ^ in2[j] ^ t[j]
        }
    }
}

func zeroBlock(): Array<UInt64> {
    return Array<UInt64>(argon2BlockLength, repeat: 0)
}

// argon2IndexAlpha：参考区索引（单 lane 简化，RFC 9106 §3.4）。
@OverflowWrapping
func argon2IndexAlpha(rand: UInt64, laneLength: Int64, segments: Int64,
    pass: Int64, slice: Int64, index: Int64): Int64 {
    // 单 lane：lane == refLane 恒真（Go：若 lane==refLane 则 m+=index；若 index==0
    // 或 lane==refLane 则 m--）
    var m: UInt64 = UInt64(3 * segments) + UInt64(index)
    var s: UInt64 = UInt64(((slice + 1) % argon2SyncPoints) * segments)
    if (pass == 0) {
        m = UInt64(slice * segments) + UInt64(index)
        s = 0
    }
    m -= 1
    var p = rand & 0xFFFFFFFF
    p = (p * p) >> 32
    p = (p * m) >> 32
    return Int64((s + m - (p + 1)) % UInt64(laneLength))
}

func argon2IncrementCounter(inBlock: Array<UInt64>): Unit {
    inBlock[6] += 1
}

// argon2idKey：Argon2id 单 lane 派生（Snell：time=3, memoryKiB=8, lanes=1, keyLen=32）。
public func argon2idKey(password: Array<Byte>, salt: Array<Byte>, secret: Array<Byte>,
    ad: Array<Byte>, time: Int64, memoryKiB: Int64, lanes: Int64,
    keyLen: Int64): Array<Byte> {
    if (time < 1) {
        throw IllegalArgumentException("argon2: number of rounds too small")
    }
    if (lanes != 1) {
        throw IllegalArgumentException("argon2: only lanes=1 supported")
    }
    var memory = memoryKiB - (memoryKiB % argon2SyncPoints)
    if (memory < 2 * argon2SyncPoints) {
        memory = 2 * argon2SyncPoints
    }
    // H0
    let hb = ArrayList<Byte>()
    appendBytes(hb, le32(lanes))
    appendBytes(hb, le32(keyLen))
    appendBytes(hb, le32(memory))
    appendBytes(hb, le32(time))
    appendBytes(hb, le32(argon2Version))
    appendBytes(hb, le32(argon2ModeID))
    appendBytes(hb, le32(Int64(password.size)))
    appendBytes(hb, password)
    appendBytes(hb, le32(Int64(salt.size)))
    appendBytes(hb, salt)
    appendBytes(hb, le32(Int64(secret.size)))
    appendBytes(hb, secret)
    appendBytes(hb, le32(Int64(ad.size)))
    appendBytes(hb, ad)
    let h0 = blake2b(hb.toArray(), 64)

    // 初始两块（lane 0）
    let blocks = Array<Array<UInt64>>(memory, { _ => zeroBlock() })
    let initIn = ArrayList<Byte>()
    appendBytes(initIn, h0)
    appendBytes(initIn, le32(0))
    appendBytes(initIn, le32(0))
    blocks[0] = blockFromBytes(blake2bLong(initIn.toArray(), 1024))
    let initIn2 = ArrayList<Byte>()
    appendBytes(initIn2, h0)
    appendBytes(initIn2, le32(1))
    appendBytes(initIn2, le32(0))
    blocks[1] = blockFromBytes(blake2bLong(initIn2.toArray(), 1024))

    let segments = memory / argon2SyncPoints
    for (pass in 0..time) {
        for (slice in 0..argon2SyncPoints) {
            var addresses = zeroBlock()
            let inBlock = zeroBlock()
            let zero = zeroBlock()
            let independent = pass == 0 && slice < argon2SyncPoints / 2
            if (independent) {
                inBlock[0] = UInt64(pass)
                inBlock[1] = 0 // lane
                inBlock[2] = UInt64(slice)
                inBlock[3] = UInt64(memory)
                inBlock[4] = UInt64(time)
                inBlock[5] = UInt64(argon2ModeID)
            }
            var index: Int64 = 0
            if (pass == 0 && slice == 0) {
                index = 2
                if (independent) {
                    argon2IncrementCounter(inBlock)
                    argon2ProcessBlock(addresses, inBlock, zero, false)
                    argon2ProcessBlock(addresses, addresses, zero, false)
                }
            }
            var offset = slice * segments + index
            while (index < segments) {
                var prev = offset - 1
                if (index == 0 && slice == 0) {
                    prev += memory
                }
                var random: UInt64
                if (independent) {
                    if (index % argon2BlockLength == 0) {
                        argon2IncrementCounter(inBlock)
                        argon2ProcessBlock(addresses, inBlock, zero, false)
                        argon2ProcessBlock(addresses, addresses, zero, false)
                    }
                    random = addresses[index % argon2BlockLength]
                } else {
                    random = blocks[prev][0]
                }
                let newOffset = argon2IndexAlpha(random, memory, segments, pass, slice, index)
                argon2ProcessBlock(blocks[offset], blocks[prev], blocks[newOffset], true)
                index += 1
                offset += 1
            }
        }
    }
    // 末块 → H'(blockBytes, keyLen)
    return blake2bLong(blockToBytes(blocks[memory - 1]), keyLen)
}

// snellKDF：Snell 专用 KDF（Argon2id(psk, salt, 3, 8, 1, 32)[:keySize]）。
public func snellKDF(psk: Array<Byte>, salt: Array<Byte>, keySize: Int64): Array<Byte> {
    let key = argon2idKey(psk, salt, Array<Byte>(0, repeat: 0), Array<Byte>(0, repeat: 0),
        3, 8, 1, 32)
    let out = Array<Byte>(keySize, repeat: 0)
    let n = if (keySize < key.size) { keySize } else { key.size }
    out[0..n] = key[0..n]
    return out
}
package mutsumi_base.common.crypto

// BLAKE3（单线程参考实现，对齐 github.com/metacubex/blake3 v0.1.0）：
// unkeyed/keyed XOF + derive_key。2022-blake3 影子袜前置。
// 结构：7 轮 BLAKE2s-风格压缩（32 位字）、1024B chunk、Merkle 树、
// 根输出重复压缩（ROOT 标志，counter = 输出块号）。

let b3IV: Array<UInt32> = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
]

let FlagChunkStart: UInt32 = 1
let FlagChunkEnd: UInt32 = 2
let FlagParent: UInt32 = 4
let FlagRoot: UInt32 = 8
let FlagKeyedHash: UInt32 = 16
let FlagDeriveKeyContext: UInt32 = 32
let FlagDeriveKeyMaterial: UInt32 = 64

let b3BlockSize: Int64 = 64
let b3ChunkSize: Int64 = 1024

// 每轮 16 个消息字索引（对照 Go compress_generic.go 的展开序列）。
let b3Schedule: Array<Array<Int64>> = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13]
]

func rotr32b3(x: UInt32, n: Int64): UInt32 {
    return (x >> UInt32(n)) | (x << UInt32(32 - n))
}

@OverflowWrapping
func b3G(s: Array<UInt32>, a: Int64, b: Int64, c: Int64, d: Int64,
    mx: UInt32, my: UInt32): Unit {
    s[a] = s[a] + s[b] + mx
    s[d] = rotr32b3(s[d] ^ s[a], 16)
    s[c] = s[c] + s[d]
    s[b] = rotr32b3(s[b] ^ s[c], 12)
    s[a] = s[a] + s[b] + my
    s[d] = rotr32b3(s[d] ^ s[a], 8)
    s[c] = s[c] + s[d]
    s[b] = rotr32b3(s[b] ^ s[c], 7)
}

func leU32(b: Array<Byte>, off: Int64): UInt32 {
    return UInt32(b[off]) | (UInt32(b[off + 1]) << 8) | (UInt32(b[off + 2]) << 16) |
        (UInt32(b[off + 3]) << 24)
}

func putLeU32(b: Array<Byte>, off: Int64, v: UInt32): Unit {
    b[off] = UInt8(v & 0xff)
    b[off + 1] = UInt8((v >> 8) & 0xff)
    b[off + 2] = UInt8((v >> 16) & 0xff)
    b[off + 3] = UInt8((v >> 24) & 0xff)
}

// b3Compress：单节点压缩 → 16 字输出。
func b3Compress(cv: Array<UInt32>, block: Array<UInt32>, counter: UInt64,
    blockLen: UInt32, flags: UInt32): Array<UInt32> {
    let s = Array<UInt32>(16, repeat: 0)
    for (i in 0..8) {
        s[i] = cv[i]
    }
    s[8] = b3IV[0]
    s[9] = b3IV[1]
    s[10] = b3IV[2]
    s[11] = b3IV[3]
    s[12] = UInt32(counter & 0xFFFFFFFF)
    s[13] = UInt32(counter >> 32)
    s[14] = blockLen
    s[15] = flags
    for (r in 0..7) {
        let m = b3Schedule[r]
        b3G(s, 0, 4, 8, 12, block[m[0]], block[m[1]])
        b3G(s, 1, 5, 9, 13, block[m[2]], block[m[3]])
        b3G(s, 2, 6, 10, 14, block[m[4]], block[m[5]])
        b3G(s, 3, 7, 11, 15, block[m[6]], block[m[7]])
        b3G(s, 0, 5, 10, 15, block[m[8]], block[m[9]])
        b3G(s, 1, 6, 11, 12, block[m[10]], block[m[11]])
        b3G(s, 2, 7, 8, 13, block[m[12]], block[m[13]])
        b3G(s, 3, 4, 9, 14, block[m[14]], block[m[15]])
    }
    let out = Array<UInt32>(16, repeat: 0)
    for (i in 0..8) {
        out[i] = s[i] ^ s[i + 8]
    }
    for (i in 0..8) {
        out[i + 8] = s[i + 8] ^ cv[i]
    }
    return out
}

func b3First8(words: Array<UInt32>): Array<UInt32> {
    let out = Array<UInt32>(8, repeat: 0)
    out[0..8] = words[0..8]
    return out
}

// B3Node：chunk/父节点的待定输出状态（对齐 Go guts.Node）。
class B3Node {
    var CV: Array<UInt32>
    var Block: Array<UInt32>
    var Counter: UInt64
    var BlockLen: UInt32
    var Flags: UInt32

    init(cv: Array<UInt32>, block: Array<UInt32>, counter: UInt64, blockLen: UInt32,
        flags: UInt32) {
        this.CV = cv
        this.Block = block
        this.Counter = counter
        this.BlockLen = blockLen
        this.Flags = flags
    }

    func ChainingValue(): Array<UInt32> {
        return b3First8(b3Compress(CV, Block, Counter, BlockLen, Flags))
    }
}

func b3Words(blockBytes: Array<Byte>, blockLen: Int64): Array<UInt32> {
    let block = Array<UInt32>(16, repeat: 0)
    for (i in 0..16) {
        let off = i * 4
        if (off < blockLen) {
            var v: UInt32 = 0
            for (j in 0..4) {
                if (off + j < blockLen) {
                    v |= UInt32(blockBytes[j + off]) << UInt32(8 * j)
                }
            }
            block[i] = v
        }
    }
    return block
}

// b3CompressChunk：处理一个 ≤1024B chunk，返回末块节点。
func b3CompressChunk(chunk: Array<Byte>, key: Array<UInt32>, counter: UInt64,
    flags: UInt32): B3Node {
    var cv = Array<UInt32>(8, repeat: 0)
    cv[0..8] = key[0..8]
    var curFlags = flags | FlagChunkStart
    var off: Int64 = 0
    while (chunk.size - off > b3BlockSize) {
        let blockBytes = Array<Byte>(64, repeat: 0)
        blockBytes[0..64] = chunk[off..(off + 64)]
        let node = B3Node(cv, b3Words(blockBytes, 64), counter, 64, curFlags)
        cv = node.ChainingValue()
        curFlags = curFlags & 0xFFFFFFFE
        off += 64
    }
    let rem = chunk.size - off
    let lastBytes = Array<Byte>(64, repeat: 0)
    lastBytes[0..rem] = chunk[off..chunk.size]
    return B3Node(cv, b3Words(lastBytes, rem), counter, UInt32(rem),
        curFlags | FlagChunkEnd)
}

func b3ParentNode(left: Array<UInt32>, right: Array<UInt32>, key: Array<UInt32>,
    flags: UInt32): B3Node {
    let block = Array<UInt32>(16, repeat: 0)
    block[0..8] = left[0..8]
    block[8..16] = right[0..8]
    return B3Node(key, block, 0, 64, flags | FlagParent)
}

// b3KeyWords：key 字节 → 8 字（无 key 用 IV）。
func b3KeyWords(key: Array<Byte>): Array<UInt32> {
    if (key.size == 0) {
        let iv = Array<UInt32>(8, repeat: 0)
        iv[0..8] = b3IV[0..8]
        return iv
    }
    let out = Array<UInt32>(8, repeat: 0)
    for (i in 0..8) {
        out[i] = leU32(key, i * 4)
    }
    return out
}

// b3RootNode：整段输入 → 根节点（含 ROOT 标志）。
func b3RootNode(data: Array<Byte>, key: Array<UInt32>, flags: UInt32): B3Node {
    let stack = Array<Array<UInt32>>(64, { _ => Array<UInt32>(8, repeat: 0) })
    var counter: UInt64 = 0
    var off: Int64 = 0
    // 全部完整 chunk（1024B）依次入栈；最后一个 chunk（可能不足/恰满）留作根输入
    while (data.size - off > b3ChunkSize) {
        let chunk = Array<Byte>(1024, repeat: 0)
        chunk[0..1024] = data[off..(off + 1024)]
        let node = b3CompressChunk(chunk, key, counter, flags)
        var cv = node.ChainingValue()
        var height: Int64 = 0
        while ((counter & (UInt64(1) << UInt64(height))) != 0) {
            let parent = b3ParentNode(stack[height], cv, key, flags)
            cv = parent.ChainingValue()
            height += 1
        }
        stack[height] = cv
        counter += 1 // 每个完整 chunk 占 1 个计数位（Go 按输入 height=0 递增）
        off += 1024
    }
    let lastLen = data.size - off
    let lastChunk = Array<Byte>(lastLen, repeat: 0)
    lastChunk[0..lastLen] = data[off..data.size]
    var n = b3CompressChunk(lastChunk, key, counter, flags)
    // 合并栈：从 counter 的最低置位高度到最高位
    var height: Int64 = 0
    var tmp = counter
    while ((tmp & 1) == 0 && tmp != 0) {
        height += 1
        tmp >>= 1
    }
    var h = if (counter == 0) { 64 } else { height }
    var bitLen: Int64 = 0
    var c2 = counter
    while (c2 != 0) {
        bitLen += 1
        c2 >>= 1
    }
    while (h < bitLen) {
        if ((counter & (UInt64(1) << UInt64(h))) != 0) {
            let parent = b3ParentNode(stack[h], n.ChainingValue(), key, flags)
            n = parent
        }
        h += 1
    }
    n.Flags |= FlagRoot
    return n
}

// b3Xof：根节点 → 任意长度输出。
func b3Xof(n: B3Node, outLen: Int64): Array<Byte> {
    let out = Array<Byte>(outLen, repeat: 0)
    var produced: Int64 = 0
    var blockCounter: UInt64 = 0
    while (produced < outLen) {
        let words = b3Compress(n.CV, n.Block, blockCounter, n.BlockLen, n.Flags)
        let block = Array<Byte>(64, repeat: 0)
        for (i in 0..16) {
            putLeU32(block, i * 4, words[i])
        }
        let take = if (outLen - produced < 64) { outLen - produced } else { 64 }
        out[produced..(produced + take)] = block[0..take]
        produced += take
        blockCounter += 1
    }
    return out
}

// blake3Sum：无密钥 BLAKE3，任意长度输出。
public func blake3Sum(data: Array<Byte>, outLen: Int64): Array<Byte> {
    let key = b3KeyWords(Array<Byte>(0, repeat: 0))
    let n = b3RootNode(data, key, 0)
    return b3Xof(n, outLen)
}

// blake3Sum512：无密钥 BLAKE3-512。
public func blake3Sum512(data: Array<Byte>): Array<Byte> {
    return blake3Sum(data, 64)
}

// blake3KeyedSum：keyed BLAKE3（key 32B），任意长度输出。
public func blake3KeyedSum(key: Array<Byte>, data: Array<Byte>, outLen: Int64): Array<Byte> {
    if (key.size != 32) {
        throw IllegalArgumentException("blake3: key must be 32 bytes")
    }
    let kw = b3KeyWords(key)
    let n = b3RootNode(data, kw, FlagKeyedHash)
    return b3Xof(n, outLen)
}

// blake3DeriveKey：derive-key 模式（context 字符串 + 材料），任意长度输出。
public func blake3DeriveKey(ctx: String, material: Array<Byte>, outLen: Int64): Array<Byte> {
    // context_key = BLAKE3(ctx, 32, IV, DERIVE_KEY_CONTEXT)
    let ivKey = b3KeyWords(Array<Byte>(0, repeat: 0))
    let ctxNode = b3RootNode(ctx.toArray(), ivKey, FlagDeriveKeyContext)
    let ctxKeyBytes = b3Xof(ctxNode, 32)
    let ctxKey = b3KeyWords(ctxKeyBytes)
    let matNode = b3RootNode(material, ctxKey, FlagDeriveKeyMaterial)
    return b3Xof(matNode, outLen)
}
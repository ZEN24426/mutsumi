package mutsumi_proto.transport.vmess

// 对照 mihomo transport/vmess/header.go。
// 差异：
//   - kdf 的路径串 Go 用 string(...容纳任意字节)；Cangjie String 是 UTF-8 语义，
//     非法序列经 fromUtf8 往返可能损坏——paths 一律 Array<Array<Byte>>（调用方
//     salt 常量 .toArray()，authID/nonce 原始字节直传）；
//   - hMacCreator 链（hmac.New(parent.Create, value) 多层 HMAC 工厂）→ 函数式
//     递归展开：h(vals, d) 满足
//       h([v], d)            = HMAC-SHA256(v, d)
//       h(vals, d)  (len>1)  = h(rest, opad(last) || h(rest, ipad(last) || d))
//     与 Go 链逐层等价（python hmac 独立验证 KDF_AUTHID 等三组向量吻合）；
//   - createAuthID/sealVMessAEADHeader 的随机材料显式参数注入（rand 4B / nonce 8B），
//     便于确定性测试；调用方喂 cryptoRand。

import std.collection.ArrayList

import mutsumi_base.common.crypto.*

// kdf salt 常量（header.go）
public let kdfSaltConstAuthIDEncryptionKey = "AES Auth ID Encryption"
public let kdfSaltConstAEADRespHeaderLenKey = "AEAD Resp Header Len Key"
public let kdfSaltConstAEADRespHeaderLenIV = "AEAD Resp Header Len IV"
public let kdfSaltConstAEADRespHeaderPayloadKey = "AEAD Resp Header Key"
public let kdfSaltConstAEADRespHeaderPayloadIV = "AEAD Resp Header IV"
public let kdfSaltConstVMessAEADKDF = "VMess AEAD KDF"
public let kdfSaltConstVMessHeaderPayloadAEADKey = "VMess Header AEAD Key"
public let kdfSaltConstVMessHeaderPayloadAEADIV = "VMess Header AEAD Nonce"
public let kdfSaltConstVMessHeaderPayloadLengthAEADKey = "VMess Header AEAD Key_Length"
public let kdfSaltConstVMessHeaderPayloadLengthAEADIV = "VMess Header AEAD Nonce_Length"

// kdf：VMess AEAD KDF 派生（HMAC-SHA256 多层链）。
// paths 依序为叶子 salt（可含原始字节 authID/nonce）。
public func kdf(key: Array<Byte>, paths: Array<Array<Byte>>): Array<Byte> {
    let vals = ArrayList<Array<Byte>>()
    vals.add(kdfSaltConstVMessAEADKDF.toArray())
    for (p in paths) {
        vals.add(p)
    }
    return kdfSum(vals.toArray(), key)
}

// 链式 HMAC-SHA256 的函数式展开（见文件头注释）。
private func kdfSum(vals: Array<Array<Byte>>, data: Array<Byte>): Array<Byte> {
    if (vals.size == 1) {
        return hmacSHA256(vals[0], data)
    }
    let n = vals.size
    let rest = Array<Array<Byte>>(n - 1, { i => vals[i] })
    let last = vals[n - 1]
    let k = padKey64(last)
    let inner = kdfSum(rest, concatBytes(xorPad(k, 0x36), data))
    return kdfSum(rest, concatBytes(xorPad(k, 0x5c), inner))
}

// HMAC key padding：≤64 字节补零，>64 抛异常（kdf 全部调用场景 key 均 ≤64）。
private func padKey64(key: Array<Byte>): Array<Byte> {
    if (key.size > 64) {
        throw IllegalArgumentException("kdf: key longer than 64 bytes")
    }
    let out = Array<Byte>(64, repeat: 0)
    for (i in 0..key.size) {
        out[i] = key[i]
    }
    return out
}

private func xorPad(key: Array<Byte>, pad: Byte): Array<Byte> {
    let out = Array<Byte>(key.size, repeat: 0)
    for (i in 0..key.size) {
        out[i] = key[i] ^ pad
    }
    return out
}

private func concatBytes(a: Array<Byte>, b: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(a.size + b.size, repeat: 0)
    for (i in 0..a.size) {
        out[i] = a[i]
    }
    for (i in 0..b.size) {
        out[a.size + i] = b[i]
    }
    return out
}

// createAuthID：BE64(time) || random4 || BE32(crc32) → AES(kdf key) 单块加密。
public func createAuthID(cmdKey: Array<Byte>, t: Int64, random4: Array<Byte>): Array<Byte> {
    let buf = Array<Byte>(16, repeat: 0)
    putBE64(buf, 0, UInt64(t))
    for (i in 0..4) {
        buf[8 + i] = random4[i]
    }
    let zero = crc32IEEE(sliceOf(buf, 0, 12))
    buf[12] = UInt8((zero >> 24) & 0xff)
    buf[13] = UInt8((zero >> 16) & 0xff)
    buf[14] = UInt8((zero >> 8) & 0xff)
    buf[15] = UInt8(zero & 0xff)
    let key = kdf(cmdKey, [kdfSaltConstAuthIDEncryptionKey.toArray()])
    let block = AES(sliceOf(key, 0, 16))
    let out = Array<Byte>(16, repeat: 0)
    block.encryptBlock(buf, out)
    return out
}

// sealVMessAEADHeader：authID || GCM(len) || nonce8 || GCM(payload)。
// len 段与 payload 段均以 authID 为 AAD，key/nonce 由 kdf(cmdKey, salt, authID, nonce) 派生。
public func sealVMessAEADHeader(key: Array<Byte>, data: Array<Byte>, t: Int64,
    authRandom4: Array<Byte>, nonce8: Array<Byte>): Array<Byte> {
    let authID = createAuthID(key, t, authRandom4)

    let lens = Array<Byte>(2, repeat: 0)
    lens[0] = UInt8((UInt32(data.size) >> 8) & 0xff)
    lens[1] = UInt8(UInt32(data.size) & 0xff)

    let lenPaths = [kdfSaltConstVMessHeaderPayloadLengthAEADKey.toArray(), authID, nonce8]
    let lenKey = sliceOf(kdf(key, lenPaths), 0, 16)
    let lenNonce = sliceOf(kdf(key, [kdfSaltConstVMessHeaderPayloadLengthAEADIV.toArray(), authID, nonce8]), 0, 12)
    let encLen = GCM(AES(lenKey)).Seal(lenNonce, lens, authID)

    let payKey = sliceOf(kdf(key, [kdfSaltConstVMessHeaderPayloadAEADKey.toArray(), authID, nonce8]), 0, 16)
    let payNonce = sliceOf(kdf(key, [kdfSaltConstVMessHeaderPayloadAEADIV.toArray(), authID, nonce8]), 0, 12)
    let encPay = GCM(AES(payKey)).Seal(payNonce, data, authID)

    let out = ArrayList<Byte>()
    for (b in authID) {
        out.add(b)
    }
    for (b in encLen) {
        out.add(b)
    }
    for (b in nonce8) {
        out.add(b)
    }
    for (b in encPay) {
        out.add(b)
    }
    return out.toArray()
}

func putBE64(buf: Array<Byte>, off: Int64, v: UInt64): Unit {
    for (i in 0..8) {
        buf[off + i] = UInt8((v >> UInt64(56 - i * 8)) & 0xff)
    }
}

func sliceOf(src: Array<Byte>, from: Int64, to: Int64): Array<Byte> {
    let out = Array<Byte>(to - from, repeat: 0)
    for (i in 0..(to - from)) {
        out[i] = src[from + i]
    }
    return out
}

package mutsumi_proto.transport.shadowsocksr

// SSR protocol：origin / auth_sha1_v4。
// 对照 mihomo transport/ssr/protocol（auth_aes128_* 与 auth_chain_* 后续）。

import std.collection.ArrayList
import std.convert.*
import std.time.DateTime

import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.crypto.{AES, HMAC, crc32IEEE, cryptoRand}
import mutsumi_base.common.md5.MD5
import mutsumi_base.common.net
import mutsumi_base.common.sha1.SHA1
import mutsumi_proto.transport.shadowsocks.evpBytesToKey

func be16(out: ArrayList<Byte>, v: Int64): Unit {
    out.add(UInt8((v >> 8) & 0xff))
    out.add(UInt8(v & 0xff))
}

func le16(out: ArrayList<Byte>, v: Int64): Unit {
    out.add(UInt8(v & 0xff))
    out.add(UInt8((v >> 8) & 0xff))
}

func le32(out: ArrayList<Byte>, v: Int64): Unit {
    out.add(UInt8(v & 0xff))
    out.add(UInt8((v >> 8) & 0xff))
    out.add(UInt8((v >> 16) & 0xff))
    out.add(UInt8((v >> 24) & 0xff))
}

func readBE16(b: Array<Byte>, off: Int64): Int64 {
    return (Int64(b[off]) << 8) | Int64(b[off + 1])
}

func readLE16(b: Array<Byte>, off: Int64): Int64 {
    return Int64(b[off]) | (Int64(b[off + 1]) << 8)
}

func readLE32(b: Array<Byte>, off: Int64): Int64 {
    return Int64(b[off]) | (Int64(b[off + 1]) << 8) | (Int64(b[off + 2]) << 16) |
        (Int64(b[off + 3]) << 24)
}

func adler32(data: Array<Byte>): Int64 {
    var a: Int64 = 1
    var b: Int64 = 0
    for (x in data) {
        a = (a + Int64(x)) % 65521
        b = (b + a) % 65521
    }
    return (b << 16) | a
}

func hmacSHA1(key: Array<Byte>, data: Array<Byte>): Array<Byte> {
    let h = HMAC(SHA1(), key)
    h.write(data)
    return h.sum()
}

func getHeadSize(b: Array<Byte>, defaultValue: Int64): Int64 {
    if (b.size < 2) { return defaultValue }
    let headType = Int64(b[0] & 7)
    if (headType == 1) { return 7 }
    if (headType == 4) { return 19 }
    if (headType == 3) { return 4 + Int64(b[1]) }
    return defaultValue
}

func getDataLength(b: Array<Byte>): Int64 {
    var dl = getHeadSize(b, 30) + randInt(32)
    if (Int64(b.size) < dl) { return Int64(b.size) }
    return dl
}

func getRandLen(size: Int64): Int64 {
    if (size > 1200) { return 0 }
    if (size > 400) { return randInt(256) }
    return randInt(512)
}

class ProtoConn <: net.Conn {
    private let raw: net.Conn
    private let proto: SsrProtocol
    private var decoded: ArrayList<Byte> = ArrayList<Byte>()
    private var underDecoded: ArrayList<Byte> = ArrayList<Byte>()

    init(raw: net.Conn, proto: SsrProtocol) {
        this.raw = raw
        this.proto = proto
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        var guard = 0
        while (guard < 16) {
            guard += 1
            if (decoded.size > 0) {
                let n = if (length < decoded.size) { length } else { decoded.size }
                for (i in 0..n) { b[offset + i] = decoded[i] }
                let rest = ArrayList<Byte>()
                for (i in n..decoded.size) { rest.add(decoded[i]) }
                decoded = rest
                return (n, None)
            }
            let buf = Array<Byte>(16384, repeat: 0)
            let (n, e) = raw.Read(buf, 0, buf.size)
            if (e.isSome()) { return (0, e) }
            for (i in 0..n) { underDecoded.add(buf[i]) }
            proto.Decode(decoded, underDecoded)
        }
        return (0, Some(Exception("ssr protocol: decode loop guard")))
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let data = Array<Byte>(length, repeat: 0)
        for (i in 0..length) { data[i] = b[offset + i] }
        let out = ArrayList<Byte>()
        proto.Encode(out, data)
        let we = writeAll(raw, out.toArray(), 0, Int64(out.size))
        if (we.isSome()) { return (0, we) }
        return (length, None)
    }

    public func Close(): Unit {
        raw.Close()
    }

    public func LocalAddr(): net.Addr {
        return raw.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return raw.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        raw.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        raw.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        raw.SetWriteDeadline(t)
    }
}

interface SsrProtocol {
    func Encode(out: ArrayList<Byte>, b: Array<Byte>): Unit
    func Decode(dst: ArrayList<Byte>, src: ArrayList<Byte>): Unit
}

class AuthSha1V4 <: SsrProtocol {
    private let iv: Array<Byte>
    private let key: Array<Byte>
    private let clientId: Array<Byte> = cryptoRand(4)
    private let connectionId: Int64
    private var hasSentHeader: Bool = false
    private var rawTrans: Bool = false

    init(iv: Array<Byte>, key: Array<Byte>) {
        this.iv = iv
        this.key = key
        // 24-bit 非零连接号
        var c = randInt(0xffffff)
        if (c == 0) { c = 1 }
        this.connectionId = c
    }

    func getRandDataLength(size: Int64): Int64 {
        return getRandLen(size)
    }

    func packRandData(out: ArrayList<Byte>, size: Int64): Unit {
        if (size < 128) {
            out.add(UInt8(size + 1))
            for (b in cryptoRand(size)) { out.add(b) }
            return
        }
        out.add(255)
        be16(out, size + 3)
        for (b in cryptoRand(size)) { out.add(b) }
    }

    func putAuthData(out: ArrayList<Byte>): Unit {
        le32(out, DateTime.now().toUnixTimeStamp().toMilliseconds() / 1000)
        for (b in clientId) { out.add(b) }
        le32(out, connectionId)
    }

    func packAuthData(out: ArrayList<Byte>, data: Array<Byte>): Unit {
        let dataLen = Int64(data.size)
        let randLen = getRandDataLength(12 + dataLen)
        var packedLen = 2 + 4 + 3 + randLen + 12 + dataLen + 10
        if (randLen < 128) { packedLen -= 2 }
        let crcData = ArrayList<Byte>()
        be16(crcData, packedLen)
        for (b in "auth_sha1_v4".toArray()) { crcData.add(b) }
        for (b in key) { crcData.add(b) }
        let start = out.size
        be16(out, packedLen)
        le32(out, Int64(crc32IEEE(crcData.toArray())))
        packRandData(out, randLen)
        putAuthData(out)
        for (b in data) { out.add(b) }
        let k = ArrayList<Byte>()
        for (b in iv) { k.add(b) }
        for (b in key) { k.add(b) }
        // 服务端按整包（长度+crc+rand+auth+data）校验 HMAC
        let covered = ArrayList<Byte>()
        var i = start
        while (i < out.size) {
            covered.add(out[i])
            i += 1
        }
        let mac = hmacSHA1(k.toArray(), covered.toArray())
        for (j in 0..10) { out.add(mac[j]) }
    }

    func packData(out: ArrayList<Byte>, data: Array<Byte>): Unit {
        let dataLen = Int64(data.size)
        let randLen = getRandDataLength(dataLen)
        var packedLen = 2 + 2 + 3 + randLen + dataLen + 4
        if (randLen < 128) { packedLen -= 2 }
        let start = out.size
        be16(out, packedLen)
        let lenBytes = Array<Byte>(2, repeat: 0)
        lenBytes[0] = out[start]
        lenBytes[1] = out[start + 1]
        le16(out, Int64(crc32IEEE(lenBytes) & 0xffff))
        packRandData(out, randLen)
        for (b in data) { out.add(b) }
        let covered = ArrayList<Byte>()
        var i = start
        while (i < out.size) {
            covered.add(out[i])
            i += 1
        }
        le32(out, adler32(covered.toArray()))
    }

    public func Encode(out: ArrayList<Byte>, b: Array<Byte>): Unit {
        var buf = b
        if (!hasSentHeader) {
            let dl = getDataLength(buf)
            let head = Array<Byte>(dl, repeat: 0)
            for (i in 0..dl) { head[i] = buf[i] }
            packAuthData(out, head)
            let rest = Array<Byte>(Int64(buf.size) - dl, repeat: 0)
            for (i in 0..rest.size) { rest[i] = buf[dl + i] }
            buf = rest
            hasSentHeader = true
        }
        var off: Int64 = 0
        while (Int64(buf.size) - off > 8100) {
            let chunk = Array<Byte>(8100, repeat: 0)
            for (i in 0..8100) { chunk[i] = buf[off + i] }
            packData(out, chunk)
            off += 8100
        }
        if (off < buf.size) {
            let chunk = Array<Byte>(Int64(buf.size) - off, repeat: 0)
            for (i in 0..chunk.size) { chunk[i] = buf[off + i] }
            packData(out, chunk)
        }
    }

    public func Decode(dst: ArrayList<Byte>, src: ArrayList<Byte>): Unit {
        if (rawTrans) {
            for (b in src) { dst.add(b) }
            src.clear()
            return
        }
        while (src.size > 4) {
            let first = Array<Byte>(2, repeat: 0)
            first[0] = src[0]
            first[1] = src[1]
            let crcCalc = Int64(crc32IEEE(first) & 0xffff)
            if (crcCalc != readLE16(src.toArray(), 2)) {
                rawTrans = true
                src.clear()
                return
            }
            let length = readBE16(src.toArray(), 0)
            if (length >= 8192 || length < 7) {
                rawTrans = true
                src.clear()
                return
            }
            if (length > src.size) { break }
            let full = src.toArray()
            let adlerCovered = Array<Byte>(length - 4, repeat: 0)
            for (i in 0..(length - 4)) { adlerCovered[i] = full[i] }
            if (adler32(adlerCovered) != readLE32(full, length - 4)) {
                rawTrans = true
                src.clear()
                return
            }
            var pos = Int64(full[4])
            if (pos < 255) {
                pos += 4
            } else {
                pos = readBE16(full, 5) + 4
            }
            var i = pos
            while (i < length - 4) {
                dst.add(full[i])
                i += 1
            }
            let rest = ArrayList<Byte>()
            var j = length
            while (j < src.size) {
                rest.add(src[j])
                j += 1
            }
            src.clear()
            for (b in rest) { src.add(b) }
        }
    }
}

public func NewProtocolConn(name: String, raw: net.Conn, iv: Array<Byte>, key: Array<Byte>,
    param: String): (Option<net.Conn>, Option<Exception>) {
    let n = name.replace("_compatible", "")
    if (n == "" || n == "origin") {
        return (Some(raw), None)
    }
    if (n == "auth_sha1_v4") {
        return (Some(ProtoConn(raw, AuthSha1V4(iv, key))), None)
    }
    if (n == "auth_aes128_md5" || n == "auth_aes128_sha1") {
        return (Some(ProtoConn(raw, AuthAes128(iv, key, n, param))), None)
    }
    return (None, Some(Exception("shadowsocksr: protocol ${name} is not implemented yet")))
}
// ===== auth_aes128_md5 / auth_aes128_sha1 =====

func hmacMD5Fn(key: Array<Byte>, data: Array<Byte>): Array<Byte> {
    let h = HMAC(MD5(), key)
    h.write(data)
    return h.sum()
}

func sha1Sum(data: Array<Byte>): Array<Byte> {
    let h = SHA1()
    h.write(data)
    return h.finish()
}

func md5Sum(data: Array<Byte>): Array<Byte> {
    let h = MD5()
    h.write(data)
    return h.finish()
}

class AuthAes128 <: SsrProtocol {
    private let iv: Array<Byte>
    private let key: Array<Byte>
    private let salt: String
    private let useSHA1: Bool
    private let clientId: Array<Byte> = cryptoRand(4)
    private let connectionId: Int64
    private let userKey: Array<Byte>
    private let userId: Array<Byte>
    private var hasSentHeader: Bool = false
    private var rawTrans: Bool = false
    private var packId: Int64 = 1
    private var recvId: Int64 = 1

    init(iv: Array<Byte>, key: Array<Byte>, name: String, param: String) {
        this.iv = iv
        this.key = key
        this.useSHA1 = name.contains("sha1")
        this.salt = if (this.useSHA1) { "auth_aes128_sha1" } else { "auth_aes128_md5" }
        var c = randInt(0xffffff)
        if (c == 0) { c = 1 }
        this.connectionId = c
        var uk = key
        var uid = cryptoRand(4)
        let parts = param.split(":")
        if (parts.size > 1) {
            if (let Some(v) <- Int64.tryParse(parts[0])) {
                let ub = Array<Byte>(4, repeat: 0)
                ub[0] = UInt8(v & 0xff)
                ub[1] = UInt8((v >> 8) & 0xff)
                ub[2] = UInt8((v >> 16) & 0xff)
                ub[3] = UInt8((v >> 24) & 0xff)
                uid = ub
                let pw = parts[1].toArray()
                uk = if (this.useSHA1) { sha1Sum(pw) } else { md5Sum(pw) }
            }
        }
        this.userKey = uk
        this.userId = uid
    }

    func hmac(data: Array<Byte>, key: Array<Byte>): Array<Byte> {
        return if (useSHA1) { hmacSHA1(key, data) } else { hmacMD5Fn(key, data) }
    }

    func putEncrypted(out: ArrayList<Byte>, packedLen: Int64, randLen: Int64): Unit {
        let block = Array<Byte>(16, repeat: 0)
        let ts = DateTime.now().toUnixTimeStamp().toMilliseconds() / 1000
        block[0] = UInt8(ts & 0xff)
        block[1] = UInt8((ts >> 8) & 0xff)
        block[2] = UInt8((ts >> 16) & 0xff)
        block[3] = UInt8((ts >> 24) & 0xff)
        for (i in 0..4) { block[4 + i] = clientId[i] }
        block[8] = UInt8(connectionId & 0xff)
        block[9] = UInt8((connectionId >> 8) & 0xff)
        block[10] = UInt8((connectionId >> 16) & 0xff)
        block[11] = UInt8((connectionId >> 24) & 0xff)
        block[12] = UInt8(packedLen & 0xff)
        block[13] = UInt8((packedLen >> 8) & 0xff)
        block[14] = UInt8(randLen & 0xff)
        block[15] = UInt8((randLen >> 8) & 0xff)
        let cipherKey = evpBytesToKey(StdEncoding.encode(userKey) + salt, 16)
        let aes = AES(cipherKey)
        let enc = Array<Byte>(16, repeat: 0)
        aes.encryptBlock(block, enc)
        for (b in enc) { out.add(b) }
    }

    func packRandDataLE(out: ArrayList<Byte>, size: Int64): Unit {
        if (size < 128) {
            out.add(UInt8(size + 1))
            for (b in cryptoRand(size)) { out.add(b) }
            return
        }
        out.add(255)
        le16(out, size + 3)
        for (b in cryptoRand(size)) { out.add(b) }
    }

    func randLenAuth(size: Int64): Int64 {
        if (size > 400) { return randInt(512) }
        return randInt(1024)
    }

    func randLenData(dataLen: Int64, fullLen: Int64): Int64 {
        let overhead = 9
        if (fullLen >= 32 * 1024 - overhead) { return 0 }
        let revCost = 1460 - dataLen - 9
        if (revCost == 0) { return 0 }
        if (revCost < 0) {
            if (revCost > -1460) { return randInt(revCost + 1460) }
            return randInt(32)
        }
        if (dataLen > 900) { return randInt(revCost) }
        return randInt(revCost)
    }

    func packAuthData(out: ArrayList<Byte>, data: Array<Byte>): Unit {
        if (data.size == 0) { return }
        let dataLen = Int64(data.size)
        let randLen = randLenAuth(dataLen)
        let packedLen = 7 + 4 + 16 + 4 + randLen + dataLen + 4
        let macKey = ArrayList<Byte>()
        for (b in iv) { macKey.add(b) }
        for (b in key) { macKey.add(b) }
        let start = out.size
        out.add(cryptoRand(1)[0])
        let covered = ArrayList<Byte>()
        for (b in out) { covered.add(b) }
        let h1 = hmac(covered.toArray(), macKey.toArray())
        for (i in 0..6) { out.add(h1[i]) }
        for (b in userId) { out.add(b) }
        putEncrypted(out, packedLen, randLen)
        let mid = ArrayList<Byte>()
        var i = start + 7
        while (i < out.size) { mid.add(out[i]); i += 1 }
        let h2 = hmac(mid.toArray(), macKey.toArray())
        for (j in 0..4) { out.add(h2[j]) }
        for (b in cryptoRand(randLen)) { out.add(b) }
        for (b in data) { out.add(b) }
        let all = ArrayList<Byte>()
        for (b in out) { all.add(b) }
        let h3 = hmac(all.toArray(), userKey)
        for (j in 0..4) { out.add(h3[j]) }
    }

    func packData(out: ArrayList<Byte>, data: Array<Byte>, fullLen: Int64): Unit {
        let dataLen = Int64(data.size)
        let randLen = randLenData(dataLen, fullLen)
        var packedLen = 2 + 2 + 3 + randLen + dataLen + 4
        if (randLen < 128) { packedLen -= 2 }
        let macKey = ArrayList<Byte>()
        for (b in userKey) { macKey.add(b) }
        le32(macKey, packId)
        packId += 1
        let start = out.size
        le16(out, packedLen)
        let lb = Array<Byte>(2, repeat: 0)
        lb[0] = out[start]
        lb[1] = out[start + 1]
        let h1 = hmac(lb, macKey.toArray())
        for (i in 0..2) { out.add(h1[i]) }
        packRandDataLE(out, randLen)
        for (b in data) { out.add(b) }
        let covered = ArrayList<Byte>()
        var i = start
        while (i < out.size) { covered.add(out[i]); i += 1 }
        let h2 = hmac(covered.toArray(), macKey.toArray())
        for (j in 0..4) { out.add(h2[j]) }
    }

    public func Encode(out: ArrayList<Byte>, b: Array<Byte>): Unit {
        var buf = b
        let fullLen = Int64(b.size)
        if (!hasSentHeader) {
            let dl = getDataLength(buf)
            let head = Array<Byte>(dl, repeat: 0)
            for (i in 0..dl) { head[i] = buf[i] }
            packAuthData(out, head)
            let rest = Array<Byte>(Int64(buf.size) - dl, repeat: 0)
            for (i in 0..rest.size) { rest[i] = buf[dl + i] }
            buf = rest
            hasSentHeader = true
        }
        var off: Int64 = 0
        while (Int64(buf.size) - off > 8100) {
            let chunk = Array<Byte>(8100, repeat: 0)
            for (i in 0..8100) { chunk[i] = buf[off + i] }
            packData(out, chunk, fullLen)
            off += 8100
        }
        if (off < buf.size) {
            let chunk = Array<Byte>(Int64(buf.size) - off, repeat: 0)
            for (i in 0..chunk.size) { chunk[i] = buf[off + i] }
            packData(out, chunk, fullLen)
        }
    }

    public func Decode(dst: ArrayList<Byte>, src: ArrayList<Byte>): Unit {
        if (rawTrans) {
            for (b in src) { dst.add(b) }
            src.clear()
            return
        }
        while (src.size > 4) {
            let macKey = ArrayList<Byte>()
            for (b in userKey) { macKey.add(b) }
            le32(macKey, recvId)
            let arr = src.toArray()
            let first2 = Array<Byte>(2, repeat: 0)
            first2[0] = arr[0]
            first2[1] = arr[1]
            let h1 = hmac(first2, macKey.toArray())
            if (h1[0] != arr[2] || h1[1] != arr[3]) {
                rawTrans = true
                src.clear()
                return
            }
            let length = readLE16(arr, 0)
            if (length >= 8192 || length < 7) {
                rawTrans = true
                src.clear()
                return
            }
            if (length > src.size) { break }
            let cov = Array<Byte>(length - 4, repeat: 0)
            for (i in 0..(length - 4)) { cov[i] = arr[i] }
            let h2 = hmac(cov, macKey.toArray())
            var ok = true
            for (i in 0..4) { if (h2[i] != arr[length - 4 + i]) { ok = false } }
            if (!ok) {
                rawTrans = true
                src.clear()
                return
            }
            recvId += 1
            var pos = Int64(arr[4])
            if (pos < 255) {
                pos += 4
            } else {
                pos = readLE16(arr, 5) + 4
            }
            var i = pos
            while (i < length - 4) { dst.add(arr[i]); i += 1 }
            let rest = ArrayList<Byte>()
            var j = length
            while (j < src.size) { rest.add(src[j]); j += 1 }
            src.clear()
            for (b in rest) { src.add(b) }
        }
    }
}

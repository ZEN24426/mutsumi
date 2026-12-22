package mutsumi_proto.transport.shadowsocks

// 对齐 sing-shadowsocks shadowaead_2022（TCP 客户端 + 服务端 + EIH）：
// 方法：2022-blake3-aes-128-gcm / aes-256-gcm / chacha20-poly1305。
// 会话子键：BLAKE3 derive_key("shadowsocks 2022 session subkey", psk||salt)。
// 握手：salt + [EIH×N] + Seal(fixed[0][epoch8][varLen2]) + Seal(variable[addr][padLen2][pad][payload?])
// 流：shadowaead 分块（2B 长度 + Seal），nonce 逐块小端 +1。
// 范围：TCP 客户端（SS2022Dial）与服务端（SS2022Accept）；UDP（udpSession）[-]；
//   服务端未做 salt 重放过滤（上游 replay.Filter 60s）[-]。

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.crypto.{AES, AEAD, ChaCha20Poly1305, GCM, SHA256, blake3DeriveKey,
    blake3Sum512, cryptoRand}
import mutsumi_base.common.io
import mutsumi_base.common.net

let maxPacketSize2022: Int64 = 65535
let maxPaddingLength2022: Int64 = 900
let headerTypeClient: Byte = 0
let headerTypeServer: Byte = 1

func nowSec(): Int64 {
    return DateTime.now().toUnixTimeStamp().toSeconds()
}

// Method2022：2022-blake3 方法（密钥/构造器/PSK 列表/身份哈希）。
public class Method2022 {
    public let Name: String
    public let KeySaltLength: Int64
    let pskList: Array<Array<Byte>>
    let pskHash: Array<Byte>
    let useChacha: Bool

    init(name: String, keySaltLength: Int64, pskList: Array<Array<Byte>>,
        pskHash: Array<Byte>, useChacha: Bool) {
        this.Name = name
        this.KeySaltLength = keySaltLength
        this.pskList = pskList
        this.pskHash = pskHash
        this.useChacha = useChacha
    }

    func Constructor(key: Array<Byte>): AEAD {
        if (useChacha) {
            return ChaCha20Poly1305(key)
        }
        return GCM(AES(key))
    }
}

func ss2022Sha256(key: Array<Byte>, len: Int64): Array<Byte> {
    let h = SHA256()
    h.write(key)
    let full = h.finish()
    let out = Array<Byte>(len, repeat: 0)
    out[0..len] = full[0..len]
    return out
}

// SessionKey2022：psk || salt → BLAKE3 derive_key。
public func SessionKey2022(psk: Array<Byte>, salt: Array<Byte>, keyLen: Int64): Array<Byte> {
    let material = Array<Byte>(psk.size + salt.size, repeat: 0)
    material[0..psk.size] = psk[0..psk.size]
    material[psk.size..material.size] = salt[0..salt.size]
    return blake3DeriveKey("shadowsocks 2022 session subkey", material, keyLen)
}

// NewSS2022WithPassword：method + password（base64，可含 ':' 分隔 iPSK:uPSK）。
public func NewSS2022WithPassword(method: String, password: String): (Option<Method2022>, Option<Exception>) {
    if (password == "") {
        return (None, Some(Exception("missing psk")))
    }
    var keySaltLength: Int64 = 0
    var useChacha = false
    match (method) {
        case "2022-blake3-aes-128-gcm" =>
            keySaltLength = 16
        case "2022-blake3-aes-256-gcm" =>
            keySaltLength = 32
        case "2022-blake3-chacha20-poly1305" =>
            keySaltLength = 32
            useChacha = true
        case _ =>
            return (None, Some(Exception("unsupported 2022 method: ${method}")))
    }
    let parts = password.split(":")
    if (useChacha && parts.size > 1) {
        return (None, Some(Exception("chacha20-poly1305 does not support multi-user psk")))
    }
    let pskList = Array<Array<Byte>>(parts.size, repeat: Array<Byte>(0, repeat: 0))
    for (i in 0..parts.size) {
        let kb = try {
            StdEncoding.decode(parts[i])
        } catch (e: Exception) {
            return (None, Some(Exception("decode key: ${e.message}")))
        }
        if (kb.size < keySaltLength) {
            return (None, Some(Exception("shadowsocks: bad key")))
        }
        pskList[i] = if (kb.size > keySaltLength) { ss2022Sha256(kb, keySaltLength) } else { kb }
    }
    // EIH 校验块：psk_i (i>=1) 的 BLAKE3-512 前 16 字节
    let hashLen = (parts.size - 1) * 16
    let pskHash = Array<Byte>(hashLen, repeat: 0)
    for (i in 0..(parts.size - 1)) {
        let h = blake3Sum512(pskList[i + 1])
        pskHash[i * 16..(i * 16 + 16)] = h[0..16]
    }
    return (Some(Method2022(method, keySaltLength, pskList, pskHash, useChacha)), None)
}

func beU16Read(b: Array<Byte>, off: Int64): Int64 {
    return (Int64(b[off]) << 8) | Int64(b[off + 1])
}

func beU64Read(b: Array<Byte>, off: Int64): UInt64 {
    var v: UInt64 = 0
    for (i in 0..8) {
        v = (v << 8) | UInt64(b[off + i])
    }
    return v
}

func beU64Bytes(v: UInt64): Array<Byte> {
    let b = Array<Byte>(8, repeat: 0)
    for (i in 0..8) {
        b[i] = UInt8((v >> UInt64(56 - 8 * i)) & 0xff)
    }
    return b
}

func beU16Bytes(v: Int64): Array<Byte> {
    let b = Array<Byte>(2, repeat: 0)
    b[0] = UInt8((UInt32(v) >> 8) & 0xff)
    b[1] = UInt8(UInt32(v) & 0xff)
    return b
}

func compareBytes(a: Array<Byte>, b: Array<Byte>): Int64 {
    let n = if (a.size < b.size) { a.size } else { b.size }
    for (i in 0..n) {
        if (a[i] != b[i]) {
            return if (a[i] < b[i]) { -1 } else { 1 }
        }
    }
    if (a.size == b.size) {
        return 0
    }
    return if (a.size < b.size) { -1 } else { 1 }
}

func incNonce2022(nonce: Array<Byte>): Unit {
    for (i in 0..nonce.size) {
        nonce[i] = UInt8((UInt32(nonce[i]) + 1) & 0xff)
        if (nonce[i] != 0) {
            return
        }
    }
}

func writeAll2022(conn: net.Conn, data: Array<Byte>): Option<Exception> {
    var off: Int64 = 0
    while (off < data.size) {
        let (n, err) = conn.Write(data, off, data.size - off)
        if (err.isSome()) {
            return err
        }
        if (n <= 0) {
            return Some(Exception("shadowsocks 2022: short write"))
        }
        off += n
    }
    return None
}

// Writer2022：分块 [len BE16][Seal(payload)]；nonce 每 Seal 后自增。
class Writer2022 {
    private let w: net.Conn
    private let aead: AEAD
    private let nonce: Array<Byte>
    private let mux: Mutex

    init(w: net.Conn, aead: AEAD, nonce: Array<Byte>) {
        this.w = w
        this.aead = aead
        this.nonce = nonce
        this.mux = Mutex()
    }

    func Write(payload: Array<Byte>): (Int64, Option<Exception>) {
        mux.lock()
        try {
            var off: Int64 = 0
            while (off < payload.size) {
                var n = payload.size - off
                if (n > maxPacketSize2022) {
                    n = maxPacketSize2022
                }
                let chunk = payload[off..(off + n)]
                let lenB = beU16Bytes(n)
                let sealedLen = aead.Seal(nonce, lenB, Array<Byte>(0, repeat: 0))
                incNonce2022(nonce)
                let sealedPay = aead.Seal(nonce, chunk, Array<Byte>(0, repeat: 0))
                incNonce2022(nonce)
                let out = Array<Byte>(sealedLen.size + sealedPay.size, repeat: 0)
                out[0..sealedLen.size] = sealedLen[0..sealedLen.size]
                out[sealedLen.size..out.size] = sealedPay[0..sealedPay.size]
                let werr = writeAll2022(w, out)
                if (werr.isSome()) {
                    return (off, werr)
                }
                off += n
            }
            return (payload.size, None)
        } finally {
            mux.unlock()
        }
    }
}

// Reader2022：读分块并解密（缓存单块余量）。
class Reader2022 {
    private let r: net.Conn
    private let aead: AEAD
    private let nonce: Array<Byte>
    private var buf: Option<Array<Byte>>
    private var offset: Int64

    init(r: net.Conn, aead: AEAD, nonce: Array<Byte>) {
        this.r = r
        this.aead = aead
        this.nonce = nonce
        this.buf = None
        this.offset = 0
    }

    // ReadRaw：读取定长直接密封块（握手固定/首载荷块，无长度前缀）。
    func ReadRaw(plainLen: Int64): (Array<Byte>, Option<Exception>) {
        let tag = aead.Overhead()
        let sealed = Array<Byte>(plainLen + tag, repeat: 0)
        let (_, e) = io.ReadFull(r, sealed, 0, sealed.size)
        if (e.isSome()) {
            return (Array<Byte>(0, repeat: 0), e)
        }
        let (plain, oe) = aead.Open(nonce, sealed, Array<Byte>(0, repeat: 0))
        incNonce2022(nonce)
        if (oe.isSome()) {
            return (Array<Byte>(0, repeat: 0), oe)
        }
        return (plain, None)
    }

    // Seed：注入首块明文（握手响应中的首载荷）。
    func Seed(chunk: Array<Byte>): Unit {
        if (chunk.size > 0) {
            buf = Some(chunk)
            offset = 0
        }
    }

    // ReadChunk：读一个完整明文块（流分帧：Seal(len2) + Seal(payload)）。
    func ReadChunk(): (Array<Byte>, Option<Exception>) {
        let tag = aead.Overhead()
        let sealedLen = Array<Byte>(2 + tag, repeat: 0)
        let (_, e1) = io.ReadFull(r, sealedLen, 0, sealedLen.size)
        if (e1.isSome()) {
            return (Array<Byte>(0, repeat: 0), e1)
        }
        let (lenPlain, oe) = aead.Open(nonce, sealedLen, Array<Byte>(0, repeat: 0))
        incNonce2022(nonce)
        if (oe.isSome() || lenPlain.size < 2) {
            if (oe.isSome()) {
                return (Array<Byte>(0, repeat: 0), oe)
            }
            return (Array<Byte>(0, repeat: 0), Some(Exception("shadowsocks 2022: short length chunk")))
        }
        let len = beU16Read(lenPlain, 0)
        let sealedPay = Array<Byte>(len + tag, repeat: 0)
        let (_, e2) = io.ReadFull(r, sealedPay, 0, sealedPay.size)
        if (e2.isSome()) {
            return (Array<Byte>(0, repeat: 0), e2)
        }
        let (plain, oe2) = aead.Open(nonce, sealedPay, Array<Byte>(0, repeat: 0))
        incNonce2022(nonce)
        if (oe2.isSome()) {
            return (Array<Byte>(0, repeat: 0), oe2)
        }
        return (plain, None)
    }

    func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (let Some(data) <- buf) {
            let avail = data.size - this.offset
            let n = if (length < avail) { length } else { avail }
            b[offset..(offset + n)] = data[this.offset..(this.offset + n)]
            this.offset += n
            if (this.offset == data.size) {
                this.buf = None
            }
            return (n, None)
        }
        let (chunk, err) = ReadChunk()
        if (err.isSome()) {
            return (0, err)
        }
        let n = if (length < chunk.size) { length } else { chunk.size }
        b[offset..(offset + n)] = chunk[0..n]
        if (n < chunk.size) {
            this.offset = n
            this.buf = Some(chunk)
        }
        return (n, None)
    }
}

// ClientConn2022：2022 TCP 客户端连接（握手已发；读向惰性读响应头）。
public class ClientConn2022 <: net.Conn {
    private let conn: net.Conn
    private let method: Method2022
    private let requestSalt: Array<Byte>
    private let writer: Writer2022
    private var reader: Option<Reader2022>

    init(conn: net.Conn, method: Method2022, requestSalt: Array<Byte>, writer: Writer2022) {
        this.conn = conn
        this.method = method
        this.requestSalt = requestSalt
        this.writer = writer
        this.reader = None
    }

    private func readResponse(): Option<Exception> {
        if (reader.isSome()) {
            return None
        }
        let keyLen = method.KeySaltLength
        let salt = Array<Byte>(keyLen, repeat: 0)
        let (_, e0) = io.ReadFull(conn, salt, 0, keyLen)
        if (e0.isSome()) {
            return e0
        }
        let key = SessionKey2022(method.pskList[method.pskList.size - 1], salt, keyLen)
        let aead = method.Constructor(key)
        let nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
        let rd = Reader2022(conn, aead, nonce)
        // 固定块：Seal([type][epoch8][requestSalt][payloadLen2])，无长度前缀
        let fixedLen = 1 + 8 + keyLen + 2
        let (fixed, e1) = rd.ReadRaw(fixedLen)
        if (e1.isSome()) {
            return e1
        }
        if (fixed.size != fixedLen) {
            return Some(Exception("shadowsocks 2022: short fixed response"))
        }
        if (fixed[0] != headerTypeServer) {
            return Some(Exception("shadowsocks 2022: bad header type ${fixed[0]}"))
        }
        let epoch = Int64(beU64Read(fixed, 1))
        let diff = nowSec() - epoch
        let absDiff = if (diff < 0) { -diff } else { diff }
        if (absDiff > 30) {
            return Some(Exception("shadowsocks 2022: bad timestamp ${epoch}"))
        }
        let reqSalt = fixed[9..(9 + keyLen)]
        if (compareBytes(reqSalt, requestSalt) > 0) {
            return Some(Exception("shadowsocks 2022: bad request salt"))
        }
        let payloadLen = beU16Read(fixed, 9 + keyLen)
        // 首载荷块（服务端首个下行数据；payloadLen=0 时无此块）
        if (payloadLen > 0) {
            let (initData, e2) = rd.ReadRaw(payloadLen)
            if (e2.isSome()) {
                return e2
            }
            rd.Seed(initData)
        }
        reader = Some(rd)
        return None
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let err = readResponse()
        if (err.isSome()) {
            return (0, err)
        }
        return reader.getOrThrow().Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let chunk = Array<Byte>(length, repeat: 0)
        chunk[0..length] = b[offset..(offset + length)]
        return writer.Write(chunk)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// SS2022Dial：完成 2022 客户端握手（TCP），target 为 SOCKS5 地址字节。
public func SS2022Dial(conn: net.Conn, method: Method2022,
    target: Array<Byte>): (Option<net.Conn>, Option<Exception>) {
    let keyLen = method.KeySaltLength
    let salt = cryptoRand(keyLen)
    let key = SessionKey2022(method.pskList[method.pskList.size - 1], salt, keyLen)
    let aead = method.Constructor(key)
    let nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
    let out = ArrayList<Byte>()
    for (b in salt) {
        out.add(b)
    }
    // EIH（多 PSK：iPSK 身份 + uPSK 子键）
    if (method.pskList.size > 1) {
        let pskLen = method.pskList.size
        for (i in 0..pskLen) {
            let psk = method.pskList[i]
            let mat = Array<Byte>(keyLen * 2, repeat: 0)
            mat[0..keyLen] = psk[0..keyLen]
            mat[keyLen..(keyLen * 2)] = salt[0..keyLen]
            let idKey = blake3DeriveKey("shadowsocks 2022 identity subkey", mat, keyLen)
            let ph = method.pskHash[i * 16..(i * 16 + 16)]
            let block = Array<Byte>(16, repeat: 0)
            AES(idKey).encryptBlock(ph, block)
            for (b in block) {
                out.add(b)
            }
            if (i == pskLen - 2) {
                break
            }
        }
    }
    // 固定块：type + epoch8 + 变量块长度2
    let paddingLen = cryptoRandU16(1, maxPaddingLength2022)
    let varLen = target.size + 2 + paddingLen
    let fixed = Array<Byte>(11, repeat: 0)
    fixed[0] = headerTypeClient
    let epochB = beU64Bytes(UInt64(nowSec()))
    fixed[1..9] = epochB[0..8]
    let varLenB = beU16Bytes(varLen)
    fixed[9] = varLenB[0]
    fixed[10] = varLenB[1]
    let sealedFixed = aead.Seal(nonce, fixed, Array<Byte>(0, repeat: 0))
    incNonce2022(nonce)
    for (b in sealedFixed) {
        out.add(b)
    }
    // 变量块：addrport + padLen2 + padding
    let variable = Array<Byte>(varLen, repeat: 0)
    variable[0..target.size] = target[0..target.size]
    let padLenB = beU16Bytes(paddingLen)
    variable[target.size] = padLenB[0]
    variable[target.size + 1] = padLenB[1]
    // padding 零填充（对照上游 buf.Extend 语义）
    let sealedVar = aead.Seal(nonce, variable, Array<Byte>(0, repeat: 0))
    incNonce2022(nonce)
    for (b in sealedVar) {
        out.add(b)
    }
    let data = out.toArray()
    let werr = writeAll2022(conn, data)
    if (werr.isSome()) {
        return (None, werr)
    }
    let writer = Writer2022(conn, aead, nonce)
    return (Some(ClientConn2022(conn, method, salt, writer)), None)
}

// cryptoRandU16：均匀取 [min,max]（含端点）。
func cryptoRandU16(min: Int64, max: Int64): Int64 {
    if (max <= min) {
        return min
    }
    let span = max - min + 1
    let b = cryptoRand(8)
    var v: UInt64 = 0
    for (i in 0..8) {
        v = (v << 8) | UInt64(b[i])
    }
    return min + Int64(v % UInt64(span))
}

// NormalizePSK2022：密钥长度归一（>keyLen → SHA256 截断；< → bad key）。
public func NormalizePSK2022(key: Array<Byte>, keyLen: Int64): (Array<Byte>, Option<Exception>) {
    if (key.size < keyLen) {
        return (Array<Byte>(0, repeat: 0), Some(Exception("shadowsocks: bad key")))
    }
    if (key.size > keyLen) {
        return (ss2022Sha256(key, keyLen), None)
    }
    return (key, None)
}

// SS2022User：服务端多用户条目（name + 归一化 uPSK）。
public class SS2022User {
    public let Name: String
    public let Psk: Array<Byte>

    public init(name: String, psk: Array<Byte>) {
        this.Name = name
        this.Psk = psk
    }
}

// SS2022Accepted：服务端握手结果（解出的目标地址 + 用户标签）。
public class SS2022Accepted {
    public let Conn: net.Conn
    public let Target: Array<Byte>
    public let User: String

    init(conn: net.Conn, target: Array<Byte>, user: String) {
        this.Conn = conn
        this.Target = target
        this.User = user
    }
}

// ServerConn2022：服务端连接；首写时发 salt + 响应固定块（首载荷）+ 续流分块。
class ServerConn2022 <: net.Conn {
    private let conn: net.Conn
    private let method: Method2022
    private let uPSK: Array<Byte>
    private let requestSalt: Array<Byte>
    private let reader: Reader2022
    private var writer: Option<Writer2022>

    init(conn: net.Conn, method: Method2022, uPSK: Array<Byte>, requestSalt: Array<Byte>,
        reader: Reader2022) {
        this.conn = conn
        this.method = method
        this.uPSK = uPSK
        this.requestSalt = requestSalt
        this.reader = reader
        this.writer = None
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return reader.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        if (let Some(w) <- writer) {
            let chunk = Array<Byte>(length, repeat: 0)
            chunk[0..length] = b[offset..(offset + length)]
            return w.Write(chunk)
        }
        let keyLen = method.KeySaltLength
        let sSalt = cryptoRand(keyLen)
        let key = SessionKey2022(uPSK, sSalt, keyLen)
        let aead = method.Constructor(key)
        let nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
        let fixedLen = 1 + 8 + keyLen + 2
        let fixed = Array<Byte>(fixedLen, repeat: 0)
        fixed[0] = headerTypeServer
        let epochB = beU64Bytes(UInt64(nowSec()))
        fixed[1..9] = epochB[0..8]
        fixed[9..(9 + keyLen)] = requestSalt[0..keyLen]
        let plB = beU16Bytes(length)
        fixed[(9 + keyLen)] = plB[0]
        fixed[(10 + keyLen)] = plB[1]
        let payload = Array<Byte>(length, repeat: 0)
        payload[0..length] = b[offset..(offset + length)]
        let sealedFixed = aead.Seal(nonce, fixed, Array<Byte>(0, repeat: 0))
        incNonce2022(nonce)
        let sealedPay = aead.Seal(nonce, payload, Array<Byte>(0, repeat: 0))
        incNonce2022(nonce)
        let out = Array<Byte>(keyLen + sealedFixed.size + sealedPay.size, repeat: 0)
        out[0..keyLen] = sSalt[0..keyLen]
        out[keyLen..(keyLen + sealedFixed.size)] = sealedFixed[0..sealedFixed.size]
        out[(keyLen + sealedFixed.size)..out.size] = sealedPay[0..sealedPay.size]
        let werr = writeAll2022(conn, out)
        if (werr.isSome()) {
            return (0, werr)
        }
        writer = Some(Writer2022(conn, aead, nonce))
        return (length, None)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// SS2022ReplayFilter：TCP 握手 salt 重放过滤（对照上游 replay.NewSimple(60s)）。
public class SS2022ReplayFilter {
    private let mux: Mutex
    private let seen: HashMap<String, Int64>

    public init() {
        this.mux = Mutex()
        this.seen = HashMap<String, Int64>()
    }

    public func CheckAndAdd(salt: Array<Byte>): Bool {
        let key = hexSalt2022(salt)
        mux.lock()
        try {
            let now = nowSec()
            if (seen.size > 4096) {
                let rm = ArrayList<String>()
                for (k in seen.keys()) {
                    if (now - seen.get(k).getOrThrow() >= 60) {
                        rm.add(k)
                    }
                }
                for (k in rm) {
                    seen.remove(k)
                }
            }
            match (seen.get(key)) {
                case Some(ts) =>
                    if (now - ts < 60) {
                        return false
                    }
                    seen.remove(key)
                    seen.add(key, now)
                    return true
                case None =>
                    seen.add(key, now)
                    return true
            }
        } finally {
            mux.unlock()
        }
    }
}

func hexSalt2022(salt: Array<Byte>): String {
    let out = Array<Byte>(salt.size * 2, repeat: 0)
    for (i in 0..salt.size) {
        let hi = (UInt32(salt[i]) >> 4) & 0xf
        let lo = UInt32(salt[i]) & 0xf
        out[i * 2] = UInt8(if (hi < 10) { hi + 48 } else { hi + 87 })
        out[i * 2 + 1] = UInt8(if (lo < 10) { lo + 48 } else { lo + 87 })
    }
    return String.fromUtf8(out)
}

// SS2022Accept：服务端握手（salt + 可选 EIH + 请求固定/变量块）。
// users 非空=多用户（method 的 psk 为 iPSK）；空=单用户（psk 直用）。
// replay 非空时对 salt 做 60s 重放过滤。
public func SS2022Accept(conn: net.Conn, method: Method2022,
    users: Array<SS2022User>,
    replay!: Option<SS2022ReplayFilter> = None): (Option<SS2022Accepted>, Option<Exception>) {
    let keyLen = method.KeySaltLength
    let salt = Array<Byte>(keyLen, repeat: 0)
    let (_, e0) = io.ReadFull(conn, salt, 0, keyLen)
    if (e0.isSome()) {
        return (None, e0)
    }
    if (let Some(f) <- replay) {
        if (!f.CheckAndAdd(salt)) {
            return (None, Some(Exception("shadowsocks 2022: salt not unique")))
        }
    }
    var uPSK = method.pskList[0]
    var userName = ""
    if (users.size > 0) {
        let eih = Array<Byte>(16, repeat: 0)
        let (_, e1) = io.ReadFull(conn, eih, 0, 16)
        if (e1.isSome()) {
            return (None, e1)
        }
        let mat = Array<Byte>(keyLen * 2, repeat: 0)
        mat[0..keyLen] = method.pskList[0][0..keyLen]
        mat[keyLen..(keyLen * 2)] = salt[0..keyLen]
        let idKey = blake3DeriveKey("shadowsocks 2022 identity subkey", mat, keyLen)
        let dec = Array<Byte>(16, repeat: 0)
        AES(idKey).decryptBlock(eih, dec)
        var matched = false
        for (u in users) {
            let h = blake3Sum512(u.Psk)
            if (compareBytes(h[0..16], dec) == 0) {
                uPSK = u.Psk
                userName = u.Name
                matched = true
                break
            }
        }
        if (!matched) {
            return (None, Some(Exception("shadowsocks 2022: no matching user")))
        }
    }
    let sk = SessionKey2022(uPSK, salt, keyLen)
    let aead = method.Constructor(sk)
    let nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
    let rd = Reader2022(conn, aead, nonce)
    let (fixed, e2) = rd.ReadRaw(1 + 8 + 2)
    if (e2.isSome()) {
        return (None, e2)
    }
    if (fixed.size != 11 || fixed[0] != headerTypeClient) {
        return (None, Some(Exception("shadowsocks 2022: bad request header")))
    }
    let epoch = Int64(beU64Read(fixed, 1))
    let diff = nowSec() - epoch
    let absDiff = if (diff < 0) { -diff } else { diff }
    if (absDiff > 30) {
        return (None, Some(Exception("shadowsocks 2022: bad timestamp ${epoch}")))
    }
    let vlen = beU16Read(fixed, 9)
    let (variable, e3) = rd.ReadRaw(vlen)
    if (e3.isSome()) {
        return (None, e3)
    }
    let (t, terr) = ParseSocksTarget(variable)
    if (terr.isSome()) {
        return (None, terr)
    }
    let addrLen = variable.size - t.Rest.size
    if (t.Rest.size < 2) {
        return (None, Some(Exception("shadowsocks 2022: short request")))
    }
    let padLen = beU16Read(t.Rest, 0)
    if (t.Rest.size < 2 + padLen) {
        return (None, Some(Exception("shadowsocks 2022: bad padding")))
    }
    let trailing = t.Rest[(2 + padLen)..t.Rest.size]
    rd.Seed(trailing)
    let target = Array<Byte>(addrLen, repeat: 0)
    target[0..addrLen] = variable[0..addrLen]
    let sc = ServerConn2022(conn, method, uPSK, salt, rd)
    return (Some(SS2022Accepted(sc, target, userName)), None)
}
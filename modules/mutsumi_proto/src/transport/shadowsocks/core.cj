package mutsumi_proto.transport.shadowsocks

// 对照 mihomo transport/shadowsocks/core/cipher.go。
// 差异：
//   - Go 三个子包 → 单包（见 shadowaead.cj 头注）；core.AeadCipher/
//     core.StreamCipher 包装类 → CoreAeadCipher/CoreStreamCipher；
//   - 密码表：[-] AES-CCM 三族、CHACHA8-POLY1305 两族（见 shadowaead.cj）、
//     原始 CHACHA20（见 shadowstream.cj）；
//   - dummy 密码（listener 内部用）[-]：出站永不使用；
//   - PickCipher 的 Cipher 联合接口增加 PackPacket/UnpackPacket
//     （Go PacketConnCipher.PacketConn 包装 UDP 连接的形态，
//     MiaoMeng 由 outbound 持 PacketConn 包装 + 调 Pack/Unpack）；
//   - ss 目标地址序列化（sing-shadowsocks2 携带的 SOCKS5 格式，
//     atyp IPv4=0x01/Domain=0x03/IPv6=0x04——注意与 vmess 1/2/3 不同）。

import std.collection.ArrayList

import mutsumi_base.common.crypto.AEAD
import mutsumi_base.common.crypto.AES
import mutsumi_base.common.crypto.GCM
import mutsumi_base.common.md5.MD5
import mutsumi_base.common.net

// Cipher：StreamConn + UDP 打解包联合接口（对照 Go core.Cipher =
// StreamConnCipher + PacketConnCipher）。
public interface Cipher {
    func StreamConn(c: net.Conn): net.Conn

    func PackPacket(plaintext: Array<Byte>): (Array<Byte>, Option<Exception>)

    func UnpackPacket(pkt: Array<Byte>): (Array<Byte>, Option<Exception>)
}

// CoreAeadCipher：AEAD 密码包装（对照 Go core.AeadCipher）。
public class CoreAeadCipher <: Cipher {
    public let Aead: AeadCipher
    public let Key: Array<Byte>

    public init(aead: AeadCipher, key: Array<Byte>) {
        this.Aead = aead
        this.Key = key
    }

    public func StreamConn(c: net.Conn): net.Conn {
        return AeadConn(c, Aead)
    }

    public func PackPacket(plaintext: Array<Byte>): (Array<Byte>, Option<Exception>) {
        return AeadPack(plaintext, Aead)
    }

    public func UnpackPacket(pkt: Array<Byte>): (Array<Byte>, Option<Exception>) {
        return AeadUnpack(pkt, Aead)
    }
}

// CoreStreamCipher：流密码包装（对照 Go core.StreamCipher）。
public class CoreStreamCipher <: Cipher {
    public let StreamC: StreamCipher
    public let Key: Array<Byte>

    public init(stream: StreamCipher, key: Array<Byte>) {
        this.StreamC = stream
        this.Key = key
    }

    public func StreamConn(c: net.Conn): net.Conn {
        return StreamConnWrapper(c, StreamC)
    }

    public func PackPacket(plaintext: Array<Byte>): (Array<Byte>, Option<Exception>) {
        return StreamPack(plaintext, StreamC)
    }

    public func UnpackPacket(pkt: Array<Byte>): (Array<Byte>, Option<Exception>) {
        return StreamUnpack(pkt, StreamC)
    }
}

// newAeadByName：AEAD 密码名 → 构造（对照 Go aeadList + shadowaead 构造函数）。
// 字符串字面量模式（非绑定标识符），match 安全。
func newAeadByName(name: String, key: Array<Byte>): (AeadCipher, Option<Exception>) {
    match (name) {
        case "AEAD_AES_128_GCM" =>
            return NewAesGcmCipher(key)
        case "AEAD_AES_192_GCM" =>
            return NewAesGcmCipher(key)
        case "AEAD_AES_256_GCM" =>
            return NewAesGcmCipher(key)
        case "AEAD_CHACHA20_POLY1305" =>
            return NewChacha20Poly1305Cipher(key)
        case "AEAD_XCHACHA20_POLY1305" =>
            return NewXchacha20Poly1305Cipher(key)
        case "AEAD_AES_128_CCM" | "AEAD_AES_192_CCM" | "AEAD_AES_256_CCM" =>
            return (AeadMetaCipher(key, { k => GcmForMeta(k) }),
                Some(Exception("aes-ccm is not supported [-]")))
        case "AEAD_CHACHA8_POLY1305" | "AEAD_XCHACHA8_POLY1305" =>
            return (AeadMetaCipher(key, { k => GcmForMeta(k) }),
                Some(Exception("chacha8-poly1305 is not supported [-]")))
        case _ =>
            return (AeadMetaCipher(key, { k => GcmForMeta(k) }),
                Some(Exception("cipher not supported")))
    }
}

// GcmForMeta：错误分支占位工厂（不使用其加密能力，对照 newBlankClient 先例）。
func GcmForMeta(key: Array<Byte>): AEAD {
    return GCM(AES(key))
}

// newStreamByName：流密码名 → 构造（对照 Go streamList）。
func newStreamByName(name: String, key: Array<Byte>): (StreamCipher, Option<Exception>) {
    match (name) {
        case "RC4-MD5" =>
            return (Rc4Md5Cipher(key), None)
        case "AES-128-CTR" | "AES-192-CTR" | "AES-256-CTR" =>
            return (AesCtrCipher(key), None)
        case "AES-128-CFB" | "AES-192-CFB" | "AES-256-CFB" =>
            return (AesCfbCipher(key), None)
        case "CHACHA20-IETF" =>
            return (Chacha20IetfCipher(key), None)
        case "XCHACHA20" =>
            return (Xchacha20Cipher(key), None)
        case "CHACHA20" =>
            return (Chacha20IetfCipher(key),
                Some(Exception("original chacha20 is not supported [-]")))
        case _ =>
            return (AesCtrCipher(key), Some(Exception("cipher not supported")))
    }
}

// aeadKeySize / streamKeySize：密码表 keySize 查询（对照 Go 两张 map 的
// KeySize 字段）。
func aeadKeySize(name: String): Option<Int64> {
    match (name) {
        case "AEAD_AES_128_GCM" =>
            return Some(16)
        case "AEAD_AES_192_GCM" =>
            return Some(24)
        case "AEAD_AES_256_GCM" | "AEAD_CHACHA20_POLY1305" | "AEAD_XCHACHA20_POLY1305" =>
            return Some(32)
        case "AEAD_AES_128_CCM" =>
            return Some(16)
        case "AEAD_AES_192_CCM" =>
            return Some(24)
        case "AEAD_AES_256_CCM" | "AEAD_CHACHA8_POLY1305" | "AEAD_XCHACHA8_POLY1305" =>
            return Some(32)
        case _ =>
            return None
    }
}

func streamKeySize(name: String): Option<Int64> {
    match (name) {
        case "RC4-MD5" | "AES-128-CTR" | "AES-128-CFB" =>
            return Some(16)
        case "AES-192-CTR" | "AES-192-CFB" =>
            return Some(24)
        case "AES-256-CTR" | "AES-256-CFB" | "CHACHA20" | "CHACHA20-IETF" | "XCHACHA20" =>
            return Some(32)
        case _ =>
            return None
    }
}

// PickCipher：按名字选密码；key 空则从 password 派生（对照 Go PickCipher）。
// 别名归一（CHACHA20-IETF-POLY1305 → AEAD_CHACHA20_POLY1305 等对照 Go switch）。
public func PickCipher(name: String, key: Array<Byte>, password: String): (Cipher, Option<Exception>) {
    let upper = name.toAsciiUpper()
    var canonical = upper
    match (upper) {
        case "CHACHA20-IETF-POLY1305" =>
            canonical = "AEAD_CHACHA20_POLY1305"
        case "XCHACHA20-IETF-POLY1305" =>
            canonical = "AEAD_XCHACHA20_POLY1305"
        case "AES-128-GCM" =>
            canonical = "AEAD_AES_128_GCM"
        case "AES-192-GCM" =>
            canonical = "AEAD_AES_192_GCM"
        case "AES-256-GCM" =>
            canonical = "AEAD_AES_256_GCM"
        case "AES-128-CCM" =>
            canonical = "AEAD_AES_128_CCM"
        case "AES-192-CCM" =>
            canonical = "AEAD_AES_192_CCM"
        case "AES-256-CCM" =>
            canonical = "AEAD_AES_256_CCM"
        case _ =>
            ()
    }

    let aeadSize = aeadKeySize(canonical)
    if (aeadSize.isSome()) {
        return pickAead(canonical, aeadSize.getOrThrow(), key, password)
    }
    let streamSize = streamKeySize(canonical)
    if (streamSize.isSome()) {
        return pickStream(canonical, streamSize.getOrThrow(), key, password)
    }
    return (CoreAeadCipher(AeadMetaCipher(Array<Byte>(0, repeat: 0), { k => GcmForMeta(k) }),
        Array<Byte>(0, repeat: 0)), Some(Exception("cipher not supported")))
}

func pickAead(name: String, keySize: Int64, keyIn: Array<Byte>,
    password: String): (Cipher, Option<Exception>) {
    var key = keyIn
    if (key.size == 0) {
        key = evpBytesToKey(password, keySize)
    }
    if (key.size != keySize) {
        return (CoreAeadCipher(AeadMetaCipher(key, { k => GcmForMeta(k) }), key),
            Some(Exception(keySizeErrorMessage(keySize))))
    }
    let (aead, err) = newAeadByName(name, key)
    if (err.isSome()) {
        return (CoreAeadCipher(AeadMetaCipher(key, { k => GcmForMeta(k) }), key), err)
    }
    return (CoreAeadCipher(aead, key), None)
}

func pickStream(name: String, keySize: Int64, keyIn: Array<Byte>,
    password: String): (Cipher, Option<Exception>) {
    var key = keyIn
    if (key.size == 0) {
        key = evpBytesToKey(password, keySize)
    }
    if (key.size != keySize) {
        return (CoreStreamCipher(AesCtrCipher(key), key),
            Some(Exception(keySizeErrorMessage(keySize))))
    }
    let (stream, err) = newStreamByName(name, key)
    if (err.isSome()) {
        return (CoreStreamCipher(AesCtrCipher(key), key), err)
    }
    return (CoreStreamCipher(stream, key), None)
}

// newBlankCipher：outbound 构造期失败分支的占位实例（对照 newBlankClient 先例；
// 其加密能力不被使用）。
public func newBlankCipher(): Cipher {
    return CoreAeadCipher(AeadMetaCipher(Array<Byte>(16, repeat: 0), { k => GcmForMeta(k) }),
        Array<Byte>(16, repeat: 0))
}

// evpBytesToKey：原始 Shadowsocks 密钥派生（对照 Go core/cipher.go Kdf，
// 即 OpenSSL EVP_BytesToKey 的 MD5 变体）。
public func evpBytesToKey(password: String, keyLen: Int64): Array<Byte> {
    let pw = password.toArray()
    let b = ArrayList<Byte>()
    var prev = Array<Byte>(0, repeat: 0)
    while (b.size < keyLen) {
        let h = MD5()
        h.write(prev)
        h.write(pw)
        let d = h.finish()
        for (x in d) {
            b.add(x)
        }
        // prev = b 的最后 16 字节
        prev = Array<Byte>(16, repeat: 0)
        let base = b.size - 16
        for (i in 0..16) {
            prev[i] = b[base + i]
        }
    }
    let out = Array<Byte>(keyLen, repeat: 0)
    for (i in 0..keyLen) {
        out[i] = b[i]
    }
    return out
}

// ---- ss 目标地址（SOCKS5 格式）序列化/解析 ----

// ss 目标地址 atyp 域值（注意与 vmess 的 1/2/3 不同）。
public let SocksAtypIPv4: Byte = 0x01

public let SocksAtypDomain: Byte = 0x03

public let SocksAtypIPv6: Byte = 0x04

// WriteSocksTarget：序列化 [atyp][addr][BE16 port]。
public func WriteSocksTarget(atyp: Byte, addr: Array<Byte>, port: UInt16): Array<Byte> {
    let out = ArrayList<Byte>()
    out.add(atyp)
    if (atyp == SocksAtypDomain) {
        out.add(UInt8(addr.size))
    }
    for (b in addr) {
        out.add(b)
    }
    out.add(UInt8((UInt32(port) >> 8) & 0xff))
    out.add(UInt8(UInt32(port) & 0xff))
    return out.toArray()
}

// SocksTarget：解析结果（atyp + addr + port + 剩余数据偏移）。
public struct SocksTarget {
    public let Atyp: Byte
    public let Addr: Array<Byte>
    public let Port: UInt16
    public let Rest: Array<Byte>

    public init(atyp!: Byte, addr!: Array<Byte>, port!: UInt16, rest!: Array<Byte>) {
        this.Atyp = atyp
        this.Addr = addr
        this.Port = port
        this.Rest = rest
    }
}

// ParseSocksTarget：解析 [atyp][addr][BE16 port][rest...]。
public func ParseSocksTarget(data: Array<Byte>): (SocksTarget, Option<Exception>) {
    if (data.size < 1) {
        return (SocksTarget(atyp: 0, addr: Array<Byte>(0, repeat: 0), port: 0,
            rest: Array<Byte>(0, repeat: 0)), Some(Exception("short packet")))
    }
    let atyp = data[0]
    if (atyp == SocksAtypIPv4) {
        if (data.size < 1 + 4 + 2) {
            return (SocksTarget(atyp: atyp, addr: Array<Byte>(0, repeat: 0), port: 0,
                rest: Array<Byte>(0, repeat: 0)), Some(Exception("short packet")))
        }
        return (targetOf(data, 1, 4), None)
    }
    if (atyp == SocksAtypDomain) {
        if (data.size < 2) {
            return (SocksTarget(atyp: atyp, addr: Array<Byte>(0, repeat: 0), port: 0,
                rest: Array<Byte>(0, repeat: 0)), Some(Exception("short packet")))
        }
        let dlen = Int64(data[1])
        if (data.size < 2 + dlen + 2) {
            return (SocksTarget(atyp: atyp, addr: Array<Byte>(0, repeat: 0), port: 0,
                rest: Array<Byte>(0, repeat: 0)), Some(Exception("short packet")))
        }
        return (targetOf(data, 2, dlen), None)
    }
    if (atyp == SocksAtypIPv6) {
        if (data.size < 1 + 16 + 2) {
            return (SocksTarget(atyp: atyp, addr: Array<Byte>(0, repeat: 0), port: 0,
                rest: Array<Byte>(0, repeat: 0)), Some(Exception("short packet")))
        }
        return (targetOf(data, 1, 16), None)
    }
    return (SocksTarget(atyp: atyp, addr: Array<Byte>(0, repeat: 0), port: 0,
        rest: Array<Byte>(0, repeat: 0)), Some(Exception("invalid atyp")))
}

func targetOf(data: Array<Byte>, addrOff: Int64, addrLen: Int64): SocksTarget {
    let addr = Array<Byte>(addrLen, repeat: 0)
    for (i in 0..addrLen) {
        addr[i] = data[addrOff + i]
    }
    let portOff = addrOff + addrLen
    let port = UInt16((UInt32(data[portOff]) << 8) | UInt32(data[portOff + 1]))
    let rest = Array<Byte>(data.size - portOff - 2, repeat: 0)
    for (i in 0..rest.size) {
        rest[i] = data[portOff + 2 + i]
    }
    return SocksTarget(atyp: data[0], addr: addr, port: port, rest: rest)
}

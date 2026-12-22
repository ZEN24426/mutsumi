package mutsumi_core.component.tls

// TLS 1.3 密钥表（批 150-B，对照 RFC 8446 §7 + Go crypto/tls/key_schedule.go）。
//
// REALITY 必须有"自己维护的 transcript + 自己派生的密钥"：OpenSSL 的常规 SSL_connect
// 既注入不了自定义 ClientHello（client_hello_cb 在服务端侧），也拿不到中间密钥，
// 所以这一层必须纯仓颉。大数运算（X25519）留给 EVP，见 common/crypto/x25519.cj。
//
// 标签编码（对照 Go hkdfExpandLabel）：
//   info = uint16(length) | uint8(6+len(label)) | "tls13 "+label | uint8(ctxLen) | ctx
// 注意 label 长度域把 "tls13 " 前缀算在内；context 即使为空也要写一个 0x00 长度字节。

import std.collection.ArrayList
import std.crypto.digest.Digest

import mutsumi_base.common.crypto.{AES, AEAD, ChaCha20Poly1305, GCM, HMAC, SHA256, SHA384,
    hkdfExpand, hkdfExtract}

/// 长度前缀写入用的最小字节缓冲（这里只用到大端 u16/u8，直接手工拼）。
func concat(parts: Array<Array<Byte>>): Array<Byte> {
    let out = ArrayList<Byte>()
    for (p in parts) {
        for (e in p) {
            out.add(e)
        }
    }
    return out.toArray()
}

func be16(v: Int64): Array<Byte> {
    return [UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
}

func be24(v: Int64): Array<Byte> {
    return [UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
}

func be32(v: Int64): Array<Byte> {
    return concat([be16((v >> 16) & 0xffff), be16(v & 0xffff)])
}

/// 一个 TLS 1.3 密码套件：哈希、AEAD 密钥/IV 长度、AEAD 构造。
public class Tls13Suite {
    public let id: Int64
    public let name: String
    public let keyLen: Int64
    public let ivLen: Int64

    public init(i: Int64, n: String, k: Int64, iv: Int64) {
        id = i
        name = n
        keyLen = k
        ivLen = iv
    }

    public func hash(): Digest {
        if (id == 0x1302) {
            return SHA384()
        }
        return SHA256()
    }

    public func hashSize(): Int64 {
        hash().size
    }

    public func aead(key: Array<Byte>): AEAD {
        if (id == 0x1303) {
            return ChaCha20Poly1305(key)
        }
        return GCM(AES(key))
    }

    /// traffic key / iv（label "key"/"iv"）。记录层只有套件、没有密钥表，
    /// 所以这两个方法挂在套件上，KeySchedule 只是转发。
    public func trafficKeyFromSecret(trafficSecret: Array<Byte>): Array<Byte> {
        hkdfExpandLabel(hash(), trafficSecret, "key", Array<Byte>(0, repeat: 0), keyLen)
    }

    public func trafficIvFromSecret(trafficSecret: Array<Byte>): Array<Byte> {
        hkdfExpandLabel(hash(), trafficSecret, "iv", Array<Byte>(0, repeat: 0), ivLen)
    }
}

public const TLS13_AES_128_GCM_SHA256: Int64 = 0x1301
public const TLS13_AES_256_GCM_SHA384: Int64 = 0x1302
public const TLS13_CHACHA20_POLY1305_SHA256: Int64 = 0x1303

public func tls13SuiteById(id: Int64): Option<Tls13Suite> {
    if (id == TLS13_AES_128_GCM_SHA256) {
        return Some(Tls13Suite(id, "TLS_AES_128_GCM_SHA256", 16, 12))
    }
    if (id == TLS13_AES_256_GCM_SHA384) {
        return Some(Tls13Suite(id, "TLS_AES_256_GCM_SHA384", 32, 12))
    }
    if (id == TLS13_CHACHA20_POLY1305_SHA256) {
        return Some(Tls13Suite(id, "TLS_CHACHA20_POLY1305_SHA256", 32, 12))
    }
    return None
}

/// 客户端支持的 TLS 1.3 套件（顺序即优先级，对照 Go cipherSuites 的 TLS 1.3 段）。
public func tls13SupportedSuites(): Array<Tls13Suite> {
    [
        Tls13Suite(TLS13_AES_128_GCM_SHA256, "TLS_AES_128_GCM_SHA256", 16, 12),
        Tls13Suite(TLS13_AES_256_GCM_SHA384, "TLS_AES_256_GCM_SHA384", 32, 12),
        Tls13Suite(TLS13_CHACHA20_POLY1305_SHA256, "TLS_CHACHA20_POLY1305_SHA256", 32, 12),
    ]
}

/// HKDF-Expand-Label 的 info 编码，单独暴露以便逐字节断言：
/// RFC 8448 每条 trace 都直接给出 info 字段，标签长度域把 "tls13 " 前缀算在内、
/// context 即使为空也要写 0x00 —— 这两点出错时只断言 expanded 会难以定位。
public func hkdfLabelInfo(label: String, ctx: Array<Byte>, length: Int64): Array<Byte> {
    let full = ("tls13 " + label).toArray()
    if (full.size > 255 || ctx.size > 255) {
        throw IllegalArgumentException("tls13: label or context too long")
    }
    concat([be16(length), [UInt8(full.size)], full, [UInt8(ctx.size)], ctx])
}

/// HKDF-Expand-Label（RFC 8446 §7.1）。
public func hkdfExpandLabel(hash: Digest, secret: Array<Byte>, label: String,
                            ctx: Array<Byte>, length: Int64): Array<Byte> {
    return hkdfExpand(hash, secret, hkdfLabelInfo(label, ctx, length), length)
}

/// Derive-Secret(Secret, Label, Messages)（RFC 8446 §7.1）。
public func deriveSecret(hash: Digest, secret: Array<Byte>, label: String,
                         transcript: Array<Byte>): Array<Byte> {
    let h = HMAC.cloneHash(hash)
    h.write(transcript)
    return hkdfExpandLabel(hash, secret, label, h.finish(), hash.size)
}

/// Transcript-Hash(空消息列表)：TLS 1.3 两处段间过渡都用它。
public func emptyTranscriptHash(hash: Digest): Array<Byte> {
    let h = HMAC.cloneHash(hash)
    return h.finish()
}

/// HelloRetryRequest 的合成 message_hash（RFC 8446 §4.4.1）：
/// type=254、uint24 长度 = 摘要长度、随后是裸摘要（没有额外的 opaque16 长度域）。
/// 对照 Go transcriptHash.markHelloRetryRequest，RFC 8448 §5 的 c/s hs traffic
/// hash 只在这一形式下才对得上。
public func messageHashOf(hash: Digest, prevTranscript: Array<Byte>): Array<Byte> {
    let d = transcriptHashOf(hash, prevTranscript)
    concat([[UInt8(254), UInt8(d.size >> 16), UInt8(d.size >> 8), UInt8(d.size & 0xff)], d])
}

/// Transcript-Hash(Messages)。
public func transcriptHashOf(hash: Digest, transcript: Array<Byte>): Array<Byte> {
    let h = HMAC.cloneHash(hash)
    h.write(transcript)
    return h.finish()
}

/// 握手消息累加器。刻意保存明文字节、按需重算哈希：握手总量只有 KB 级，
/// 换来的是"任何时刻都能取任意历史点哈希"的能力（HRR 重置、CertificateVerify
/// 需要中间点），不依赖 Digest 的克隆语义。
public class Transcript {
    private let buf = ArrayList<Byte>()

    public init() {}

    public func add(msg: Array<Byte>): Unit {
        for (e in msg) {
            buf.add(e)
        }
    }

    public func size(): Int64 {
        buf.size
    }

    public func bytes(): Array<Byte> {
        buf.toArray()
    }

    /// 清空（REALITY 失败重连时复用同一个累加器）。
    public func reset(): Unit {
        buf.clear()
    }

    /// HelloRetryRequest 之后：已有历史折叠成一条 message_hash 合成消息，
    /// 随后由调用方把 HRR 本身 add 进来（RFC 8446 §4.4.1）。
    public func markHelloRetryRequest(hash: Digest): Unit {
        let d = hashOf(hash)
        buf.clear()
        for (e in messageHashOf(hash, d)) {
            buf.add(e)
        }
    }

    public func hashOf(hash: Digest): Array<Byte> {
        let h = HMAC.cloneHash(hash)
        h.write(buf.toArray())
        return h.finish()
    }
}

/// TLS 1.3 密钥表状态机。三段式：early -> handshake -> master，
/// 对照 Go 的 derivedSecret/hkdfExpandLabel 调用序列。
public class KeySchedule {
    public let suite: Tls13Suite
    public var secret: Array<Byte>

    public init(s: Tls13Suite, psk: Array<Byte>) {
        suite = s
        // Early Secret = HKDF-Extract(salt=0, IKM=PSK)；无 PSK 时 IKM = 0^HashLen。
        // 注意没有"PSK || 0"这种拼接（那是 TLS 1.2 的做法），RFC 8446 §7.1 +
        // RFC 8448 §4 的 resumption 向量可直接验证。
        let zeros = Array<Byte>(s.hashSize(), repeat: 0)
        let ikm = if (psk.size == 0) { zeros } else { psk }
        secret = hkdfExtract(s.hash(), zeros, ikm)
    }

    /// 无 PSK 的常规构造（PSK = 全零哈希长度）。
    public static func fresh(s: Tls13Suite): KeySchedule {
        return KeySchedule(s, Array<Byte>(0, repeat: 0))
    }

    /// Derive-Secret(Secret, label, "")，并把结果同时作为下一次 Extract 的 salt。
    /// 对照 Go deriveSecret(suite.Hash, h, secret, label, transcript.Message())。
    public func derived(label: String, transcript: Array<Byte>): Array<Byte> {
        return deriveSecret(suite.hash(), secret, label, transcript)
    }

    /// HKDF-Extract(salt=derived, IKM)，并推进内部 secret。
    public func extractNext(salt: Array<Byte>, ikm: Array<Byte>): Array<Byte> {
        secret = hkdfExtract(suite.hash(), salt, ikm)
        return secret
    }

    /// 段间过渡盐值：HKDF-Expand-Secret(cur, "derived", Transcript-Hash(""))。
    /// 对照 RFC 8448：每条 trace 的 derived info 都是
    /// `0020 0d "tls13 derived" 20 e3b0c442...` —— context 是**空消息列表的哈希**
    /// （32 字节），既不是空串也不是 ClientHello 之后的 transcript。
    /// 注意这里必须直接走 hkdfExpandLabel：deriveSecret 会对参数再做一次哈希。
    public func transitionSalt(): Array<Byte> {
        return hkdfExpandLabel(suite.hash(), secret, "derived",
            emptyTranscriptHash(suite.hash()), suite.hashSize())
    }

    /// 握手段：Handshake Secret = Extract(transitionSalt, ECDHE)。
    public func intoHandshake(ecdhe: Array<Byte>): Array<Byte> {
        return extractNext(transitionSalt(), ecdhe)
    }

    /// client/server 握手流量秘密（Transcript-Hash(Ch..Sh)）。
    public func clientHandshakeTraffic(tr: Array<Byte>): Array<Byte> {
        return deriveSecret(suite.hash(), secret, "c hs traffic", tr)
    }

    public func serverHandshakeTraffic(tr: Array<Byte>): Array<Byte> {
        return deriveSecret(suite.hash(), secret, "s hs traffic", tr)
    }

    /// 主密钥段：Master Secret = Extract(transitionSalt, 0^HashLen)。
    public func intoMaster(): Array<Byte> {
        return extractNext(transitionSalt(), Array<Byte>(suite.hashSize(), repeat: 0))
    }

    public func clientApplicationTraffic(tr: Array<Byte>): Array<Byte> {
        return deriveSecret(suite.hash(), secret, "c ap traffic", tr)
    }

    public func serverApplicationTraffic(tr: Array<Byte>): Array<Byte> {
        return deriveSecret(suite.hash(), secret, "s ap traffic", tr)
    }

    /// exporter_master_secret = Derive-Secret(Master, "exp master", ClientHello..ClientFinished)
    public func exporterMaster(tr: Array<Byte>): Array<Byte> {
        return deriveSecret(suite.hash(), secret, "exp master", tr)
    }

    /// resumption_master_secret = Derive-Secret(Master, "res master", Ch..client Finished)
    public func resumptionMaster(tr: Array<Byte>): Array<Byte> {
        return deriveSecret(suite.hash(), secret, "res master", tr)
    }

    /// NewSessionTicket 的 PSK = Derive-Secret(res_master, "resumption", ticket_nonce)。
    /// 这里的第三个参数是 **原始的 ticket_nonce**，不是它的哈希：RFC 8446 §7.1 只把
    /// "Messages" 情形定义为先哈希，而 resumption 直接给出 opaque 串；RFC 8448 §3 的
    /// info 字段 `...726573756d7074696f6e 02 0000`（nonce=0000）是硬证据。
    public func resumptionPsk(resMaster: Array<Byte>, nonce: Array<Byte>): Array<Byte> {
        return hkdfExpandLabel(suite.hash(), resMaster, "resumption", nonce, suite.hashSize())
    }

    /// finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)。
    /// context 是**空串**（RFC 8448 的 info = `0020 0e "tls13 finished" 00`），
    /// 不是 Transcript-Hash("") —— 用 deriveSecret 会多哈希一层。
    public func finishedKey(trafficSecret: Array<Byte>): Array<Byte> {
        return hkdfExpandLabel(suite.hash(), trafficSecret, "finished",
            Array<Byte>(0, repeat: 0), suite.hashSize())
    }

    /// Finished.verify_data = HMAC(finished_key, Transcript-Hash(Handshake Context))
    /// 对照 Go calcFinished。
    public func calcFinished(finishedKeyBytes: Array<Byte>, ctxHash: Array<Byte>): Array<Byte> {
        let m = HMAC(suite.hash(), finishedKeyBytes)
        m.write(ctxHash)
        return m.sum()
    }

    /// traffic key / iv（长度取套件定义）。
    public func trafficKey(trafficSecret: Array<Byte>): Array<Byte> {
        suite.trafficKeyFromSecret(trafficSecret)
    }

    public func trafficIv(trafficSecret: Array<Byte>): Array<Byte> {
        suite.trafficIvFromSecret(trafficSecret)
    }

    /// exporter_secret = Derive-Secret(Master, "ext master", Ch..client Finished)
    public func exportedSecret(tr: Array<Byte>): Array<Byte> {
        return deriveSecret(suite.hash(), secret, "ext master", tr)
    }

    /// TLS 1.3 exporter（RFC 8446 §7.5）：
    ///   derived = Derive-Secret(exporter_secret, label, transcript_hash)
    ///   secret  = Derive-Secret(derived, "exporter", context)
    ///   返回 HKDF-Expand(secret, context, length)
    public func exportSecret(exporterSecret: Array<Byte>, label: String,
                             transcriptHash: Array<Byte>, context: Array<Byte>,
                             length: Int64): Array<Byte> {
        let d = deriveSecret(suite.hash(), exporterSecret, label, transcriptHash)
        let s = deriveSecret(suite.hash(), d, "exporter", context)
        return hkdfExpand(suite.hash(), s, context, length)
    }
}

/// 大端 24 位长度（握手消息头）与 opaque16/opaque24 辅助，供 150-D/E 复用。
public func u16Bytes(v: Int64): Array<Byte> {
    be16(v)
}

public func u24Bytes(v: Int64): Array<Byte> {
    be24(v)
}

public func u32Bytes(v: Int64): Array<Byte> {
    be32(v)
}

public func concatBytes(parts: Array<Array<Byte>>): Array<Byte> {
    concat(parts)
}

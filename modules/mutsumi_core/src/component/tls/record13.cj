package mutsumi_core.component.tls

// TLS 1.3 记录层（批 150-B，对照 RFC 8446 §5 + Go crypto/tls/record.go / tls_test 里
// 的 RFC 8448 "complete record" 向量）。
//
// 与 TLS 1.2 的三处本质区别，本文件全部体现在函数名里：
//   1) 明文长度不入密：外层 header 只写 type/version/长度，真实类型被塞进
//      content 末尾一个字节（innerPlaintext = payload ++ contentType）。
//   2) nonce = 12 字节 IV 与 8 字节序号大端异或，序号 per-direction 从 0 计。
//   3) 没有显式 MAC/padding 字段，AEAD tag 固定 16 字节跟在密文后。
//
// REALITY 需要"自定义分片"（max_fragment_len）与"只加密不联网"的能力，
// 所以这里是一组纯函数 + 一个薄状态机，而不是绑定 socket 的类。

import std.collection.ArrayList

import mutsumi_base.common.crypto.AEAD
// hkdfExpandLabel / concat / be16 由同包的 key_schedule.cj 提供（标签编码只有一处定义）。

public const CT_CHANGE_CIPHER_SPEC: Int64 = 20
public const CT_ALERT: Int64 = 21
public const CT_HANDSHAKE: Int64 = 22
public const CT_APP_DATA: Int64 = 23

/// 外层版本号：TLS 1.3 中间版本是 0x0303（兼容模式），记录层里几乎处处如此。
public const RECORD_LEGACY_VERSION: Int64 = 0x0303

/// AEAD tag 固定长度（GCM/ChaCha20-Poly1305 都是 16）。
public const AEAD_TAG_LEN: Int64 = 16

/// 单个记录明文上限（RFC 8446 §5.4，未做 max_fragment_length 协商时）。
public const MAX_PLAINTEXT: Int64 = 16384

public const RECORD_HEADER_LEN: Int64 = 5

/// 序号 -> nonce：IV 后 8 字节与 big-endian seq 异或（§5.3）。
public func nonceFromIv(iv: Array<Byte>, seq: Int64): Array<Byte> {
    if (iv.size < 8) {
        throw IllegalArgumentException("tls13: iv too short")
    }
    let out = Array<Byte>(iv.size, repeat: 0)
    let n = iv.size
    for (i in 0..n) {
        out[i] = iv[i]
    }
    // seq 写成 8 字节大端，右对齐到 IV 尾部
    for (k in 0..8) {
        let shift = Int64(7 - k) * 8
        let b = UInt8((seq >> shift) & 0xff)
        out[n - 8 + k] = UInt8(out[n - 8 + k] ^ b)
    }
    return out
}

public const PROTECTED_CONTENT_TYPE: Int64 = CT_APP_DATA

/// 5 字节外层头部（可指定版本：ClientHello 那条记录用的是 0x0301）。
public func recordHeaderVer(contentType: Int64, version: Int64, length: Int64): Array<Byte> {
    concat([[UInt8(contentType), UInt8(version >> 8), UInt8(version & 0xff)], be16(length)])
}

public func recordHeader(contentType: Int64, length: Int64): Array<Byte> {
    recordHeaderVer(contentType, RECORD_LEGACY_VERSION, length)
}

/// innerPlaintext = payload ++ contentType（TLS 1.3 不做填充）。
public func innerPlaintext(contentType: Int64, payload: Array<Byte>): Array<Byte> {
    concat([payload, [UInt8(contentType)]])
}

/// 加密封装一条记录，返回完整 wire 字节（header + ciphertext||tag）。
/// 外层类型一律 0x17（RFC 8446 §5.2 允许中间盒只看类型是否为 app data；
/// RFC 8448 每条 trace 的 alert / handshake 密文记录头都是 17 03 03），
/// 真实类型只出现在明文末字节。
public func sealRecord(aead: AEAD, iv: Array<Byte>, seq: Int64, contentType: Int64,
                       payload: Array<Byte>): Array<Byte> {
    let inner = innerPlaintext(contentType, payload)
    let hdr = recordHeaderVer(PROTECTED_CONTENT_TYPE, RECORD_LEGACY_VERSION,
        Int64(inner.size + AEAD_TAG_LEN))
    let ct = aead.Seal(nonceFromIv(iv, seq), inner, hdr)
    return concat([hdr, ct])
}

/// 按 maxFragment 拆成多条记录（REALITY 的 max_fragment_len 就落在这里）。
/// 返回拼接后的 wire 字节；seq 从 seqStart 递增，调用方负责同步自己的计数器。
public func sealFragments(aead: AEAD, iv: Array<Byte>, seqStart: Int64, contentType: Int64,
                          payload: Array<Byte>, maxFragment: Int64): Array<Byte> {
    let cap = if (maxFragment <= 0) { MAX_PLAINTEXT } else { maxFragment }
    let total = Int64(payload.size)
    // 输出长度可先算死：每条记录 = 5 头 + n 明文 + 1 类型字节 + 16 tag。
    // 一次分配到位，各条记录直接封进 out[at..]，不再走 ArrayList 逐字节 add + toArray。
    let fragCount = if (total == 0) { 1 } else { (total + cap - 1) / cap }
    let out = Array<Byte>(fragCount * (RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN) + total, repeat: 0)
    // inner 缓冲按最大分片复用：payload++type 只需一份，逐片切片赋值。
    let inner = Array<Byte>(cap + 1, repeat: 0)
    let hdr = Array<Byte>(RECORD_HEADER_LEN, repeat: 0)
    var seq = seqStart
    var off: Int64 = 0
    var at: Int64 = 0
    while (off < total) {
        let left = total - off
        let n = if (left < cap) { left } else { cap }
        if (n > 0) {
            inner[0..n] = payload[off..(off + n)]
        }
        inner[n] = UInt8(contentType)
        let lenField = n + 1 + AEAD_TAG_LEN
        hdr[0] = UInt8(PROTECTED_CONTENT_TYPE)
        hdr[1] = UInt8(RECORD_LEGACY_VERSION >> 8)
        hdr[2] = UInt8(RECORD_LEGACY_VERSION & 0xff)
        hdr[3] = UInt8(lenField >> 8)
        hdr[4] = UInt8(lenField & 0xff)
        let ct = aead.Seal(nonceFromIv(iv, seq), inner[0..(n + 1)], hdr)
        out[at..(at + RECORD_HEADER_LEN)] = hdr
        out[(at + RECORD_HEADER_LEN)..(at + RECORD_HEADER_LEN + Int64(ct.size))] = ct
        at = at + RECORD_HEADER_LEN + Int64(ct.size)
        seq = seq + 1
        off = off + n
    }
    if (total == 0) {
        inner[0] = UInt8(contentType)
        let lenField = 1 + AEAD_TAG_LEN
        hdr[0] = UInt8(PROTECTED_CONTENT_TYPE)
        hdr[1] = UInt8(RECORD_LEGACY_VERSION >> 8)
        hdr[2] = UInt8(RECORD_LEGACY_VERSION & 0xff)
        hdr[3] = UInt8(lenField >> 8)
        hdr[4] = UInt8(lenField & 0xff)
        let ct = aead.Seal(nonceFromIv(iv, seq), inner[0..1], hdr)
        out[at..(at + RECORD_HEADER_LEN)] = hdr
        out[(at + RECORD_HEADER_LEN)..(at + RECORD_HEADER_LEN + Int64(ct.size))] = ct
        at = at + RECORD_HEADER_LEN + Int64(ct.size)
    }
    return out[0..at]
}

/// 解封一条完整记录（含 5 字节头）。失败返回 None（tag 不匹配、长度非法）。
public func openRecord(aead: AEAD, iv: Array<Byte>, seq: Int64,
                       record: Array<Byte>): Option<(Int64, Array<Byte>)> {
    if (record.size < RECORD_HEADER_LEN + AEAD_TAG_LEN) {
        return None
    }
    let ctype = Int64(record[0])
    let major = Int64(record[1])
    let minor = Int64(record[2])
    if (major != 0x03 || minor < 0x01 || minor > 0x04) {
        return None
    }
    let len = (Int64(record[3]) << 8) | Int64(record[4])
    if (len < AEAD_TAG_LEN || RECORD_HEADER_LEN + len != record.size) {
        return None
    }
    let ct = Array<Byte>(len, { i => record[RECORD_HEADER_LEN + i] })
    let aad = Array<Byte>(RECORD_HEADER_LEN, { i => record[i] })
    let (inner, err) = aead.Open(nonceFromIv(iv, seq), ct, aad)
    match (err) {
        case Some(_) => None
        case None =>
            if (inner.size == 0) {
                None
            } else {
                // 内层布局是 [payload][content_type][零填充]（RFC 8446 §5.4）。
                // 必须先剥掉尾部零再取类型：REALITY 服务端把自己的握手塞进
                // "和伪装目标同长"的记录里，尾部必然是零填充，直接取末字节会拿到 0。
                // Go 侧同样这么处理（尾部零按 padding 丢弃，因此以 0x00 结尾的
                // 应用数据会丢这几个零 —— 与上游行为一致）。
                var i = inner.size - 1
                while (i >= 0 && Int64(inner[i]) == 0) {
                    i = i - 1
                }
                if (i < 0) {
                    // 整条都是填充（纯掩护流量）：没有内容，等价于一条空握手记录
                    Some((CT_HANDSHAKE, Array<Byte>(0, repeat: 0)))
                } else {
                    let t = Int64(inner[i])
                    Some((t, Array<Byte>(i, { k => inner[k] })))
                }
            }
    }
}

/// 形状受限的记录封装：返回的 wire 记录总长（含 5 字节头）**恰好**等于 totalLen，
/// 差值用零补在 innerPlaintext 尾部。这是 REALITY 服务端给自家飞行"复刻伪装目标
/// 记录长度"的唯一手段（对照 utls/conn.go:541-578 的 [REALITY SECTION]：
/// `padding = handshakeLen[i] - (len(record) + tag)`）。
/// inner 传 innerPlaintext(contentType, payload)；NST 那条掩护记录传 [0x17]。
/// totalLen 容不下 (头 + 1 字节类型 + tag) 时返回空数组，由调用方判失败。
public func sealRecordSized(aead: AEAD, iv: Array<Byte>, seq: Int64, inner: Array<Byte>,
                           totalLen: Int64): Array<Byte> {
    let minLen = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN
    if (totalLen < minLen) {
        return Array<Byte>(0, repeat: 0)
    }
    let bodyLen = totalLen - RECORD_HEADER_LEN - AEAD_TAG_LEN
    let out = Array<Byte>(bodyLen, repeat: 0)
    var i: Int64 = 0
    while (i < inner.size && i < bodyLen) {
        out[i] = inner[i]
        i = i + 1
    }
    if (i < inner.size) {
        return Array<Byte>(0, repeat: 0) // 装不下
    }
    let hdr = recordHeaderVer(PROTECTED_CONTENT_TYPE, RECORD_LEGACY_VERSION,
        Int64(out.size + AEAD_TAG_LEN))
    return concat([hdr, aead.Seal(nonceFromIv(iv, seq), out, hdr)])
}

/// 明文（未受保护）记录：ClientHello / ServerHello / CCS 阶段直接套头。
public func plainRecordVer(version: Int64, contentType: Int64, body: Array<Byte>): Array<Byte> {
    concat([recordHeaderVer(contentType, version, Int64(body.size)), body])
}

public func plainRecord(contentType: Int64, body: Array<Byte>): Array<Byte> {
    plainRecordVer(RECORD_LEGACY_VERSION, contentType, body)
}

/// 流式切分：网络读到的字节先进缓冲区，能凑出完整记录就吐一条。
/// REALITY 的"读 ServerHello 后把剩余字节原样交给上层伪装成 HTTP"需要这种
/// 不丢尾部的切分语义，所以这里返回 (记录数组, 已消费长度) 而不是原地消耗。
public class RecordScanner {
    // 预分配数组 + [start, end) 游标。旧实现每次 next() 都要 buf.toArray() 整份拷出来
    // （peekLength 只为读 2 字节也拷一遍），再把剩余部分逐字节 add 回去——缓冲里攒的
    // 记录越多，每条记录摊到的拷贝越贵，整体 O(n²)。
    private var buf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var start: Int64 = 0
    private var end: Int64 = 0

    public init() {}

    public func feed(data: Array<Byte>): Unit {
        let n = Int64(data.size)
        if (n == 0) {
            return
        }
        let live = end - start
        if (end + n > Int64(buf.size)) {
            if (start > 0 && live + n <= Int64(buf.size)) {
                // 尾部不够但头部已空出：把残留挪到数组头，原地追加即可。
                buf[0..live] = buf[start..end]
                start = 0
                end = live
            } else {
                var ncap = Int64(buf.size) * 2
                if (ncap < live + n) {
                    ncap = live + n
                }
                let nb = Array<Byte>(ncap, repeat: 0)
                if (live > 0) {
                    nb[0..live] = buf[start..end]
                }
                buf = nb
                start = 0
                end = live
            }
        }
        buf[end..(end + n)] = data
        end = end + n
    }

    public func pending(): Int64 {
        return end - start
    }

    public func bytes(): Array<Byte> {
        return buf[start..end]
    }

    /// 头部是否已可读；可读则给出该记录总长（含 5 字节头）。
    public func peekLength(): Option<Int64> {
        if (end - start < RECORD_HEADER_LEN) {
            return None
        }
        let len = (Int64(buf[start + 3]) << 8) | Int64(buf[start + 4])
        return Some(RECORD_HEADER_LEN + len)
    }

    /// 取出一条完整记录（不校验 AEAD，交给 openRecord）。不够则 None。
    public func next(): Option<Array<Byte>> {
        match (peekLength()) {
            case Some(total) =>
                if (total > end - start) {
                    None
                } else {
                    // 记录必须独立成数组交给调用方（它可能在后续 feed 之前长期持有）。
                    let rec = Array<Byte>(total, repeat: 0)
                    rec[0..total] = buf[start..(start + total)]
                    start = start + total
                    if (start == end) {
                        start = 0
                        end = 0
                    }
                    Some(rec)
                }
            case None => None
        }
    }

    /// 保留前 keep 字节、丢掉其余（REALITY 把"多出来的字节"退回给伪 HTTP 响应体时用）。
    public func truncate(keep: Int64): Unit {
        let live = end - start
        let n = if (keep < live) { keep } else { live }
        end = start + n
    }
}

/// 单向密钥状态：seq + 当前 (key, iv)，支持 KeyUpdate 轮换。
public class RecordKeys {
    public var key: Array<Byte>
    public var iv: Array<Byte>
    public var seq: Int64
    public let suite: Tls13Suite

    public init(s: Tls13Suite, k: Array<Byte>, i: Array<Byte>) {
        suite = s
        key = k
        iv = i
        seq = 0
    }

    public func aead(): AEAD {
        suite.aead(key)
    }

    public func seal(contentType: Int64, payload: Array<Byte>): Array<Byte> {
        let r = sealRecord(aead(), iv, seq, contentType, payload)
        seq = seq + 1
        return r
    }

    public func open(record: Array<Byte>): Option<(Int64, Array<Byte>)> {
        let r = openRecord(aead(), iv, seq, record)
        seq = seq + 1
        return r
    }

    /// KeyUpdate：application_traffic_secret_N+1 =
    ///   Derive-Secret(application_traffic_secret_N, "traffic upd", "")
    /// 对照 Go updateTrafficSecret。
    public func updateFromSecret(trafficSecret: Array<Byte>): Array<Byte> {
        let next = hkdfExpandLabel(suite.hash(), trafficSecret, "traffic upd",
            Array<Byte>(0, repeat: 0), suite.hashSize())
        key = suite.trafficKeyFromSecret(next)
        iv = suite.trafficIvFromSecret(next)
        seq = 0
        return next
    }
}

/// 双向记录层：REALITY 客户端只需要 client/server 两个方向的独立计数器，
/// 但它必须能"加密后不发送、留给上层做分片伪装"，所以字段全部公开。
public class RecordLayer {
    public let suite: Tls13Suite
    public var write: RecordKeys
    public var read: RecordKeys
    public var maxFragment: Int64 = 0

    public init(s: Tls13Suite, wKey: Array<Byte>, wIv: Array<Byte>,
                rKey: Array<Byte>, rIv: Array<Byte>) {
        suite = s
        write = RecordKeys(s, wKey, wIv)
        read = RecordKeys(s, rKey, rIv)
    }

    /// 由流量秘密直接建层（内部做 key/iv 派生）。
    public static func fromSecrets(s: Tls13Suite, writeSecret: Array<Byte>,
                                   readSecret: Array<Byte>): RecordLayer {
        return RecordLayer(s, s.trafficKeyFromSecret(writeSecret),
            s.trafficIvFromSecret(writeSecret), s.trafficKeyFromSecret(readSecret),
            s.trafficIvFromSecret(readSecret))
    }

    public func seal(contentType: Int64, payload: Array<Byte>): Array<Byte> {
        if (maxFragment <= 0) {
            return write.seal(contentType, payload)
        }
        let r = sealFragments(write.aead(), write.iv, write.seq, contentType, payload,
            maxFragment)
        let n = 1 + (payload.size - 1) / maxFragment
        write.seq = write.seq + n
        return r
    }

    public func sealOne(contentType: Int64, payload: Array<Byte>): Array<Byte> {
        return write.seal(contentType, payload)
    }

    public func open(record: Array<Byte>): Option<(Int64, Array<Byte>)> {
        return read.open(record)
    }
}

/// alert 记录（level ++ description），REALITY 失败路径要发 close_notify。
public func alertBytes(level: Int64, desc: Int64): Array<Byte> {
    [UInt8(level), UInt8(desc)]
}

public const ALERT_WARNING: Int64 = 1
public const ALERT_FATAL: Int64 = 2
public const ALERT_CLOSE_NOTIFY: Int64 = 0
public const ALERT_UNEXPECTED_MESSAGE: Int64 = 10
public const ALERT_HANDSHAKE_FAILURE: Int64 = 40
public const ALERT_PROTOCOL_VERSION: Int64 = 70
public const ALERT_ILLEGAL_PARAMETER: Int64 = 69
public const ALERT_DECODE_ERROR: Int64 = 50
public const ALERT_RECORD_OVERFLOW: Int64 = 22

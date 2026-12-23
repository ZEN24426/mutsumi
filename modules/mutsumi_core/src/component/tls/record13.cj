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

/// TLS 1.3 的 AEAD nonce 长度（AES-GCM 与 ChaCha20-Poly1305 都是 12）。
public const RECORD_NONCE_LEN: Int64 = 12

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

/// nonceFromIv 的零分配版本：把结果写进调用方已有的 out（out.size >= iv.size）。
/// 记录层每帧都要一个 nonce，旧写法每帧 new 一个 Array<Byte>(12)；热路径改成复用
/// 同一个槽，语义与 nonceFromIv 逐字节一致。
public func writeNonceFromIv(out: Array<Byte>, iv: Array<Byte>, seq: Int64): Unit {
    if (iv.size < 8) {
        throw IllegalArgumentException("tls13: iv too short")
    }
    if (out.size < iv.size) {
        throw IllegalArgumentException("tls13: nonce scratch too short")
    }
    let n = iv.size
    for (i in 0..n) {
        out[i] = iv[i]
    }
    for (k in 0..8) {
        let shift = Int64(7 - k) * 8
        let b = UInt8((seq >> shift) & 0xff)
        out[n - 8 + k] = UInt8(out[n - 8 + k] ^ b)
    }
}

/// 记录层复用缓冲：内层明文暂存、nonce 槽、5 字节外层头、解密落地槽。
/// 全部 grow-only——一条连接的首帧之后就不再产生分配。
public class RecordScratch {
    var inner: Array<Byte> = Array<Byte>(0, repeat: 0)
    var plain: Array<Byte> = Array<Byte>(0, repeat: 0)
    let nonce: Array<Byte> = Array<Byte>(RECORD_NONCE_LEN, repeat: 0)
    let hdr: Array<Byte> = Array<Byte>(RECORD_HEADER_LEN, repeat: 0)

    public init() {}

    func ensureInner(n: Int64): Unit {
        if (inner.size < n) {
            inner = Array<Byte>(n, repeat: 0)
        }
    }

    func ensurePlain(n: Int64): Unit {
        if (plain.size < n) {
            plain = Array<Byte>(n, repeat: 0)
        }
    }
}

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

/// 把 5 字节外层头写进调用方的缓冲（recordHeaderVer 的零分配版本）。
/// 长度两字节必须与 be16 逐位同形（(v>>8)&0xff、v&0xff）：基线对 >64KiB 的畸形长度
/// 是截断而非报错，这里若省掉掩码就变成抛 OverflowException —— 行为面不一致。
func writeRecordHeader(out: Array<Byte>, contentType: Int64, version: Int64, length: Int64): Unit {
    out[0] = UInt8(contentType)
    out[1] = UInt8(version >> 8)
    out[2] = UInt8(version & 0xff)
    out[3] = UInt8((length >> 8) & 0xff)
    out[4] = UInt8(length & 0xff)
}

/// 就地封装一条记录：内层明文 = src[srcOff..srcOff+len) ++ contentType，
/// 密文||tag 直接写进 out[outOff..]（out 需容下 RECORD_HEADER_LEN + len + 1 + AEAD_TAG_LEN），
/// 返回写入字节数。scr 只是复用的暂存槽，调用方在同一方向上串行使用即可。
/// 外层类型一律 0x17（见 sealRecord 的说明），真实类型只出现在明文末字节。
public func sealRecordInto(eng: RecordEngine, iv: Array<Byte>, seq: Int64, contentType: Int64,
                          src: Array<Byte>, srcOff: Int64, len: Int64, out: Array<Byte>,
                          outOff: Int64, scr: RecordScratch): Int64 {
    scr.ensureInner(len + 1)
    if (len > 0) {
        scr.inner[0..len] = src[srcOff..(srcOff + len)]
    }
    scr.inner[len] = UInt8(contentType)
    writeRecordHeader(scr.hdr, PROTECTED_CONTENT_TYPE, RECORD_LEGACY_VERSION,
        len + 1 + AEAD_TAG_LEN)
    writeNonceFromIv(scr.nonce, iv, seq)
    let base = outOff + RECORD_HEADER_LEN
    eng.sealInto(scr.nonce, scr.inner, 0, len + 1, scr.hdr, 0, RECORD_HEADER_LEN, out, base)
    out[base - RECORD_HEADER_LEN..base] = scr.hdr
    return RECORD_HEADER_LEN + len + 1 + AEAD_TAG_LEN
}

/// 加密封装一条记录，返回完整 wire 字节（header + ciphertext||tag）。
/// 外层类型一律 0x17（RFC 8446 §5.2 允许中间盒只看类型是否为 app data；
/// RFC 8448 每条 trace 的 alert / handshake 密文记录头都是 17 03 03），
/// 真实类型只出现在明文末字节。
public func sealRecord(eng: RecordEngine, iv: Array<Byte>, seq: Int64, contentType: Int64,
                      payload: Array<Byte>): Array<Byte> {
    let len = Int64(payload.size)
    let out = Array<Byte>(RECORD_HEADER_LEN + len + 1 + AEAD_TAG_LEN, repeat: 0)
    sealRecordInto(eng, iv, seq, contentType, payload, 0, len, out, 0, RecordScratch())
    return out
}

/// 按 maxFragment 拆成多条记录（REALITY 的 max_fragment_len 就落在这里），
/// 全部写进 out[outOff..]，返回写入字节数；seq 从 seqStart 递增，调用方负责同步计数。
/// 与旧实现的差别只有分配：输出长度先算死、逐条就地封装，
/// 不再产生「inner 切片 + Seal 返回值 + 拷回 out」三份每帧临时数组。
public func sealFragmentsInto(eng: RecordEngine, iv: Array<Byte>, seqStart: Int64,
                             contentType: Int64, src: Array<Byte>, srcOff: Int64, total: Int64,
                             maxFragment: Int64, out: Array<Byte>, outOff: Int64,
                             scr: RecordScratch): Int64 {
    let cap = if (maxFragment <= 0) { MAX_PLAINTEXT } else { maxFragment }
    var seq = seqStart
    var off: Int64 = 0
    var at = outOff
    while (off < total) {
        let left = total - off
        let n = if (left < cap) { left } else { cap }
        at = at + sealRecordInto(eng, iv, seq, contentType, src, srcOff + off, n, out, at, scr)
        seq = seq + 1
        off = off + n
    }
    if (total == 0) {
        // 空写也要出一条「只有类型字节」的记录（与旧实现一致，REALITY 掩护路径依赖它）
        at = at + sealRecordInto(eng, iv, seq, contentType, src, srcOff, 0, out, at, scr)
    }
    return at - outOff
}

/// 按 maxFragment 拆成多条记录，返回拼接后的 wire 字节。
public func sealFragments(eng: RecordEngine, iv: Array<Byte>, seqStart: Int64, contentType: Int64,
                         payload: Array<Byte>, maxFragment: Int64): Array<Byte> {
    let cap = if (maxFragment <= 0) { MAX_PLAINTEXT } else { maxFragment }
    let total = Int64(payload.size)
    // 输出长度可以算死：每条记录 = 5 头 + n 明文 + 1 类型字节 + 16 tag。
    // 一次分配到位 ⇒ 末尾不需要再 out[0..at] 拷一遍（两者恒等）。
    let fragCount = if (total == 0) { 1 } else { (total + cap - 1) / cap }
    let out = Array<Byte>(fragCount * (RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN) + total, repeat: 0)
    let wrote = sealFragmentsInto(eng, iv, seqStart, contentType, payload, 0, total, cap, out, 0,
        RecordScratch())
    if (wrote != Int64(out.size)) {
        throw IllegalArgumentException("tls13: fragment size accounting drifted ${wrote}/${out.size}")
    }
    return out
}

/// 解封一条记录 record[off..off+len)（含 5 字节头），明文写进 scr.plain，
/// 返回 (内层内容类型, 明文有效长度)。失败返回 None（tag 不匹配、长度非法）。
/// 注意：返回的长度是 scr.plain 前缀的有效长度，槽会被下一次调用覆盖。
public func openRecordInto(eng: RecordEngine, iv: Array<Byte>, seq: Int64, record: Array<Byte>,
                          off: Int64, len: Int64, scr: RecordScratch): Option<(Int64, Int64)> {
    if (len < RECORD_HEADER_LEN + AEAD_TAG_LEN) {
        return None
    }
    let ctype = Int64(record[off])
    let major = Int64(record[off + 1])
    let minor = Int64(record[off + 2])
    if (major != 0x03 || minor < 0x01 || minor > 0x04) {
        return None
    }
    let field = (Int64(record[off + 3]) << 8) | Int64(record[off + 4])
    if (field < AEAD_TAG_LEN || RECORD_HEADER_LEN + field != len) {
        return None
    }
    scr.ensurePlain(field - AEAD_TAG_LEN)
    // AAD 是那 5 字节外层头。就地取 record 的同一段会让同一个数组被钉两次，
    // 所以把头拷进 scr.hdr（5 字节）当作 AAD 源——密文源仍是 record 本身。
    scr.hdr[0..RECORD_HEADER_LEN] = record[off..(off + RECORD_HEADER_LEN)]
    writeNonceFromIv(scr.nonce, iv, seq)
    let got = eng.openInto(scr.nonce, record, off + RECORD_HEADER_LEN, field, scr.hdr, 0,
        RECORD_HEADER_LEN, scr.plain, 0)
    match (got) {
        case None => None
        case Some(size) =>
            if (size == 0) {
                None
            } else {
                // 内层布局是 [payload][content_type][零填充]（RFC 8446 §5.4）。
                // 必须先剥掉尾部零再取类型：REALITY 服务端把自己的握手塞进
                // "和伪装目标同长"的记录里，尾部必然是零填充，直接取末字节会拿到 0。
                // Go 侧同样这么处理（尾部零按 padding 丢弃，因此以 0x00 结尾的
                // 应用数据会丢这几个零 —— 与上游行为一致）。
                var i = size - 1
                while (i >= 0 && Int64(scr.plain[i]) == 0) {
                    i = i - 1
                }
                if (i < 0) {
                    // 整条都是填充（纯掩护流量）：没有内容，等价于一条空握手记录
                    Some((CT_HANDSHAKE, 0))
                } else {
                    Some((Int64(scr.plain[i]), i))
                }
            }
    }
}

/// 解封一条完整记录（含 5 字节头）。失败返回 None（tag 不匹配、长度非法）。
public func openRecord(eng: RecordEngine, iv: Array<Byte>, seq: Int64,
                      record: Array<Byte>): Option<(Int64, Array<Byte>)> {
    let scr = RecordScratch()
    match (openRecordInto(eng, iv, seq, record, 0, Int64(record.size), scr)) {
        case None => None
        case Some((t, n)) =>
            // 载荷要独立成数组交给调用方（它可能长期持有），这是本层唯一的一次分配。
            let out = Array<Byte>(n, repeat: 0)
            if (n > 0) {
                out[0..n] = scr.plain[0..n]
            }
            Some((t, out))
    }
}

/// 形状受限的记录封装：返回的 wire 记录总长（含 5 字节头）**恰好**等于 totalLen，
/// 差值用零补在 innerPlaintext 尾部。这是 REALITY 服务端给自家飞行"复刻伪装目标
/// 记录长度"的唯一手段（对照 utls/conn.go:541-578 的 [REALITY SECTION]：
/// `padding = handshakeLen[i] - (len(record) + tag)`）。
/// inner 传 innerPlaintext(contentType, payload)；NST 那条掩护记录传 [0x17]。
/// totalLen 容不下 (头 + 1 字节类型 + tag) 时返回空数组，由调用方判失败。
public func sealRecordSized(eng: RecordEngine, iv: Array<Byte>, seq: Int64, inner: Array<Byte>,
                          totalLen: Int64): Array<Byte> {
    let minLen = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN
    if (totalLen < minLen) {
        return Array<Byte>(0, repeat: 0)
    }
    let bodyLen = totalLen - RECORD_HEADER_LEN - AEAD_TAG_LEN
    if (Int64(inner.size) > bodyLen) {
        return Array<Byte>(0, repeat: 0) // 装不下
    }
    // body 零填充后原地加密到 wire；两步各一次分配，比旧实现（body + hdr + sealed + concat）
    // 少两次，且不再有「先 Seal 再 concat 拷一遍」的整份密文拷贝。
    let body = Array<Byte>(bodyLen, repeat: 0)
    if (Int64(inner.size) > 0) {
        body[0..Int64(inner.size)] = inner
    }
    let wire = Array<Byte>(totalLen, repeat: 0)
    let scr = RecordScratch()
    // AAD 用 scr.hdr，密文写 wire[5..]：两者必须是不同数组，否则同一个数组会被钉两次。
    writeRecordHeader(scr.hdr, PROTECTED_CONTENT_TYPE, RECORD_LEGACY_VERSION,
        bodyLen + AEAD_TAG_LEN)
    writeNonceFromIv(scr.nonce, iv, seq)
    eng.sealInto(scr.nonce, body, 0, bodyLen, scr.hdr, 0, RECORD_HEADER_LEN, wire,
        RECORD_HEADER_LEN)
    wire[0..RECORD_HEADER_LEN] = scr.hdr
    return wire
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

    /// next() 的零拷贝版本：返回的是内部缓冲的**别名视图**（仓颉切片语义），
    /// 只在下一次 feed/nextView 之前有效。调用方必须在返回后立即消费完（解密/追加），
    /// 不得跨读持有——命令层（handshake13/server13）的 feedRecord 都满足该约束。
    public func nextView(): Option<Array<Byte>> {
        match (peekLength()) {
            case Some(total) =>
                if (total > end - start) {
                    None
                } else {
                    let v = buf[start..(start + total)]
                    start = start + total
                    if (start == end) {
                        start = 0
                        end = 0
                    }
                    Some(v)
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
/// 单连接单向 wire 复用缓冲的保留上限。REALITY/mihomo 的常规写块远小于此，
/// 取 128KiB 既能覆盖绝大多数写入，又把 8 流并发时的常驻内存钉在 ~2MiB 量级。
public const WIRE_KEEP_MAX: Int64 = 131072

public class RecordKeys {
    public var key: Array<Byte>
    public var iv: Array<Byte>
    public var seq: Int64
    public let suite: Tls13Suite

    // 引擎/契约对象都按密钥缓存。旧写法每条记录都 suite.aead(key) → 纯仓颉 AES 轮密钥
    // 展开 + GHASH H + 一次 EVP_CTX new/free，实测这一项就吃掉吞吐的一大截。
    // 命中判据是「键内容实测相等」（≤32 字节比较，相对一条记录可以忽略），
    // 因此即使外部直接改 public var key 也不会拿到旧密钥的引擎。
    private var engCache: Option<RecordEngine> = None
    private var engKey: Array<Byte> = Array<Byte>(0, repeat: 0)
    // 契约对象的缓存标记独立于引擎：两个缓存各自按密钥内容失效，
    // 否则交替调用 engine()/aead() 会互相把对方打掉，等于没缓存。
    private var aeadCache: Option<AEAD> = None
    private var aeadKey: Array<Byte> = Array<Byte>(0, repeat: 0)
    private let scr = RecordScratch()
    // 复用 wire 输出缓冲的上限：超过就退回现场分配，避免一条大写入把缓冲永久留在连接上。
    var wire: Array<Byte> = Array<Byte>(0, repeat: 0)

    public init(s: Tls13Suite, k: Array<Byte>, i: Array<Byte>) {
        suite = s
        key = k
        iv = i
        seq = 0
    }

    // 快照必须是独立数组：仓颉的 arr[a..b] 在取值位置返回的是**别名**（实测改 b[0] 会
    // 连着改 a[0]），拿它当缓存判据等于「永不失效」——原地覆写 key 时直接取旧引擎。
    private func snapshot(a: Array<Byte>): Array<Byte> {
        let out = Array<Byte>(a.size, repeat: 0)
        out[0..a.size] = a
        return out
    }

    private func sameKey(a: Array<Byte>, b: Array<Byte>): Bool {
        if (a.size != b.size) {
            return false
        }
        for (i in 0..a.size) {
            if (a[i] != b[i]) {
                return false
            }
        }
        return true
    }

    /// 本方向的记录层引擎（EVP 可用时就地加解密，否则内部回退到 AEAD 契约）。
    public func engine(): RecordEngine {
        match (engCache) {
            case Some(e) =>
                if (sameKey(engKey, key)) {
                    return e
                }
            case None => ()
        }
        let e = RecordEngine(suite, key)
        engCache = Some(e)
        engKey = snapshot(key)
        aeadCache = None
        return e
    }

    /// AEAD 契约对象（按密钥缓存）。保留原签名，行为不变，只是不再每帧重建。
    public func aead(): AEAD {
        match (aeadCache) {
            case Some(a) =>
                if (sameKey(aeadKey, key)) {
                    return a
                }
            case None => ()
        }
        let a = suite.aead(key)
        aeadCache = Some(a)
        aeadKey = snapshot(key)
        return a
    }

    public func seal(contentType: Int64, payload: Array<Byte>): Array<Byte> {
        let r = sealRecord(engine(), iv, seq, contentType, payload)
        seq = seq + 1
        return r
    }

    public func open(record: Array<Byte>): Option<(Int64, Array<Byte>)> {
        let r = openRecord(engine(), iv, seq, record)
        seq = seq + 1
        return r
    }

    /// 热路径就地封装：把 src[srcOff..srcOff+total) 按 maxFragment 封成若干条记录，
    /// 写进本方向复用的 wire 缓冲，返回 (缓冲, 有效长度) 与下一条记录的序号。
    /// 调用方必须在下一次 sealWire 之前把这段字节交给底层写出去（同一缓冲会被覆盖）。
    public func sealWire(contentType: Int64, src: Array<Byte>, srcOff: Int64, total: Int64,
        maxFragment: Int64): (Array<Byte>, Int64) {
        let cap = if (maxFragment <= 0) { MAX_PLAINTEXT } else { maxFragment }
        let fragCount = if (total == 0) { 1 } else { (total + cap - 1) / cap }
        let need = fragCount * (RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN) + total
        let out = if (need <= Int64(WIRE_KEEP_MAX) && need <= Int64(wire.size)) {
            wire
        } else if (need <= WIRE_KEEP_MAX) {
            wire = Array<Byte>(need, repeat: 0)
            wire
        } else {
            // 超大写入：用一次性数组，不把峰值尺寸固化到连接上
            Array<Byte>(need, repeat: 0)
        }
        let wrote = sealFragmentsInto(engine(), iv, seq, contentType, src, srcOff, total, cap, out,
            0, scr)
        seq = seq + fragCount
        return (out, wrote)
    }

    /// 热路径就地解封：解 record[off..off+len)，把明文留在本方向的 scratch.plain 里，
    /// 返回 (内层内容类型, 明文长度)。缓冲在下一次 openWire 前有效。
    public func openWire(record: Array<Byte>, off: Int64, len: Int64): Option<(Int64, Int64)> {
        let r = openRecordInto(engine(), iv, seq, record, off, len, scr)
        seq = seq + 1
        return r
    }

    /// 本次 openWire 留下的明文（与 openWire 返回的长度配对使用）。
    public func lastPlain(): Array<Byte> {
        scr.plain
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
        // 换密钥 ⇒ 引擎与契约对象都必须重建（sameKey 也会兜住，这里显式失效是为了
        // 让「旧密钥对象不可能被继续复用」这件事在代码里可读）。
        engCache = None
        aeadCache = None
        engKey = Array<Byte>(0, repeat: 0)
        aeadKey = Array<Byte>(0, repeat: 0)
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
        let r = sealFragments(write.engine(), write.iv, write.seq, contentType, payload,
            maxFragment)
        let n = 1 + (payload.size - 1) / maxFragment
        write.seq = write.seq + n
        return r
    }

    /// 热路径：从调用方缓冲的 [offset, offset+length) 直接分片封装，
    /// 写进写方向复用的 wire 缓冲，返回 (缓冲, 有效长度)。
    /// 相比旧写法省掉「先把明文拷成 payload 数组」这一步；缓冲在下一次调用前有效。
    public func sealFrom(contentType: Int64, buffer: Array<Byte>, offset: Int64,
                         length: Int64): (Array<Byte>, Int64) {
        return write.sealWire(contentType, buffer, offset, length, maxFragment)
    }

    /// 热路径：就地解封 record[off..off+len)，明文留在读方向的 scratch.plain 里，
    /// 返回 (内层内容类型, 明文长度)。配合 readPlain() 使用，省掉每条记录一次载荷数组分配。
    public func openFrom(record: Array<Byte>, off: Int64, len: Int64): Option<(Int64, Int64)> {
        return read.openWire(record, off, len)
    }

    public func readPlain(): Array<Byte> {
        return read.lastPlain()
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

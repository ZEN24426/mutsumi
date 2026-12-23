package mutsumi_core.component.tls

// TLS 1.3 握手消息的编解码（批 150-D，对照 RFC 8446 §4 + Go crypto/tls/types.go
// 的 marshal/write，REALITY 客户端/服务端都要用）。
//
// 两条硬约束，都是从 Go 那边照搬的：
//   1) 长度越界一律返回 None / 不 panic：握手字节来自不可信的对端。
//   2) 解析器必须容忍"一条消息跨多条记录、一条记录含多条消息"——REALITY 服务端
//      是按目标站点的记录长度**镜像**发包的（utls/reality.go 的 handshakeLen 循环），
//      所以记录边界和消息边界没有任何对应关系。上层用 MessageAssembler 处理。

import std.collection.ArrayList


// concat / concatBytes / u16Bytes / u24Bytes / ParsedExt 由同包的 key_schedule.cj、hello_spec.cj 提供。

/// 握手消息类型（RFC 8446 §4.2.3，另加 TLS 1.2 的 client_hello=1 复用）。
public const HS_CLIENT_HELLO: Int64 = 1
public const HS_SERVER_HELLO: Int64 = 2
public const HS_NEW_SESSION_TICKET: Int64 = 4
public const HS_END_OF_EARLY_DATA: Int64 = 6
public const HS_ENCRYPTED_EXTENSIONS: Int64 = 8
public const HS_CERTIFICATE: Int64 = 11
public const HS_CERTIFICATE_REQUEST: Int64 = 13
public const HS_CERTIFICATE_VERIFY: Int64 = 15
public const HS_FINISHED: Int64 = 20
public const HS_KEY_UPDATE: Int64 = 24
public const HS_MESSAGE_HASH: Int64 = 254

public const EXT_SERVER_NAME: Int64 = 0x0000
public const EXT_MAX_FRAGMENT_LENGTH: Int64 = 0x0001
public const EXT_SUPPORTED_GROUPS: Int64 = 0x000a
public const EXT_SIGNATURE_ALGS: Int64 = 0x000d
public const EXT_KEY_SHARE: Int64 = 0x0033
public const EXT_SUPPORTED_VERSIONS: Int64 = 0x002b
public const EXT_PSK_KEX_MODES: Int64 = 0x002d
public const EXT_EARLY_DATA: Int64 = 0x002a
// extensionCookie = 22（Go crypto/tls/types.go）。原先写成 0x002c 会让
// parseServerHello 的 HRR 判定永远命不中（服务端 SH 里不会出现 0x002c）。
public const EXT_COOKIE: Int64 = 0x0016
public const EXT_PRE_SHARED_KEY: Int64 = 0x0029
public const EXT_ALPN: Int64 = 0x0010
public const EXT_RENEGOTIATION_INFO: Int64 = 0xff01
// 以下五个只在"复用目标 ServerHello"（REALITY 服务端）时用到，取值同 Go 的
// crypto/tls/types.go：statusRequest=5、supportedPoints=11、sct=18、
// extendedMasterSecret=23、sessionTicket=35。
public const EXT_STATUS_REQUEST: Int64 = 0x0005
public const EXT_SUPPORTED_POINTS: Int64 = 0x000b
public const EXT_SCT: Int64 = 0x0012
public const EXT_EXTENDED_MASTER_SECRET: Int64 = 0x0017
public const EXT_SESSION_TICKET: Int64 = 0x0023
public const EXT_ENCRYPTED_CLIENT_HELLO: Int64 = 0xfe0d

/// 签名方案（RFC 8446 §4.2.3 + TLS 1.3 注册表），只列本仓会用的。
public const SIG_RSA_PKCS1_SHA256: Int64 = 0x0401
public const SIG_ECDSA_P256_SHA256: Int64 = 0x0403
public const SIG_RSA_PSS_RSAE_SHA256: Int64 = 0x0804
public const SIG_ED25519: Int64 = 0x0807
public const SIG_RSA_PSS_PSS_SHA256: Int64 = 0x0809

/// RFC 8446 §4.1.3 的 HelloRetryRequest 专用 random：SHA-256("HelloRetryRequest")。
/// 断言在 tMsgs13B 里（m13.hrr.sha），别把它和 "TLS 1.3, HRR Cookie" 搞混——后者是
/// cookie 加密用的密钥名，哈希值完全不同。
public func helloRetryRandom(): Array<Byte> {
    [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
        0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
        0xc8, 0xa8, 0x33, 0x9c,
    ]
}


/// 只读游标。任何一次越界读取都把 `bad` 置位并返回零值，调用方在末尾统一检查，
/// 这样解析代码里不必到处写 if-return。
public class Cursor {
    public let buf: Array<Byte>
    public var pos: Int64
    public var bad: Bool = false

    public init(b: Array<Byte>) {
        buf = b
        pos = 0
    }

    public init(b: Array<Byte>, at: Int64) {
        buf = b
        pos = at
    }

    public func left(): Int64 {
        let n = buf.size - pos
        return if (n < 0) { 0 } else { n }
    }

    public func u8(): Int64 {
        if (pos + 1 > buf.size) {
            bad = true
            return 0
        }
        let at = pos
        pos = pos + 1
        Int64(buf[at])
    }

    public func u16(): Int64 {
        if (pos + 2 > buf.size) {
            bad = true
            return 0
        }
        let at = pos
        pos = pos + 2
        (Int64(buf[at]) << 8) | Int64(buf[at + 1])
    }

    public func u24(): Int64 {
        if (pos + 3 > buf.size) {
            bad = true
            return 0
        }
        let at = pos
        pos = pos + 3
        (Int64(buf[at]) << 16) | (Int64(buf[at + 1]) << 8) | Int64(buf[at + 2])
    }

    public func u32(): Int64 {
        if (pos + 4 > buf.size) {
            bad = true
            return 0
        }
        let at = pos
        pos = pos + 4
        (Int64(buf[at]) << 24) | (Int64(buf[at + 1]) << 16) |
            (Int64(buf[at + 2]) << 8) | Int64(buf[at + 3])
    }

    public func take(n: Int64): Array<Byte> {
        if (n < 0 || pos + n > buf.size) {
            bad = true
            return Array<Byte>(0, repeat: 0)
        }
        let at = pos
        pos = pos + n
        Array<Byte>(n, { i => buf[at + i] })
    }

    /// opaque8 / opaque16 / opaque24：先读长度域，再读该长度的数据。
    public func opaque8(): Array<Byte> {
        take(u8())
    }

    public func opaque16(): Array<Byte> {
        take(u16())
    }

    public func opaque24(): Array<Byte> {
        take(u24())
    }

    /// 扩展表：type(u16) + data(opaque16)，长度域本身是 u16。
    public func extensions(): Array<ParsedExt> {
        let out = ArrayList<ParsedExt>()
        let total = u16()
        let end = pos + total
        if (end > buf.size) {
            bad = true
            return out.toArray()
        }
        while (pos + 4 <= end) {
            let t = u16()
            let d = opaque16()
            if (bad) {
                return out.toArray()
            }
            out.add(ParsedExt(t, d))
        }
        if (pos != end) {
            bad = true
        }
        out.toArray()
    }

    /// 读取恰好 n 个 u16（组列表、签名算法列表都用它）。
    public func u16List(n: Int64): Array<Int64> {
        let out = ArrayList<Int64>()
        for (_ in 0..n) {
            let v = u16()
            if (bad) {
                break
            }
            out.add(v)
        }
        out.toArray()
    }
}

/// 写侧的 opaque 长度前缀。
public func withLen16(data: Array<Byte>): Array<Byte> {
    concat([u16Bytes(data.size), data])
}

public func withLen24(data: Array<Byte>): Array<Byte> {
    concat([u24Bytes(data.size), data])
}

public func withLen8(data: Array<Byte>): Array<Byte> {
    concat([[UInt8(data.size)], data])
}

/// 加握手头：type(1) + length(3)。
public func handshakeMsg(msgType: Int64, body: Array<Byte>): Array<Byte> {
    concat([[UInt8(msgType)], u24Bytes(body.size), body])
}

/// 通用解析：返回 (类型, 消息体)。长度不足或超长返回 None。
public func parseHandshakeMsg(buf: Array<Byte>): Option<(Int64, Array<Byte>)> {
    if (buf.size < 4) {
        return None
    }
    let t = Int64(buf[0])
    let l = (Int64(buf[1]) << 16) | (Int64(buf[2]) << 8) | Int64(buf[3])
    if (l <= 0 || 4 + l > buf.size) {
        return None
    }
    Some((t, Array<Byte>(l, { i => buf[4 + i] })))
}

/// 握手消息流切分器：把"记录字节流"切成一条条完整消息。
/// REALITY 的对端会按目标站点的记录长度切分，所以这里只认消息长度域。
public class MessageAssembler {
    private let buf = ArrayList<Byte>()

    public init() {}

    public func feed(data: Array<Byte>): Unit {
        for (b in data) {
            buf.add(b)
        }
    }

    public func pending(): Int64 {
        buf.size
    }

    /// 头部可读且消息完整时返回总长（含 4 字节头）。
    public func peekLength(): Option<Int64> {
        if (buf.size < 4) {
            return None
        }
        let a = buf.toArray()
        let l = (Int64(a[1]) << 16) | (Int64(a[2]) << 8) | Int64(a[3])
        if (4 + l > buf.size) {
            return None
        }
        Some(4 + l)
    }

    public func next(): Option<Array<Byte>> {
        match (peekLength()) {
            case None => None
            case Some(total) =>
                let a = buf.toArray()
                let msg = Array<Byte>(total, { i => a[i] })
                let rest = Array<Byte>(buf.size - total, { i => a[total + i] })
                buf.clear()
                for (b in rest) {
                    buf.add(b)
                }
                Some(msg)
        }
    }
}

/// 在扩展表里按类型查第一个匹配项。
public func findExt(exts: Array<ParsedExt>, t: Int64): Option<ParsedExt> {
    for (e in exts) {
        if (e.extType == t) {
            return Some(e)
        }
    }
    return None
}

/// ServerHello（RFC 8446 §4.1.3）。
public class ServerHelloMsg {
    public var legacyVersion: Int64 = 0
    public var random: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var sessionId: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var cipherSuite: Int64 = 0
    public var compression: Int64 = 0
    public var exts: Array<ParsedExt> = []
    // 常用派生字段（缺失时为 -1 / 空）
    public var supportedVersion: Int64 = -1
    public var keyShareGroup: Int64 = -1
    public var keyShareData: Array<Byte> = []
    // RFC 8448 §5 的 HRR 用的是随机数而非 sentinel（合规性存疑），所以状态机按
    // "sentinel 或含 cookie 扩展"判定；isHelloRetryRequest() 保留 RFC 8446 的严格语义。
    public var isRetryRequest: Bool = false

    public init() {}

    /// HRR 的判定：random == hello_retry_request_random（RFC 8446 §4.1.3）。
    /// 该常量是 SHA-256("HelloRetryRequest")，Go 侧同名（helloRetryRequestRandom）。
    public func isHelloRetryRequest(): Bool {
        if (random.size != 32) {
            return false
        }
        let want = helloRetryRandom()
        for (i in 0..32) {
            if (random[i] != want[i]) {
                return false
            }
        }
        return true
    }

    public func groupData(group: Int64): Array<Byte> {
        // key_share 可能带多个条目（服务端理论上只回一个，但照单解析更稳）
        var c = Cursor(keyShareRaw(), 0)
        while (!c.bad && c.left() >= 4) {
            let g = c.u16()
            let d = c.opaque16()
            if (g == group) {
                return d
            }
        }
        return []
    }

    /// 原始 key_share 扩展体（无则空）。
    public func keyShareRaw(): Array<Byte> {
        match (findExt(exts, EXT_KEY_SHARE)) {
            case None => []
            case Some(e) => e.data
        }
    }

    public func ext(t: Int64): Option<ParsedExt> {
        findExt(exts, t)
    }
}

/// 解析 ServerHello（可带 5 字节记录头，可带尾部冗余）。
public func parseServerHello(buf: Array<Byte>): Option<ServerHelloMsg> {
    var p: Int64 = 0
    if (p + 5 <= buf.size && buf[p] == 22) {
        p = p + 5
    }
    let from = p
    match (parseHandshakeMsg(Array<Byte>(buf.size - from, { i => buf[from + i] }))) {
        case None => None
        case Some((msgType, body)) =>
            if (msgType != HS_SERVER_HELLO) {
                return None
            }
            let c = Cursor(body, 0)
            let h = ServerHelloMsg()
            h.legacyVersion = c.u16()
            h.random = c.take(32)
            h.sessionId = c.opaque8()
            h.cipherSuite = c.u16()
            h.compression = c.u8()
            h.exts = c.extensions()
            if (c.bad) {
                return None
            }
            match (h.ext(EXT_SUPPORTED_VERSIONS)) {
                case Some(e) =>
                    let v = Cursor(e.data, 0)
                    h.supportedVersion = v.u16()
                case None => ()
            }
            if (h.supportedVersion < 0 && h.cipherSuite != 0) {
                // 有些实现对 1.3 省略 supported_versions（不合规，但 Go 会看 legacy 版本）
                h.supportedVersion = 0x0304
            }
            h.isRetryRequest = h.isHelloRetryRequest() || h.ext(EXT_COOKIE).isSome()
            var kc = Cursor(h.keyShareRaw(), 0)
            if (kc.left() >= 4) {
                h.keyShareGroup = kc.u16()
                h.keyShareData = kc.opaque16()
            }
            Some(h)
    }
}

/// 扩展表编码器：内层 type(u16)+opaque16(data)，外层 u16 总长。
public func encodeExt(e: ParsedExt): Array<Byte> {
    concatBytes([u16Bytes(e.extType), withLen16(e.data)])
}

public func encodeExtList(exts: Array<ParsedExt>): Array<Byte> {
    let items = ArrayList<Byte>()
    for (e in exts) {
        for (b in encodeExt(e)) {
            items.add(b)
        }
    }
    withLen16(items.toArray())
}

/// ServerHello 消息体（服务端发 / 测试回环用）。
public func encodeServerHelloBody(h: ServerHelloMsg): Array<Byte> {
    concatBytes([u16Bytes(h.legacyVersion), h.random, withLen8(h.sessionId),
        u16Bytes(h.cipherSuite), [UInt8(h.compression)], encodeExtList(h.exts)])
}

/// EncryptedExtensions 消息体：只有扩展表。
public func encodeEncryptedExtensions(exts: Array<ParsedExt>): Array<Byte> {
    encodeExtList(exts)
}

/// EncryptedExtensions（type 8）：只有扩展表。
public func parseEncryptedExtensions(body: Array<Byte>): Option<Array<ParsedExt>> {
    let c = Cursor(body, 0)
    let e = c.extensions()
    if (c.bad) {
        return None
    }
    Some(e)
}

/// Certificate（type 11）：context + 证书链（每项 cert_data + 扩展）。
public class CertificateMsg {
    public var context: Array<Byte> = []
    public let certs = ArrayList<Array<Byte>>()

    public init() {}
}

public func parseCertificateMsg(body: Array<Byte>): Option<CertificateMsg> {
    let c = Cursor(body, 0)
    let m = CertificateMsg()
    m.context = c.opaque8()
    let total = c.u24()
    if (c.bad || total > c.left()) {
        return None
    }
    let end = c.pos + total
    while (c.pos < end) {
        let der = c.opaque24()
        if (c.bad) {
            return None
        }
        c.extensions() // 单证书扩展，本仓不用，但要推进游标校验长度
        if (c.bad) {
            return None
        }
        m.certs.add(der)
    }
    if (c.pos != end) {
        return None
    }
    Some(m)
}

public func encodeCertificateMsg(context: Array<Byte>, certs: Array<Array<Byte>>): Array<Byte> {
    let items = ArrayList<Byte>()
    for (der in certs) {
        for (b in concat([withLen24(der), withLen16([])])) {
            items.add(b)
        }
    }
    let body = items.toArray()
    concatBytes([withLen8(context), u24Bytes(body.size), body])
}

/// CertificateVerify（type 15）。
public class CertVerifyMsg {
    public var scheme: Int64 = 0
    public var signature: Array<Byte> = []

    public init() {}
}

public func parseCertVerify(body: Array<Byte>): Option<CertVerifyMsg> {
    let c = Cursor(body, 0)
    let m = CertVerifyMsg()
    m.scheme = c.u16()
    m.signature = c.opaque16()
    if (c.bad || c.left() != 0) {
        return None
    }
    Some(m)
}

public func encodeCertVerify(scheme: Int64, signature: Array<Byte>): Array<Byte> {
    concatBytes([u16Bytes(scheme), withLen16(signature)])
}

/// CertificateRequest（type 13，服务端要求客户端证书时用；RFC 8448 §6 有向量）。
/// 注意 RFC 8446 §4.3.2 的形状：context + **extensions**，签名算法与可接受 CA
/// 都是扩展（13 / 48），不是消息体里的直写字段——Go 的 certificateRequestMsgTLS13 同。
public class CertRequestMsg {
    public var context: Array<Byte> = []
    public var exts: Array<ParsedExt> = []

    public init() {}

    /// signature_algorithms 扩展（13）里的算法表；无扩展则空。
    public func sigAlgs(): Array<Int64> {
        match (findExt(exts, EXT_SIGNATURE_ALGS)) {
            case None => []
            case Some(e) =>
                let c = Cursor(e.data, 0)
                c.u16List(c.u16() / 2)
        }
    }
}

public func parseCertRequest(body: Array<Byte>): Option<CertRequestMsg> {
    let c = Cursor(body, 0)
    let m = CertRequestMsg()
    m.context = c.opaque8()
    m.exts = c.extensions()
    if (c.bad || c.left() != 0) {
        return None
    }
    Some(m)
}

/// CertificateRequest 消息体（150-E 服务端发）：context + 扩展表。
public func encodeCertRequest(context: Array<Byte>, exts: Array<ParsedExt>): Array<Byte> {
    concatBytes([withLen8(context), encodeExtList(exts)])
}

/// Finished（type 20）：verify_data 占满消息体（长度 = 哈希长度，无显式长度域）。
public func parseFinished(body: Array<Byte>): Option<Array<Byte>> {
    if (body.size == 0) {
        return None
    }
    Some(Array<Byte>(body.size, { i => body[i] }))
}

public func encodeFinished(verifyData: Array<Byte>): Array<Byte> {
    verifyData
}

/// NewSessionTicket（type 4）。
public class NewSessionTicketMsg {
    public var lifetime: Int64 = 0
    public var ageAdd: Int64 = 0
    public var nonce: Array<Byte> = []
    public var ticket: Array<Byte> = []
    public var exts: Array<ParsedExt> = []

    public init() {}
}

public func parseNewSessionTicket(body: Array<Byte>): Option<NewSessionTicketMsg> {
    let c = Cursor(body, 0)
    let m = NewSessionTicketMsg()
    m.lifetime = c.u32()
    m.ageAdd = c.u32()
    m.nonce = c.opaque8()
    m.ticket = c.opaque16()
    m.exts = c.extensions()
    if (c.bad) {
        return None
    }
    Some(m)
}

public func encodeNewSessionTicket(lifetime: Int64, ageAdd: Int64, nonce: Array<Byte>,
                                   ticket: Array<Byte>, exts: Array<Byte>): Array<Byte> {
    concatBytes([u32Bytes(lifetime), u32Bytes(ageAdd), withLen8(nonce), withLen16(ticket),
        withLen16(exts)])
}

/// KeyUpdate（type 24）。
public const KEY_UPDATE_NOT_REQUESTED: Int64 = 0
public const KEY_UPDATE_REQUESTED: Int64 = 1

public func encodeKeyUpdate(requestUpdate: Int64): Array<Byte> {
    [UInt8(requestUpdate)]
}

public func parseKeyUpdate(body: Array<Byte>): Option<Int64> {
    if (body.size != 1 || (body[0] != 0 && body[0] != 1)) {
        return None
    }
    Some(Int64(body[0]))
}

/// EndOfEarlyData（type 6）：空消息体。
public func encodeEndOfEarlyData(): Array<Byte> {
    Array<Byte>(0, repeat: 0)
}

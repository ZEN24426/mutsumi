package mutsumi_core.component.tls

// 最小 DER / X.509 读取器（批 150-D）。
//
// 为什么自写：REALITY 的核验要从未认证的证书 DER 里取两样东西——SPKI 里的 Ed25519
// 公钥（服务端把 HMAC-SHA512(authKey, pub) 写进证书尾部，见 utls/reality.go）和外层
// signatureValue（Go 侧是 certs[0].PublicKey / certs[0].Signature）。仓颉 std 没有
// x509（component/ca/ca.cj 里就注明了），而这条路径必须在鸿蒙上也能跑，所以不走 FFI。
//
// 硬约束同 msgs13：长度越界一律 Option::None / 不 panic，输入全来自不可信对端。

import std.collection.ArrayList


public class Tlv {
    public let tag: Int64
    public let body: Array<Byte>
    /// 含 tag/length 头的完整 DER 节点（验签、重签名都要用这段，见 Go 的 RawTBS）。
    public let full: Array<Byte>

    public init(t: Int64, b: Array<Byte>, f: Array<Byte>) {
        tag = t
        body = b
        full = f
    }

    public func children(): Array<Tlv> {
        readSeq(body)
    }

    /// 取第 i 个子节点（不存在返回 None）。
    public func child(i: Int64): Option<Tlv> {
        let cs = children()
        return if (i < 0 || i >= cs.size) { None } else { Some(cs[i]) }
    }
}

/// 从 at 起读一个 TLV，返回 (节点, 下一个偏移)。任何不一致都返回 None。
public func readTlv(buf: Array<Byte>, at: Int64): Option<(Tlv, Int64)> {
    if (at < 0 || at + 2 > buf.size) {
        return None
    }
    let t = Int64(buf[at])
    if ((t & 0x1f) == 0x1f) {
        return None // 高位 tag 号：X.509 里本仓用不到，宁可拒绝
    }
    var p = at + 1
    let first = Int64(buf[p])
    p = p + 1
    var len = 0
    if (first < 128) {
        len = first
    } else {
        let n = first & 0x7f
        // 只接受能落进 Int64 的长度域；n==0 即 DER 不允许的不定长
        if (n == 0 || n > 8 || p + n > buf.size) {
            return None
        }
        if (buf[p] == 0) {
            return None // 前导零：DER 要求长度域最短编码（Go 的 cryptobyte 同样拒绝）
        }
        len = 0
        for (i in 0..n) {
            len = (len << 8) | Int64(buf[p + i])
        }
        if (len < 128) {
            return None // 能用短形式却用了长形式，同样不是最小编码
        }
        p = p + n
    }
    if (len < 0 || p + len > buf.size) {
        return None
    }
    let from = p
    let start = at
    let total = p + len - at
    let body = Array<Byte>(len, { i => buf[from + i] })
    let full = Array<Byte>(total, { i => buf[start + i] })
    Some((Tlv(t, body, full), p + len))
}

/// 兄弟节点序列（X.509 的 SEQUENCE OF / SET OF）。尾部有多余字节视为坏。
public func readSeq(buf: Array<Byte>): Array<Tlv> {
    let out = ArrayList<Tlv>()
    var at = 0
    while (at < buf.size) {
        match (readTlv(buf, at)) {
            case None => return []
            case Some((v, next)) =>
                out.add(v)
                at = next
        }
    }
    out.toArray()
}

/// DER 的 OID（body 不含 tag/len）转点分十进制。首字节打包前两段。
public func derOid(body: Array<Byte>): String {
    if (body.size < 1) {
        return ""
    }
    let head = Int64(body[0])
    var out = "${head / 40}.${head % 40}"
    var v = 0
    var i = 1
    while (i < body.size) {
        let b = Int64(body[i])
        v = (v << 7) | (b & 0x7f)
        if ((b & 0x80) == 0) {
            out = "${out}.${v}"
            v = 0
        } else if (i + 1 >= body.size) {
            return "" // 截断的弧
        }
        i = i + 1
    }
    out
}

/// 本仓关心的算法 OID（RFC 8410 / RFC 8017 / SEC1 + RFC 8446 §4.2.3 的用表）。
public const OID_ED25519: String = "1.3.101.112"
public const OID_RSA_ENCRYPTION: String = "1.2.840.113549.1.1.1"
public const OID_EC_PUBLIC_KEY: String = "1.2.840.10045.2.1"
public const OID_X25519: String = "1.3.101.110"
public const OID_RSA_PSS: String = "1.2.840.113549.1.1.10"

public class CertInfo {
    /// TBSCertificate 的完整 DER（含 tag/length 头），对齐 Go 的 x509.Certificate.RawTBS：
    /// 外层签名就是签在这段字节上（Go 侧用 ed25519.Verify(pub, rawTBS, sig) 可复现）。
    public var tbs: Array<Byte> = []
    public var spkiAlg: String = ""
    /// subjectPublicKey 的内容（已去掉未用位计数）。RSA 是 ASN.1 公钥，
    /// Ed25519 是裸 32 字节，EC 是未压缩点。
    public var pubKey: Array<Byte> = []
    /// EC 的曲线 OID（非 EC 为 ""）。
    public var curve: String = ""
    public var sigAlg: String = ""
    /// 外层 signatureValue（同 Go 的 cert.Signature）。
    public var signature: Array<Byte> = []
    /// X.509 的"人类"版本号（v1=1、v3=3）：DER 里存的是 0/1，同 Go 的 cert.Version。
    public var version: Int64 = 1
    public var serial: Array<Byte> = []
    public var issuer: Array<Byte> = []
    public var subject: Array<Byte> = []
    public var notBefore: String = ""
    public var notAfter: String = ""

    public init() {}

    public func isEd25519(): Bool {
        spkiAlg == OID_ED25519 && pubKey.size == 32
    }
}

/// BIT STRING 体 -> 位串字节（未用位必须为 0，否则判坏）。
func bitString(b: Array<Byte>): Option<Array<Byte>> {
    if (b.size < 1 || b[0] != 0) {
        return None
    }
    let from = 1
    Some(Array<Byte>(b.size - 1, { i => b[from + i] }))
}

/// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
public func parseCertDer(der: Array<Byte>): Option<CertInfo> {
    match (readTlv(der, 0)) {
        case None => None
        case Some((top, next)) =>
            if (top.tag != 0x30 || next != der.size) {
                return None
            }
            let parts = top.children()
            if (parts.size != 3) {
                return None
            }
            let tbs = parts[0]
            if (tbs.tag != 0x30) {
                return None
            }
            let sig = bitString(parts[2].body)
            match (sig) {
                case None => None
                case Some(sb) =>
                    let info = CertInfo()
                    info.tbs = tbs.full
                    info.signature = sb
                    match (parseAlgId(parts[1])) {
                        case None => return None
                        case Some((alg, _)) => info.sigAlg = alg
                    }
                    match (parseTbs(tbs.children())) {
                        case None => None
                        case Some(v) =>
                            info.version = v[0]
                            info.serial = v[1]
                            info.spkiAlg = v[2]
                            info.curve = v[3]
                            info.pubKey = v[4]
                            info.issuer = v[5]
                            info.subject = v[6]
                            info.notBefore = v[7]
                            info.notAfter = v[8]
                            Some(info)
                    }
            }
    }
}

/// AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
func parseAlgId(t: Tlv): Option<(String, String)> {
    if (t.tag != 0x30) {
        return None
    }
    let cs = t.children()
    if (cs.size < 1 || cs[0].tag != 0x06) {
        return None
    }
    let oid = derOid(cs[0].body)
    if (oid == "") {
        return None
    }
    var extra = ""
    if (cs.size >= 2 && cs[1].tag == 0x06) {
        extra = derOid(cs[1].body)
    }
    Some((oid, extra))
}

/// TBSCertificate 的固定前缀字段（version/serial/sigAlg/issuer/validity/subject/SPKI）。
/// 返回值按位置排：version, serial, spkiAlg, curve, pubKey, issuer, subject, notBefore, notAfter。
func parseTbs(cs: Array<Tlv>): Option<(Int64, Array<Byte>, String, String, Array<Byte>,
                                      Array<Byte>, Array<Byte>, String, String)> {
    var i = 0
    var version = 1
    if (i < cs.size && cs[i].tag == 0xa0) {
        let vs = cs[i].children()
        if (vs.size != 1 || vs[0].tag != 0x02) {
            return None
        }
        version = intOf(vs[0].body) + 1
        i = i + 1
    }
    if (i >= cs.size || cs[i].tag != 0x02) {
        return None
    }
    let serial = cs[i].body
    i = i + 1
    if (i + 4 >= cs.size) {
        return None
    }
    // signature AlgorithmIdentifier（与外层重复，本仓不复核）
    i = i + 1
    let issuer = cs[i].body
    i = i + 1
    let validity = cs[i].children()
    if (validity.size != 2) {
        return None
    }
    i = i + 1
    let subject = cs[i].body
    i = i + 1
    let spki = cs[i]
    if (spki.tag != 0x30) {
        return None
    }
    let sc = spki.children()
    if (sc.size != 2) {
        return None
    }
    match (parseAlgId(sc[0])) {
        case None => return None
        case Some((alg, curve)) =>
            match (bitString(sc[1].body)) {
                case None => None
                case Some(pub) =>
                    Some((version, serial, alg, curve, pub, issuer, subject,
                        timeOf(validity[0]), timeOf(validity[1])))
            }
    }
}

/// INTEGER（无符号解释，仅用于 version/序列号长度检查）。
func intOf(b: Array<Byte>): Int64 {
    var v = 0
    for (x in b) {
        v = (v << 8) | Int64(x)
    }
    v
}

/// Time ::= UTCTime | GeneralizedTime，取 ASCII。
func timeOf(t: Tlv): String {
    if (t.tag != 0x17 && t.tag != 0x18) {
        return ""
    }
    String.fromUtf8(t.body)
}

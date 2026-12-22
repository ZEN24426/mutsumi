package mutsumi_core.component.tls

// 最小 DER 写侧 + REALITY 服务端证书模板（批 150-E1）。
//
// 为什么需要"写"：REALITY 服务端的证书不是普通证书，而是 utls/reality.go:272-277
// 那个把**签名域当成 HMAC 槽位**的结构——
//   ed25519Priv, signedCert = x509.CreateCertificate(rand, &x509.Certificate{
//       SerialNumber: &big.Int{}}, 同一模板, ed25519Priv[32:], ed25519Priv)
//   然后 h = HMAC-SHA512(AuthKey, ed25519Priv[32:]); h.Sum(signedCert[len-64:])
// 即：整张证书的最后 64 字节被换成 HMAC，服务端"证书"因此变成一张自签但签名无效的
// Ed25519 证书。客户端（mihomo realityVerifier）只 x509.ParseCertificate 取
// Raw/Signature/SPKI，不做链校验也不验自签，所以这条路走得通。
//
// 本文件的模板与 Go 的输出**逐字节一致**（oracle：/home/zen/cjtmp/certgen，
// 固定种子 0102...20 得到 178 字节 DER，见 verify/src/t_reality150e.cj 的常量）。
// 之所以要逐字节一致：记录层要按伪装目标的长度塑形（sealRecordSized），
// Certificate 消息长度一旦和 Go 不同，塑形后的记录形状就变了。

import std.collection.ArrayList

import mutsumi_base.common.crypto.{cryptoRand, ed25519Public, ed25519Sign, hmacSHA512}

/// DER 长度域：<128 单字节；否则 0x80|n + n 字节大端。
public func derLen(n: Int64): Array<Byte> {
    if (n < 128) {
        return [UInt8(n)]
    }
    let tmp = ArrayList<Byte>()
    var v = n
    while (v > 0) {
        tmp.add(UInt8(v & 0xff))
        v = v >> 8
    }
    let body = ArrayList<Byte>()
    var i = tmp.size - 1
    while (i >= 0) {
        body.add(tmp[i])
        i = i - 1
    }
    concat([[UInt8(0x80 | body.size)], body.toArray()])
}

/// 一个 TLV。
public func derTlv(tag: Int64, body: Array<Byte>): Array<Byte> {
    concat([[UInt8(tag)], derLen(body.size), body])
}

public func derSeq(body: Array<Byte>): Array<Byte> {
    derTlv(0x30, body)
}

/// BIT STRING：首个内容字节是"未使用位数"（Ed25519 签名总是 0）。
public func derBitString(data: Array<Byte>): Array<Byte> {
    derTlv(0x03, concat([[UInt8(0)], data]))
}

/// AlgorithmIdentifier { OID 1.3.101.112 } —— Ed25519，无参数。
public func derAlgEd25519(): Array<Byte> {
    [UInt8(0x30), UInt8(0x05), UInt8(0x06), UInt8(0x03), UInt8(0x2b), UInt8(0x65), UInt8(0x70)]
}

/// SubjectPublicKeyInfo（Ed25519 的固定 44 字节）。
public func derSpkiEd25519(pub: Array<Byte>): Array<Byte> {
    derSeq(concat([derAlgEd25519(), derBitString(pub)]))
}

/// TBSCertificate 里除公钥外全固定的部分：
/// version=v3 [0]、serial=0、sig alg、空 Issuer、零值 Validity（GeneralizedTime，
/// 因为 Go 的 asn1 对 year<1950 走 GeneralizedTime）、空 Subject。
func derTbsPreamble(): Array<Byte> {
    let zeros = "00010101000000Z".toArray()
    concat([
        [UInt8(0xa0), UInt8(0x03), UInt8(0x02), UInt8(0x01), UInt8(0x02)],
        [UInt8(0x02), UInt8(0x01), UInt8(0x00)],
        derAlgEd25519(),
        [UInt8(0x30), UInt8(0x00)],
        derSeq(concat([[UInt8(0x18), UInt8(0x0f)], zeros, [UInt8(0x18), UInt8(0x0f)], zeros])),
        [UInt8(0x30), UInt8(0x00)]
    ])
}

/// 完整 TBSCertificate。
public func derTbsCertificate(pub: Array<Byte>): Array<Byte> {
    derSeq(concat([derTbsPreamble(), derSpkiEd25519(pub)]))
}

/// 自签 Ed25519 证书（模板 = utls 的那张）。seed 为 32 字节 Ed25519 种子。
/// 返回的 DER 末尾 64 字节是真实签名，可被 derReplaceSignature 覆盖成 HMAC。
public func derSelfSignedEd25519(seed: Array<Byte>): Option<Array<Byte>> {
    if (seed.size != 32) {
        return None
    }
    match (ed25519Public(seed)) {
        case None => None
        case Some(pub) =>
            // derTbsCertificate 已经是 TBSCertificate 的完整 TLV，Go 签的就是这份字节
            let tbsDer = derTbsCertificate(pub)
            match (ed25519Sign(seed, tbsDer)) {
                case None => None
                case Some(sig) =>
                    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
                    Some(derSeq(concat([tbsDer, derAlgEd25519(), derBitString(sig)])))
            }
    }
}

/// 把证书 DER 的最后 64 字节换成 HMAC-SHA512(authKey, pub)（对照 reality.go:275-277
/// 的 `h.Sum(signedCert[:len-64])`——就地覆盖，长度不变）。
/// 任何前置条件不满足都返回空数组，由调用方判失败。
public func derReplaceSignature(der: Array<Byte>, mac: Array<Byte>): Array<Byte> {
    if (der.size < 67 || mac.size != 64) {
        return Array<Byte>(0, repeat: 0)
    }
    let out = Array<Byte>(der.size, { i => der[i] })
    var i = 0
    while (i < 64) {
        out[out.size - 64 + i] = mac[i]
        i = i + 1
    }
    out
}

/// 一步到位：模板证书 + 本次连接的核验 HMAC。
public func realitySignedCert(template: Array<Byte>, pub: Array<Byte>,
    authKey: Array<Byte>): Array<Byte> {
    if (authKey.size != 32 || pub.size != 32) {
        return Array<Byte>(0, repeat: 0)
    }
    derReplaceSignature(template, hmacSHA512(authKey, pub))
}

/// 服务端进程内一份固定证书（对照 utls 的 onceValues(realityServerCert)：Go 全局一份，
/// 本端同样是进程全局一份，由 reality_server.cj 的 realityServerCertCached() 用互斥量守卫；
/// 与每个 RealityServerConfig 无关，差异见 AUDIT"批 150-E1/E2/E3"的偏差表第 1 条）。
/// 返回 (seed, 模板 DER)。
public func realityServerCertTemplate(): (Array<Byte>, Array<Byte>) {
    let seed = cryptoRand(32)
    match (derSelfSignedEd25519(seed)) {
        case None => (Array<Byte>(0, repeat: 0), Array<Byte>(0, repeat: 0))
        case Some(der) => (seed, der)
    }
}

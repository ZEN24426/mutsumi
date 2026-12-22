package mutsumi_proto.transport.ssh

// OpenSSH 私钥（openssh-key-v1，未加密）解析 + Ed25519 签名（OpenSSL EVP）。
// 当前仅 ssh-ed25519；RSA/ECDSA 与带口令私钥未实现。

import std.collection.ArrayList

import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.crypto.ed25519Verify

@C
foreign func EVP_MD_CTX_new(): CPointer<Unit>

@C
foreign func EVP_MD_CTX_free(ctx: CPointer<Unit>): Unit

@C
foreign func EVP_DigestSignInit(ctx: CPointer<Unit>, pctx: CPointer<CPointer<Unit>>,
    md: CPointer<Unit>, e: CPointer<Unit>, pkey: CPointer<Unit>): Int32

@C
foreign func EVP_DigestSign(ctx: CPointer<Unit>, sig: CPointer<UInt8>,
    siglen: CPointer<UIntNative>, tbs: CPointer<UInt8>, tbslen: UIntNative): Int32

// @C foreign 声明不能跨包复用，Ed25519 这里自带一份（X25519 那份在 common/crypto/x25519.cj）。
@C
foreign func EVP_PKEY_new_raw_private_key(typ: Int32, e: CPointer<Unit>, priv: CPointer<UInt8>,
    len: UIntNative): CPointer<Unit>

@C
foreign func EVP_PKEY_free(pkey: CPointer<Unit>): Unit

let evpPkeyEd25519: Int32 = 1087

class KeyCursor {
    let d: Array<Byte>
    var off: Int64 = 0

    init(d: Array<Byte>) {
        this.d = d
    }

    func u32(): Int64 {
        if (off + 4 > d.size) { return -1 }
        let v = (Int64(d[off]) << 24) | (Int64(d[off + 1]) << 16) |
            (Int64(d[off + 2]) << 8) | Int64(d[off + 3])
        off += 4
        return v
    }

    func bytes(n: Int64): Option<Array<Byte>> {
        if (n < 0 || off + n > d.size) { return None }
        let out = Array<Byte>(n, repeat: 0)
        for (i in 0..n) { out[i] = d[off + i] }
        off += n
        return Some(out)
    }

    func str(): Option<Array<Byte>> {
        return bytes(u32())
    }

    func skip(n: Int64): Bool {
        if (n < 0 || off + n > d.size) { return false }
        off += n
        return true
    }
}

public class Ed25519Key {
    public let pubBlob: Array<Byte>
    public let seed: Array<Byte>

    init(pubBlob: Array<Byte>, seed: Array<Byte>) {
        this.pubBlob = pubBlob
        this.seed = seed
    }
}

func pemBody(pem: String): Option<Array<Byte>> {
    let lines = pem.split("\n")
    var inside = false
    let out = ArrayList<Byte>()
    for (raw in lines) {
        let line = raw.trimAscii()
        if (line.startsWith("-----BEGIN OPENSSH PRIVATE KEY-----")) {
            inside = true
            continue
        }
        if (line.startsWith("-----END OPENSSH PRIVATE KEY-----")) {
            inside = false
            break
        }
        if (inside && line != "") {
            for (b in line.toArray()) { out.add(b) }
        }
    }
    if (out.size == 0) { return None }
    try {
        return Some(StdEncoding.decode(String.fromUtf8(out.toArray())))
    } catch (_: Exception) {
        return None
    }
}

public func ParseOpenSSHEd25519(pem: String): (Option<Ed25519Key>, Option<Exception>) {
    let bodyOpt = pemBody(pem)
    if (bodyOpt.isNone()) {
        return (None, Some(Exception("ssh: invalid OPENSSH PRIVATE KEY PEM")))
    }
    let body = bodyOpt.getOrThrow()
    let magic = "openssh-key-v1\0".toArray()
    if (body.size < magic.size) {
        return (None, Some(Exception("ssh: private key too short")))
    }
    for (i in 0..magic.size) {
        if (body[i] != magic[i]) {
            return (None, Some(Exception("ssh: invalid private key magic")))
        }
    }
    let c = KeyCursor(body)
    c.off = magic.size
    let cipherOpt = c.str()
    let kdfOpt = c.str()
    let _ = c.str()
    if (cipherOpt.isNone() || kdfOpt.isNone()) {
        return (None, Some(Exception("ssh: bad private key header")))
    }
    let cipher = String.fromUtf8(cipherOpt.getOrThrow())
    if (cipher != "none") {
        return (None, Some(Exception("ssh: encrypted private keys are not supported")))
    }
    let nkeys = c.u32()
    if (nkeys <= 0) {
        return (None, Some(Exception("ssh: empty private key")))
    }
    let _pub = c.str()
    let privOpt = c.str()
    if (privOpt.isNone()) {
        return (None, Some(Exception("ssh: missing private key blob")))
    }
    let pc = KeyCursor(privOpt.getOrThrow())
    let c1 = pc.u32()
    let c2 = pc.u32()
    if (c1 != c2) {
        return (None, Some(Exception("ssh: private key checkint mismatch")))
    }
    let typeOpt = pc.str()
    let pubOpt = pc.str()
    let priv64Opt = pc.str()
    if (typeOpt.isNone() || pubOpt.isNone() || priv64Opt.isNone()) {
        return (None, Some(Exception("ssh: truncated private key")))
    }
    let keyType = String.fromUtf8(typeOpt.getOrThrow())
    if (keyType != "ssh-ed25519") {
        return (None, Some(Exception("ssh: only ssh-ed25519 keys are supported, got ${keyType}")))
    }
    let pubRaw = pubOpt.getOrThrow()
    let priv64 = priv64Opt.getOrThrow()
    if (pubRaw.size != 32 || priv64.size != 64) {
        return (None, Some(Exception("ssh: invalid ed25519 key sizes")))
    }
    let seed = Array<Byte>(32, repeat: 0)
    for (i in 0..32) { seed[i] = priv64[i] }
    let blob = ArrayList<Byte>()
    for (b in sshString("ssh-ed25519")) { blob.add(b) }
    for (b in sshString(pubRaw)) { blob.add(b) }
    return (Some(Ed25519Key(blob.toArray(), seed)), None)
}

// ===================== 验签侧（挂账 #205）=====================
// KEX_ECDH_REPLY 的签名此前被解析后直接丢弃（transport.cj 旧 `let _sig = rc.str()`），
// 于是 HostKey 配置只在"服务端恰好返回同一张 host key"时起作用，MITM 可以随便换密钥。
// x/crypto/ssh 是无条件验签（且先于 HostKey 回调），本段就是把这条对齐补齐。

@C
foreign func EVP_DigestVerifyInit(ctx: CPointer<Unit>, pctx: CPointer<CPointer<Unit>>,
    md: CPointer<Unit>, e: CPointer<Unit>, pkey: CPointer<Unit>): Int32

@C
foreign func EVP_DigestVerify(ctx: CPointer<Unit>, sig: CPointer<UInt8>,
    siglen: UIntNative, tbs: CPointer<UInt8>, tbslen: UIntNative): Int32

// d2i_PUBKEY(EVP_PKEY **out, const unsigned char **pp, long len)：pp 是二级入参，
// 构造姿势与 component/iface/iface.cj:171 同形（Array<CPointer<T>> 的原生数据指针即二级指针）。
@C
foreign func d2i_PUBKEY(out: CPointer<CPointer<Unit>>, pp: CPointer<CPointer<UInt8>>,
    len: Int64): CPointer<Unit>

@C
foreign func EVP_sha1(): CPointer<Unit>

@C
foreign func EVP_sha256(): CPointer<Unit>

@C
foreign func EVP_sha384(): CPointer<Unit>

@C
foreign func EVP_sha512(): CPointer<Unit>

// OID 的 DER 内容字节（已按 base-128 编好，省掉一个只服务四条固定值的编码器）。
let oidRsaEncryption: Array<Byte> = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] // 1.2.840.113549.1.1.1
let oidEcPublicKey: Array<Byte> = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]                // 1.2.840.10045.2.1
let oidPrime256v1: Array<Byte> = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]           // 1.2.840.10045.3.1.7
let oidSecp384r1: Array<Byte> = [0x2b, 0x81, 0x04, 0x00, 0x22]                             // 1.3.132.0.34
let oidSecp521r1: Array<Byte> = [0x2b, 0x81, 0x04, 0x00, 0x23]                             // 1.3.132.0.35

class EcCurve {
    let name: String
    let oid: Array<Byte>
    let field: Int64
    let mdKind: Int64

    init(name: String, oid: Array<Byte>, field: Int64, mdKind: Int64) {
        this.name = name
        this.oid = oid
        this.field = field
        this.mdKind = mdKind
    }
}

func curveFor(keyType: String): Option<EcCurve> {
    if (keyType == "ecdsa-sha2-nistp256") {
        return Some(EcCurve("nistp256", oidPrime256v1, 32, 256))
    }
    if (keyType == "ecdsa-sha2-nistp384") {
        return Some(EcCurve("nistp384", oidSecp384r1, 48, 384))
    }
    if (keyType == "ecdsa-sha2-nistp521") {
        return Some(EcCurve("nistp521", oidSecp521r1, 66, 512))
    }
    return None
}

func catBytes(parts: Array<Array<Byte>>): Array<Byte> {
    let out = ArrayList<Byte>()
    for (p in parts) {
        for (b in p) { out.add(b) }
    }
    return out.toArray()
}

/// DER TLV：长度域 <128 单字节，128..255 用 0x81，其余用 0x82（host key 到不了 64KB）。
func derTlv(tag: Int64, body: Array<Byte>): Array<Byte> {
    let out = ArrayList<Byte>()
    out.add(UInt8(tag))
    if (body.size < 128) {
        out.add(UInt8(body.size))
    } else if (body.size < 256) {
        out.add(UInt8(0x81))
        out.add(UInt8(body.size & 0xff))
    } else {
        out.add(UInt8(0x82))
        out.add(UInt8((body.size >> 8) & 0xff))
        out.add(UInt8(body.size & 0xff))
    }
    for (b in body) { out.add(b) }
    return out.toArray()
}

/// SSH mpint（非负）→ DER INTEGER：去前导零，高位为 1 时补 0x00 以免被读成负数。
func derInteger(mp: Array<Byte>): Array<Byte> {
    if (mp.size == 0) { return derTlv(0x02, [UInt8(0)]) }
    var i: Int64 = 0
    while (i < mp.size - 1 && mp[i] == 0) { i += 1 }
    let body = ArrayList<Byte>()
    if ((Int64(mp[i]) & 0x80) != 0) { body.add(UInt8(0)) }
    for (k in i..mp.size) { body.add(mp[k]) }
    return derTlv(0x02, body.toArray())
}

func derBitString(data: Array<Byte>): Array<Byte> {
    return derTlv(0x03, catBytes([[UInt8(0)], data]))
}

func spkiRsa(e: Array<Byte>, n: Array<Byte>): Array<Byte> {
    // RFC 4055：rsaEncryption 的 parameters 必须是 NULL。
    let alg = derTlv(0x30, catBytes([derTlv(0x06, oidRsaEncryption),
        derTlv(0x05, Array<Byte>(0, repeat: 0))]))
    let pub = derTlv(0x30, catBytes([derInteger(n), derInteger(e)]))
    return derTlv(0x30, catBytes([alg, derBitString(pub)]))
}

func spkiEc(oid: Array<Byte>, point: Array<Byte>): Array<Byte> {
    let alg = derTlv(0x30, catBytes([derTlv(0x06, oidEcPublicKey), derTlv(0x06, oid)]))
    return derTlv(0x30, catBytes([alg, derBitString(point)]))
}

func mdFor(kind: Int64): CPointer<Unit> {
    if (kind == 1) { return unsafe { EVP_sha1() } }
    if (kind == 384) { return unsafe { EVP_sha384() } }
    if (kind == 512) { return unsafe { EVP_sha512() } }
    return unsafe { EVP_sha256() }
}

// 两条通路：Ed25519 复用 common/crypto/ed25519.cj 的 ed25519Verify（不新造第二条同形通路），
// RSA/ECDSA 走重建 SPKI + d2i_PUBKEY + 摘要验签（PKCS#1 v1.5 是 EVP 默认 padding，
// 本仓链的 libcrypto 未导出 EVP_PKEY_CTX_set_signature_padding，也正好不需要）。
func verifyDerKey(der: Array<Byte>, sig: Array<Byte>, data: Array<Byte>,
    md: CPointer<Unit>): Option<Exception> {
    let hDer = unsafe { acquireArrayRawData(der) }
    let box = Array<CPointer<UInt8>>(1, { _ => hDer.pointer })
    let hBox = unsafe { acquireArrayRawData(box) }
    let pkey = unsafe { d2i_PUBKEY(CPointer<CPointer<Unit>>(), hBox.pointer, der.size) }
    unsafe {
        releaseArrayRawData(hBox)
        releaseArrayRawData(hDer)
    }
    if (pkey.isNull()) { return Some(Exception("ssh: host key rejected by OpenSSL")) }
    let ctx = unsafe { EVP_MD_CTX_new() }
    if (ctx.isNull()) {
        unsafe { EVP_PKEY_free(pkey) }
        return Some(Exception("ssh: EVP_MD_CTX_new failed"))
    }
    var ok = unsafe { EVP_DigestVerifyInit(ctx, CPointer<CPointer<Unit>>(), md,
        CPointer<Unit>(), pkey) } == 1
    let hSig = unsafe { acquireArrayRawData(sig) }
    let hData = unsafe { acquireArrayRawData(data) }
    if (ok) {
        ok = unsafe { EVP_DigestVerify(ctx, hSig.pointer, UIntNative(sig.size), hData.pointer,
            UIntNative(data.size)) } == 1
    }
    unsafe {
        releaseArrayRawData(hData)
        releaseArrayRawData(hSig)
        EVP_MD_CTX_free(ctx)
        EVP_PKEY_free(pkey)
    }
    if (!ok) { return Some(Exception("ssh: host key signature verification failed")) }
    return None
}

/// 校验 KEX_ECDH_REPLY 的签名。hostKey / sigBlob 是线格式的两个字符串本体（不含长度前缀），
/// data 是握手散列 H。返回 None 即通过；Some 即必须终止握手。
/// 有意严于 oracle 的一处：ECDSA 的 identifier 必须与 type 声称的曲线一致（Go 只按 type 取曲线），
/// 自相矛盾的 blob 一律拒。
public func VerifyHostKey(hostKey: Array<Byte>, sigBlob: Array<Byte>,
    data: Array<Byte>): Option<Exception> {
    let hc = KeyCursor(hostKey)
    let typeOpt = hc.str()
    if (typeOpt.isNone()) { return Some(Exception("ssh: malformed host key blob")) }
    let keyType = String.fromUtf8(typeOpt.getOrThrow())
    let sc = KeyCursor(sigBlob)
    let algOpt = sc.str()
    let sigOpt = sc.str()
    if (algOpt.isNone() || sigOpt.isNone()) { return Some(Exception("ssh: malformed signature blob")) }
    if (sc.off != sigBlob.size) { return Some(Exception("ssh: signature blob has trailing data")) }
    let sigAlg = String.fromUtf8(algOpt.getOrThrow())
    let sig = sigOpt.getOrThrow()
    let mismatch = "ssh: signature type ${sigAlg} mismatched with host key ${keyType}"

    if (keyType == "ssh-ed25519") {
        if (sigAlg != "ssh-ed25519") { return Some(Exception(mismatch)) }
        // 公钥是 SSH string（带 4 字节长度前缀），不是裸 32 字节——用 bytes(32) 会把前缀
        // 当成密钥头 4 字节，验签恒假（本批向量 ed25519.ok 实测抓到）。
        let pubOpt = hc.str()
        if (pubOpt.isNone() || hc.off != hostKey.size) {
            return Some(Exception("ssh: invalid ssh-ed25519 host key"))
        }
        let pub = pubOpt.getOrThrow()
        if (pub.size != 32) {
            return Some(Exception("ssh: invalid ssh-ed25519 host key"))
        }
        if (!ed25519Verify(pub, data, sig)) {
            return Some(Exception("ssh: host key signature verification failed"))
        }
        return None
    }
    if (keyType == "ssh-rsa") {
        if (sigAlg != "ssh-rsa" && sigAlg != "rsa-sha2-256" && sigAlg != "rsa-sha2-512") {
            return Some(Exception(mismatch))
        }
        let eOpt = hc.str()
        let nOpt = hc.str()
        if (eOpt.isNone() || nOpt.isNone() || hc.off != hostKey.size) {
            return Some(Exception("ssh: invalid ssh-rsa host key"))
        }
        let mdKind = if (sigAlg == "ssh-rsa") {
            1
        } else if (sigAlg == "rsa-sha2-512") {
            512
        } else {
            256
        }
        return verifyDerKey(spkiRsa(eOpt.getOrThrow(), nOpt.getOrThrow()), sig, data,
            mdFor(mdKind))
    }
    let curveOpt = curveFor(keyType)
    if (curveOpt.isNone()) { return Some(Exception("ssh: unsupported host key type: ${keyType}")) }
    if (sigAlg != keyType) { return Some(Exception(mismatch)) }
    let curve = curveOpt.getOrThrow()
    let idOpt = hc.str()
    let pointOpt = hc.str()
    if (idOpt.isNone() || pointOpt.isNone() || hc.off != hostKey.size) {
        return Some(Exception("ssh: invalid ${keyType} host key"))
    }
    if (String.fromUtf8(idOpt.getOrThrow()) != curve.name) {
        return Some(Exception("ssh: ec curve identifier mismatched with ${keyType}"))
    }
    let point = pointOpt.getOrThrow()
    if (point.size != 1 + 2 * curve.field || point[0] != 4) {
        return Some(Exception("ssh: invalid ${keyType} public point"))
    }
    return verifyDerKey(spkiEc(curve.oid, point), sig, data, mdFor(curve.mdKind))
}

public func Ed25519Sign(seed: Array<Byte>, data: Array<Byte>): Option<Array<Byte>> {
    if (seed.size != 32) { return None }
    let hs = unsafe { acquireArrayRawData(seed) }
    let pkey = unsafe { EVP_PKEY_new_raw_private_key(evpPkeyEd25519, CPointer<Unit>(),
        hs.pointer, 32) }
    unsafe { releaseArrayRawData(hs) }
    if (pkey.isNull()) { return None }
    let ctx = unsafe { EVP_MD_CTX_new() }
    if (ctx.isNull()) {
        unsafe { EVP_PKEY_free(pkey) }
        return None
    }
    var ok = unsafe { EVP_DigestSignInit(ctx, CPointer<CPointer<Unit>>(), CPointer<Unit>(),
        CPointer<Unit>(), pkey) } == 1
    let sig = Array<UInt8>(64, repeat: 0)
    let slen = Array<UIntNative>(1, { _ => UIntNative(64) })
    let hsig = unsafe { acquireArrayRawData(sig) }
    let hslen = unsafe { acquireArrayRawData(slen) }
    let hdata = unsafe { acquireArrayRawData(data) }
    if (ok) {
        ok = unsafe { EVP_DigestSign(ctx, hsig.pointer, hslen.pointer, hdata.pointer,
            UIntNative(data.size)) } == 1
    }
    unsafe {
        releaseArrayRawData(hdata)
        releaseArrayRawData(hslen)
        releaseArrayRawData(hsig)
        EVP_MD_CTX_free(ctx)
        EVP_PKEY_free(pkey)
    }
    if (!ok) { return None }
    let n = Int64(slen[0])
    let out = Array<Byte>(n, repeat: 0)
    for (i in 0..n) { out[i] = sig[i] }
    return Some(out)
}
package mutsumi_core.component.tls

// 批 154-K：Go 原生 crypto/tls 的 ClientHello 形状（不是 uTLS 指纹）。
//
// **本文件由 /home/zen/cjtmp/native154k/gen_native.py 从
// /home/zen/cjtmp/stls154i/goch_v3native.bin 机械抽取，请勿手工编辑。**
//
// 上游语义（component/tls/utls.go:42 GetFingerprint）：client-fingerprint 为空、
// 等于 "none"、或不在指纹表里（会打 "wrong clientFingerprint" 警告）时返回
// ok=false，transport/shadowtls/client.go:199 于是走 tlsC.Client(conn, tlsConfig)
// —— 即 Go 标准库自己的 ClientHello，而不是任何浏览器预设。此前本仓把这条
// 情形兜成 "chrome"，CH 面就多出了一处已知差异，本批消掉。
//
// 与浏览器预设的两处结构差：
//   * 记录层版本 0x0301（Chrome 系是 0x0303），消息体 legacy_version 仍是 0x0303；
//   * 无 GREASE、无 session_ticket(0x0023)、无 padding(0x0015)、无 ECH、无 PSK。
// 扩展顺序即金标准顺序（crypto/tls 按自身固定次序写，不与 BoringSSL 同序）。

import std.collection.ArrayList

/// Go 原生 ClientHello 预设。name="native" 不在上游指纹表里，因此不会被
/// helloPresetByName 命中，只能由 resolveFingerprintPreset 的兜底分支给出。
public func nativeHelloPreset(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    // server_name (0x0000)
    exts.add(extSni(0x0000))
    // ec_point_formats (0x000b)
    exts.add(extRaw(0x000b, "0100"))
    // renegotiation_info (0xff01)
    exts.add(extRaw(0xff01, "00"))
    // extended_master_secret (0x0017)
    exts.add(extRaw(0x0017, ""))
    // signed_certificate_timestamp (0x0012)
    exts.add(extRaw(0x0012, ""))
    // status_request (0x0005)
    exts.add(extRaw(0x0005, "0100000000"))
    // supported_groups (0x000a)
    exts.add(extCurves(0x000a, [0x11ec, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018, 0x0019]))
    // signature_algorithms (0x000d)
    exts.add(extRaw(0x000d, "00140804040308070805080604010501060105030603"))
    // signature_algorithms_cert (0x0032)
    exts.add(extRaw(0x0032, "0018080404030807080508060401050106010503060302010203"))
    // application_layer_protocol_negotiation (0x0010)
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    // supported_versions (0x002b)
    exts.add(extVersions(0x002b, [0x0304, 0x0303]))
    // key_share (0x0033)
    // 运行期填真公钥：0x11ec 的 1216 = ML-KEM-768 ek(1184) || x25519 pub(32)，
    // 尾部 32 字节与其后独立的 0x001d 条目同钥（见 handshake13.injectShares）。
    exts.add(extKeyShare(0x0033, [0x11ec, 0x001d], [1216, 32]))
    return HelloPreset(
        "native",
        0x0303,
        [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x1301, 0x1302, 0x1303],
        [0x00],
        exts.toArray(),
        false,
        rv: 0x0301)
}

/// client-fingerprint -> 预设。对照上游 GetFingerprint：先展开 "random"（进程内只摇
/// 一次，见 reality.cj 的 resolveFingerprint），命中指纹表就用预设；空 / "none" /
/// 未知一律落到 Go 原生形状——上游那条分支是 tlsC.Client(conn, tlsConfig)。
public func resolveFingerprintPreset(name: String): HelloPreset {
    let picked = resolveFingerprint(name)
    return match (helloPresetByName(picked)) {
        case Some(p) => p
        case None => nativeHelloPreset()
    }
}

package mutsumi_outbound.adapter.outbound

// reality-opts 配置载体与解析（对照 mihomo-new/adapter/outbound/reality.go）。
//
// 与 Go 的对应关系：
//   - Go 的 RealityOptions.Parse() 返回 (*tlsC.RealityConfig, error)，且
//     PublicKey == "" 时返回 (nil, nil)——"没配 reality" 不是错误。这里用
//     (Option<RealityConfig>, Option<Exception>) 表达三态。
//   - Go 把 fingerprint 作为 GetRealityConn 的独立入参（来自 client-fingerprint），
//     本端把它塞进 RealityConfig.fingerprint（仓颉的 HandshakeConfig 需要一个
//     自洽的配置对象）。语义等价，见 component/tls/reality.cj 头部说明。
//   - 三条错误文案逐字照抄上游，包括 "short id" / "short ID" 的大小写不一致——
//     日志比对时这是有用的信号，不要"顺手修正"。

import mutsumi_schema.common.json.Tag
import mutsumi_core.component.tls

public class RealityOptions {
    @Tag["public-key,omitempty"]
    public var PublicKey: String = ""
    @Tag["short-id,omitempty"]
    public var ShortId: String = ""
    @Tag["support-x25519mlkem768,omitempty"]
    public var SupportX25519MLKEM768: Bool = false

    public init() {}
}

/// Parse（对照 reality.go:20-47）。
/// clientFingerprint 直接透传：Go 在 dial 时才查表，本端在解析时就带上，
/// 因为 getRealityConn 需要它才能选出 ClientHello 模板。
public func parseRealityOpts(o: RealityOptions, clientFingerprint: String): (
    Option<tls.RealityConfig>, Option<Exception>) {
    if (o.PublicKey == "") {
        return (None, None)
    }
    let cfg = tls.RealityConfig()
    cfg.supportMlkem = o.SupportX25519MLKEM768
    cfg.fingerprint = clientFingerprint
    match (tls.parseRealityPublicKey(o.PublicKey)) {
        case None =>
            (None, Some(Exception("invalid REALITY public key")))
        case Some(pk) =>
            // hex.DecodedLen(len) = len/2：先按 Go 的第一道长度闸门判
            if (o.ShortId.toArray().size / 2 > tls.REALITY_MAX_SHORT_ID_LEN) {
                return (None, Some(Exception("invalid REALITY short id")))
            }
            match (tls.parseRealityShortId(o.ShortId)) {
                case None =>
                    (None, Some(Exception("invalid REALITY short ID")))
                case Some(sid) =>
                    cfg.publicKey = pk
                    cfg.shortId = sid
                    (Some(cfg), None)
            }
    }
}

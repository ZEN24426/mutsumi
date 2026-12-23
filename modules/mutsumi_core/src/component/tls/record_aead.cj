package mutsumi_core.component.tls

// 记录层 AEAD 桥接封装（批 wave3）。
//
// 定位：TLS 1.3 / REALITY 记录层的对称加解密只有两个动作——「把明文分段封进调用方
// 已有的 wire 缓冲」和「把 wire 里的密文解进调用方已有的明文缓冲」。本文件把这
// 两个动作钉在仓内已有的 libcrypto EVP FFI 上（mutsumi_base.common.crypto.EvpAead），
// 于是记录层不再需要
//   1) 每帧重新构造 AEAD 对象（旧路径每条记录都要 suite.aead(key) → AES 轮密钥
//      展开 + GHASH H + 一次 EVP_CTX new/free，纯仓颉实现，实测是吞吐主瓶颈）；
//   2) 每帧的临时 Array<Byte>（明文暂存切片、密文返回值、再拷回 wire 各一份）。
//
// 边界：
//   - 不改 AEAD 接口、不改 C 桥（libquictlsbridge.so）的任何导出符号；
//     新引用的 EVP_chacha20_poly1305 / EVP_aes_192_gcm 都是 libcrypto 自身导出，
//     libcrypto 早已被 component/tls 与 opensslgcm 引入，无新增动态库依赖。
//   - libcrypto 不可用或套件不被 EVP 覆盖时，退回既有 AEAD 契约实现，
//     行为逐字节不变（只是慢）。密码学等价性由仓外台架的 40 组 libcrypto 参考摘要
//     + 与纯仓颉 GCM/ChaCha20-Poly1305 的逐字节交叉对照钉死。

import mutsumi_base.common.crypto.AEAD
import mutsumi_base.common.crypto.EvpAead
import mutsumi_base.common.crypto.EvpAeadFamily

/// 套件 → EVP AEAD 家族。0x1303 是 ChaCha20-Poly1305，其余 TLS 1.3 套件都是 AES-GCM。
func tls13EvpFamily(s: Tls13Suite): EvpAeadFamily {
    if (s.id == TLS13_CHACHA20_POLY1305_SHA256) {
        EvpAeadFamily.ChaChaPoly
    } else {
        EvpAeadFamily.AesGcm
    }
}

/// 一把记录层密钥的加解密引擎。EVP 可用时走就地路径（唯一分配是调用方给的缓冲本身）；
/// 否则退到 AEAD 契约对象（现场分配）。实例无可变状态，可在同一方向的任意多条
/// 记录上反复调用。
/// 回退路径（非 EVP）需要把 AAD 区间取成独立 Array；空 AAD 直接给零长数组，
/// 避免为一个空切片再分配一次。
func aadView(aad: Array<Byte>, aadOff: Int64, aadLen: Int64): Array<Byte> {
    if (aadLen <= 0) {
        Array<Byte>(0, repeat: 0)
    } else {
        aad[aadOff..(aadOff + aadLen)]
    }
}

public class RecordEngine {
    private let eng: Option<EvpAead>
    private let fallback: AEAD

    public init(s: Tls13Suite, key: Array<Byte>) {
        fallback = s.aead(key)
        eng = EvpAead.tryNew(tls13EvpFamily(s), key)
    }

    /// EVP 就地路径是否生效（供台架断言，不改行为）。
    public func usingEvp(): Bool {
        eng.isSome()
    }

    public func overhead(): Int64 {
        fallback.Overhead()
    }

    /// 加密 src[srcOff..srcOff+srcLen) → dst[dstOff..dstOff+srcLen+tag)，返回写入长度。
    /// 前置条件：dst 与 src 不重叠、dst 容得下 srcLen + tag。
    public func sealInto(nonce: Array<Byte>, src: Array<Byte>, srcOff: Int64, srcLen: Int64,
        aad: Array<Byte>, aadOff: Int64, aadLen: Int64, dst: Array<Byte>, dstOff: Int64): Int64 {
        match (eng) {
            case Some(e) => e.SealInto(nonce, src, srcOff, srcLen, aad, aadOff, aadLen, dst, dstOff)
            case None =>
                let sealed = fallback.Seal(nonce, src[srcOff..(srcOff + srcLen)], aadView(aad,
                    aadOff, aadLen))
                dst[dstOff..(dstOff + Int64(sealed.size))] = sealed
                Int64(sealed.size)
        }
    }

    /// 解密 src[srcOff..srcOff+srcLen)（ciphertext||tag）→ dst[dstOff..]，
    /// 认证失败或长度非法返回 None。
    public func openInto(nonce: Array<Byte>, src: Array<Byte>, srcOff: Int64, srcLen: Int64,
        aad: Array<Byte>, aadOff: Int64, aadLen: Int64, dst: Array<Byte>, dstOff: Int64): Option<Int64> {
        if (srcLen < AEAD_TAG_LEN) {
            return None
        }
        match (eng) {
            case Some(e) => e.OpenInto(nonce, src, srcOff, srcLen, aad, aadOff, aadLen, dst, dstOff)
            case None =>
                let (pt, err) = fallback.Open(nonce, src[srcOff..(srcOff + srcLen)],
                    aadView(aad, aadOff, aadLen))
                if (err.isSome()) {
                    return None
                }
                if (dstOff + Int64(pt.size) > dst.size) {
                    return None
                }
                dst[dstOff..(dstOff + Int64(pt.size))] = pt
                Some(Int64(pt.size))
        }
    }
}

package mutsumi_core.component.quic

// RFC 9001 §5.1/§5.2：QUIC 包保护密钥派生（AES-128-GCM 套件）。
// TLS 握手完成后同样用 HKDF-Expand-Label 从 traffic secret 导出 key/iv/hp。

import std.collection.ArrayList

import mutsumi_base.common.crypto.{AES, EvpAead, EvpAeadFamily, hkdfExpand, hkdfExtract, SHA256}
import mutsumi_base.common.pool.{RawSlab, TinySlabPool, CopyArrayToRaw, CopyRawToArray}

@C
foreign func AES_set_encrypt_key(key: CPointer<UInt8>, bits: Int32, schedule: CPointer<UInt8>): Int32

@C
foreign func AES_encrypt(input: CPointer<UInt8>, output: CPointer<UInt8>, schedule: CPointer<UInt8>): Unit

// RFC 9001 §5.2 初始盐（QUIC v1）。
public let InitialSaltV1: Array<Byte> = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
]

public class PacketKeys {
    public let key: Array<Byte>
    public let iv: Array<Byte>
    public let hp: Array<Byte>
    // 每密钥只构造一次：EVP 引擎与头保护 AES 块不再按包重建（热路径降分配）。
    let evpOpt: Option<EvpAead>
    let hpBlock: AES
    let hpSchedule: Array<Byte>
    let hpNativeReady: Bool
    // 复用 scratch：调用方须按连接锁串行使用同一 PacketKeys（QUIC 客户端/服务端均如此）。
    let nonceScratch: Array<Byte>
    let sampleScratch: Array<Byte>
    let maskScratch: Array<Byte>
    let aadScratch: Array<Byte>

    public init(key: Array<Byte>, iv: Array<Byte>, hp: Array<Byte>) {
        this.key = key
        this.iv = iv
        this.hp = hp
        this.evpOpt = EvpAead.tryNew(EvpAeadFamily.AesGcm, key)
        this.hpBlock = AES(hp)
        let sched = Array<Byte>(256, repeat: 0)
        var ready = false
        if (hp.size == 16) {
            let meta = TinySlabPool.Borrow()
            try {
                CopyArrayToRaw(hp, 0, meta.ptr, 16)
                var i: Int64 = 0
                while (i < 256) {
                    unsafe { (meta.ptr + 32 + i).write(UInt8(0)) }
                    i += 1
                }
                let rc = unsafe { AES_set_encrypt_key(meta.ptr, 128, meta.ptr + 32) }
                if (rc == 0) {
                    CopyRawToArray(unsafe { meta.ptr + 32 }, sched, 0, 256)
                    ready = true
                }
            } finally {
                TinySlabPool.Release(meta)
            }
        }
        this.hpSchedule = sched
        this.hpNativeReady = ready
        this.nonceScratch = Array<Byte>(12, repeat: 0)
        this.sampleScratch = Array<Byte>(16, repeat: 0)
        this.maskScratch = Array<Byte>(16, repeat: 0)
        this.aadScratch = Array<Byte>(256, repeat: 0)
    }
}

func writeNonceInto(keys: PacketKeys, packetNumber: Int64): Unit {
    let nonce = keys.nonceScratch
    var i: Int64 = 0
    while (i < Int64(keys.iv.size) && i < Int64(nonce.size)) {
        nonce[i] = keys.iv[i]
        i += 1
    }
    var j: Int64 = 0
    while (j < 8 && j < Int64(nonce.size)) {
        nonce[nonce.size - 1 - j] ^= UInt8((UInt64(packetNumber) >> UInt64(8 * j)) & 0xff)
        j += 1
    }
}

// 从 src[off..off+16] 取样本做头保护掩码，结果落在 keys.maskScratch。
func hpMaskInto(keys: PacketKeys, src: Array<Byte>, off: Int64): Unit {
    var i: Int64 = 0
    while (i < 16) {
        keys.sampleScratch[i] = src[off + i]
        i += 1
    }
    if (keys.hpNativeReady) {
        let meta = TinySlabPool.Borrow()
        try {
            CopyArrayToRaw(keys.sampleScratch, 0, meta.ptr, 16)
            CopyArrayToRaw(keys.hpSchedule, 0, unsafe { meta.ptr + 32 }, 256)
            unsafe { AES_encrypt(meta.ptr, meta.ptr + 16, meta.ptr + 32) }
            CopyRawToArray(unsafe { meta.ptr + 16 }, keys.maskScratch, 0, 16)
        } finally {
            TinySlabPool.Release(meta)
        }
    } else {
        keys.hpBlock.encryptBlock(keys.sampleScratch, keys.maskScratch)
    }
}

// HKDF-Expand-Label（RFC 8446 §7.1；label 自动加 "tls13 " 前缀）。
public func ExpandLabel(secret: Array<Byte>, label: String, length: Int64): Array<Byte> {
    let info = ArrayList<Byte>()
    info.add(UInt8(length >> 8))
    info.add(UInt8(length & 0xff))
    info.add(UInt8(6 + label.toArray().size))
    for (b in "tls13 ".toArray()) {
        info.add(b)
    }
    for (b in label.toArray()) {
        info.add(b)
    }
    info.add(0) // 空 context
    return hkdfExpand(SHA256(), secret, info.toArray(), length)
}

public func KeysFromSecret(secret: Array<Byte>): PacketKeys {
    return PacketKeys(ExpandLabel(secret, "quic key", 16), ExpandLabel(secret, "quic iv", 12),
        ExpandLabel(secret, "quic hp", 16))
}

// InitialClientKeys：RFC 9001 §5.2 客户端初始密钥。
public func InitialClientKeys(dcid: Array<Byte>): PacketKeys {
    let initialSecret = hkdfExtract(SHA256(), InitialSaltV1, dcid)
    let clientSecret = ExpandLabel(initialSecret, "client in", 32)
    return KeysFromSecret(clientSecret)
}

public func InitialServerKeys(dcid: Array<Byte>): PacketKeys {
    let initialSecret = hkdfExtract(SHA256(), InitialSaltV1, dcid)
    let serverSecret = ExpandLabel(initialSecret, "server in", 32)
    return KeysFromSecret(serverSecret)
}

// DecodePacketNumber：RFC 9000 附录 A.3 的包号重建。
public func DecodePacketNumber(length: Int64, largest: Int64, truncated: Int64): Int64 {
    let expected = largest + 1
    let window = Int64(1) << (length * 8)
    let halfWindow = window / 2
    let mask = window - 1
    // Cangjie 无 ~ 运算符：按位取反用 mask ^ -1（旧实现误用 Int64.Max，PN>32767 时高位全错）。
    let candidate = (expected & (mask ^ Int64(-1))) | truncated
    if (candidate <= expected - halfWindow && candidate < (Int64(1) << 62) - window) {
        return candidate + window
    }
    if (candidate > expected + halfWindow && candidate >= window) {
        return candidate - window
    }
    return candidate
}

public func NonceFor(iv: Array<Byte>, packetNumber: Int64): Array<Byte> {
    let nonce = Array<Byte>(iv.size, repeat: 0)
    for (i in 0..iv.size) {
        nonce[i] = iv[i]
    }
    var i: Int64 = 0
    while (i < 8 && i < nonce.size) {
        nonce[nonce.size - 1 - i] ^= UInt8((UInt64(packetNumber) >> UInt64(8 * i)) & 0xff)
        i += 1
    }
    return nonce
}
package mutsumi_base.common.crypto

/// CFB-128 模式（对齐 Go crypto/cipher.NewCFBEncrypter/NewCFBDecrypter）。
/// vmess legacy（aes-128-cfb）与 shadowsocks legacy（*-cfb）用。
public class CFB <: Stream {
    private let block: AES
    private let decrypt: Bool
    private var feedback: Array<Byte>
    private var ks: Array<Byte>
    private var used: Int64

    public init(block: AES, iv: Array<Byte>, decrypt!: Bool = false) {
        if (iv.size != 16) {
            throw IllegalArgumentException("crypto/cipher: IV length must equal block size")
        }
        this.block = block
        this.decrypt = decrypt
        feedback = copyBytes(iv)
        ks = Array<Byte>(16, repeat: 0)
        used = 16
    }

    public func XORKeyStream(dst: Array<Byte>, src: Array<Byte>): Unit {
        if (dst.size < src.size) {
            throw IllegalArgumentException("crypto/cipher: dst too small")
        }
        for (i in 0..src.size) {
            if (used == 16) {
                block.encryptBlock(feedback, ks)
                used = 0
            }
            // 先取 src 再写 dst：保证 dst===src 的原地加/解密正确
            // （解密 feedback 需原始密文，若先写 dst 会读到已覆盖的明文）
            let c = src[i]
            dst[i] = c ^ ks[used]
            if (decrypt) {
                feedback[used] = c
            } else {
                feedback[used] = dst[i]
            }
            used += 1
        }
    }
}

/// CTR 模式（对齐 Go crypto/cipher.NewCTR）。
/// GCM 内部 GCTR 复用本类。
public class CTR <: Stream {
    private let block: AES
    private var counter: Array<Byte>
    private var ks: Array<Byte>
    private var used: Int64

    public init(block: AES, iv: Array<Byte>) {
        if (iv.size != 16) {
            throw IllegalArgumentException("crypto/cipher: IV length must equal block size")
        }
        this.block = block
        counter = copyBytes(iv)
        ks = Array<Byte>(16, repeat: 0)
        used = 16
    }

    public func XORKeyStream(dst: Array<Byte>, src: Array<Byte>): Unit {
        if (dst.size < src.size) {
            throw IllegalArgumentException("crypto/cipher: dst too small")
        }
        for (i in 0..src.size) {
            if (used == 16) {
                block.encryptBlock(counter, ks)
                incCounter()
                used = 0
            }
            dst[i] = src[i] ^ ks[used]
            used += 1
        }
    }

    /// 大端 128 位计数器 +1
    private func incCounter(): Unit {
        var i = 15
        while (i >= 0) {
            counter[i] = UInt8((UInt32(counter[i]) + 1) & 0xff)
            if (counter[i] != 0) {
                return
            }
            i -= 1
        }
    }
}

public func copyBytes(src: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(src.size, repeat: 0)
    for (i in 0..src.size) {
        out[i] = src[i]
    }
    return out
}

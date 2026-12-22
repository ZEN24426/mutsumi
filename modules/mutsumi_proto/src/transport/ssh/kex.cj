package mutsumi_proto.transport.ssh

// SSH KEX 基础：SSH wire 编码、SHA256/HKDF 派生（X25519 已提到 common/crypto/x25519.cj）。
// 对照 golang.org/x/crypto/ssh 的 curve25519-sha256 与 RFC 4253 7.2 密钥派生。

import std.collection.ArrayList

import mutsumi_base.common.crypto.{SHA256, x25519Keypair, x25519Shared}

public func sshString(b: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(4 + b.size, repeat: 0)
    let n = UInt32(b.size)
    out[0] = UInt8((n >> 24) & 0xff)
    out[1] = UInt8((n >> 16) & 0xff)
    out[2] = UInt8((n >> 8) & 0xff)
    out[3] = UInt8(n & 0xff)
    for (i in 0..b.size) { out[4 + i] = b[i] }
    return out
}

public func sshString(s: String): Array<Byte> {
    return sshString(s.toArray())
}

// mpint：正数且最高位为 1 时前置 0x00。
public func sshMpint(b: Array<Byte>): Array<Byte> {
    var start = 0
    while (start < b.size && b[start] == 0) { start += 1 }
    if (start == b.size) {
        return sshString(Array<Byte>(0, repeat: 0))
    }
    let needPad = (b[start] & 0x80) != 0
    let core = Array<Byte>(b.size - start, repeat: 0)
    for (i in 0..core.size) { core[i] = b[start + i] }
    if (needPad) {
        let padded = Array<Byte>(core.size + 1, repeat: 0)
        for (i in 0..core.size) { padded[i + 1] = core[i] }
        return sshString(padded)
    }
    return sshString(core)
}

public func sha256Parts(parts: Array<Array<Byte>>): Array<Byte> {
    let h = SHA256()
    for (p in parts) { h.write(p) }
    return h.finish()
}

public func sha256(data: Array<Byte>): Array<Byte> {
    let h = SHA256()
    h.write(data)
    return h.finish()
}

// RFC 4253 7.2：K1 = HASH(K || H || X || session_id)，X 为单个字符。
public func deriveKey(kMpint: Array<Byte>, h: Array<Byte>, letter: UInt8,
    sessionId: Array<Byte>, need: Int64): Array<Byte> {
    let x = Array<Byte>(1, { _ => letter })
    let full = sha256Parts([kMpint, h, x, sessionId])
    if (need <= full.size) {
        let out = Array<Byte>(need, repeat: 0)
        for (i in 0..need) { out[i] = full[i] }
        return out
    }
    // 当前 SSH 各密钥长度均 ≤32，无需扩展；保留截断语义。
    return full
}
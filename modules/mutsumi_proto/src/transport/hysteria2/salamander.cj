package mutsumi_proto.transport.hysteria2

// Salamander 混淆（sing-quic hysteria2/salamander.go）：
// 线上包 = 8B 随机盐 + XOR(payload, BLAKE2b-256(password || salt) 循环)。

import std.collection.ArrayList

import mutsumi_base.common.crypto.blake2b

public let SalamanderSaltLen: Int64 = 8

public func SalamanderSeal(password: Array<Byte>, payload: Array<Byte>, salt: Array<Byte>): Array<Byte> {
    let prefix = ArrayList<Byte>()
    for (b in password) {
        prefix.add(b)
    }
    for (b in salt) {
        prefix.add(b)
    }
    let key = blake2b(prefix.toArray(), 32)
    let out = Array<Byte>(SalamanderSaltLen + payload.size, repeat: 0)
    for (i in 0..SalamanderSaltLen) {
        out[i] = salt[i]
    }
    for (i in 0..payload.size) {
        out[SalamanderSaltLen + i] = payload[i] ^ key[i % 32]
    }
    return out
}

public func SalamanderOpen(password: Array<Byte>, packet: Array<Byte>): Option<Array<Byte>> {
    if (packet.size <= SalamanderSaltLen) {
        return None
    }
    let prefix = ArrayList<Byte>()
    for (b in password) {
        prefix.add(b)
    }
    for (i in 0..SalamanderSaltLen) {
        prefix.add(packet[i])
    }
    let key = blake2b(prefix.toArray(), 32)
    let out = Array<Byte>(packet.size - SalamanderSaltLen, repeat: 0)
    for (i in 0..out.size) {
        out[i] = packet[SalamanderSaltLen + i] ^ key[i % 32]
    }
    return Some(out)
}
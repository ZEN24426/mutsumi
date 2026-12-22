package mutsumi_core.component.quic

// QUIC 服务端 Salamander 混淆（与 HY2 客户端相同的线上格式）。
import std.collection.ArrayList
import mutsumi_base.common.crypto.blake2b

let SrvSalamanderSaltLen: Int64 = 8

public func SrvSalamanderSeal(password: Array<Byte>, payload: Array<Byte>, salt: Array<Byte>): Array<Byte> {
    let prefix = ArrayList<Byte>()
    for (b in password) { prefix.add(b) }
    for (i in 0..SrvSalamanderSaltLen) { prefix.add(salt[i]) }
    let key = blake2b(prefix.toArray(), 32)
    let out = Array<Byte>(SrvSalamanderSaltLen + payload.size, repeat: 0)
    for (i in 0..SrvSalamanderSaltLen) { out[i] = salt[i] }
    for (i in 0..payload.size) { out[SrvSalamanderSaltLen + i] = payload[i] ^ key[i % 32] }
    return out
}

public func SrvSalamanderOpen(password: Array<Byte>, packet: Array<Byte>): Option<Array<Byte>> {
    if (packet.size <= SrvSalamanderSaltLen) { return None }
    let prefix = ArrayList<Byte>()
    for (b in password) { prefix.add(b) }
    for (i in 0..SrvSalamanderSaltLen) { prefix.add(packet[i]) }
    let key = blake2b(prefix.toArray(), 32)
    let out = Array<Byte>(packet.size - SrvSalamanderSaltLen, repeat: 0)
    for (i in 0..out.size) { out[i] = packet[SrvSalamanderSaltLen + i] ^ key[i % 32] }
    return Some(out)
}

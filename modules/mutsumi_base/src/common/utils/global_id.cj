package mutsumi_base.common.utils

import mutsumi_base.common.md5.MD5

public func GlobalID(material: String): Array<Byte> {
    let v = MapHash(material)
    let id = Array<Byte>(8, repeat: 0)
    for (i in 0..8) {
        id[i] = UInt8((v >> UInt64(i * 8)) & 0xff)
    }
    return id
}

public func MapHash(material: String): UInt64 {
    let m = MD5()
    m.write(material.toArray())
    let digest = m.finish()
    var v: UInt64 = 0
    for (i in 0..8) {
        v |= UInt64(digest[i]) << UInt64(i * 8)
    }
    return v
}

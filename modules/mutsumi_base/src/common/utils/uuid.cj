package mutsumi_base.common.utils

import mutsumi_base.common.md5.MD5
import mutsumi_base.common.sha1.SHA1
import std.random.Random
import std.sync.AtomicUInt64

public struct UUID {
    public let bytes: Array<Byte>

    public init(bytes: Array<Byte>) {
        this.bytes = bytes
    }

    public func toString(): String {
        let hex = HexEncode(bytes)
        let sb = StringBuilder()
        sb.append(hex[0..8])
        sb.append("-")
        sb.append(hex[8..12])
        sb.append("-")
        sb.append(hex[12..16])
        sb.append("-")
        sb.append(hex[16..20])
        sb.append("-")
        sb.append(hex[20..32])
        return sb.toString()
    }
}

public let NilUUID: UUID = UUID(Array<Byte>(16, repeat: 0))

public func NewUUIDV3(ns: UUID, name: String): UUID {
    let h = MD5()
    h.write(ns.bytes)
    h.write(name.toArray())
    let u = Array<Byte>(16, repeat: 0)
    let sum = h.finish()
    for (i in 0..16) {
        u[i] = sum[i]
    }
    u[6] = UInt8((u[6] & 0x0f) | 0x30)
    u[8] = UInt8((u[8] & 0x3f) | 0x80)
    return UUID(u)
}

// 进程内原子计数器：std.random.Random() 以纳秒时钟为种子，
// 同纳秒内两次构造会得到相同序列，混入计数器保证进程内 UUID 唯一。
// 注：Go 侧使用 crypto/rand（不可预测）；Cangjie 标准库无硬件熵源
// （无 RandomDevice），此处为时间种子 + 计数器的折中，仅适用于
// 连接 ID/SNAT key 等非机密用途（当前 NewUUIDV4 的全部调用场景）。
private let uuidCounter: AtomicUInt64 = AtomicUInt64(0)

public func NewUUIDV4(): UUID {
    let r = Random()
    let u = Array<Byte>(16, repeat: 0)
    for (i in 0..16) {
        u[i] = UInt8(r.nextUInt64() & 0xff)
    }
    let ctr = uuidCounter.fetchAdd(1)
    u[0] ^= UInt8(ctr & 0xff)
    u[1] ^= UInt8((ctr >> 8) & 0xff)
    u[6] = UInt8((u[6] & 0x0f) | 0x40)
    u[8] = UInt8((u[8] & 0x3f) | 0x80)
    return UUID(u)
}

public func NewUUIDV5(ns: UUID, name: String): UUID {
    let h = SHA1()
    h.write(ns.bytes)
    h.write(name.toArray())
    let sum = h.finish()
    let u = Array<Byte>(16, repeat: 0)
    for (i in 0..16) {
        u[i] = sum[i]
    }
    u[6] = UInt8((u[6] & 0x0f) | 0x50)
    u[8] = UInt8((u[8] & 0x3f) | 0x80)
    return UUID(u)
}

// UUIDMap https://github.com/XTLS/Xray-core/issues/158#issue-783294090
// 非 UUID 字符串映射为 uuid.NewUUIDV5(uuid.Nil, str)，与 Xray 行为一致
public func UUIDMap(str: String): UUID {
    match (UUIDFromString(str)) {
        case Some(u) =>
            return u
        case None =>
            return NewUUIDV5(NilUUID, str)
    }
}

// 对齐 gofrs/uuid FromString 的宽松解析：
// 支持 canonical（带连字符）、32 位无连字符 hex、大写、urn:uuid: 前缀、花括号
public func UUIDFromString(s: String): Option<UUID> {
    var t = s.trimAscii()
    if (t.startsWith("urn:uuid:")) {
        t = t.replace("urn:uuid:", "")
    }
    t = t.replace("{", "").replace("}", "").replace("-", "")
    if (t.size != 32) {
        return None
    }
    try {
        let data = HexDecode(t)
        if (data.size != 16) {
            return None
        }
        return Some(UUID(data))
    } catch (e: Exception) {
        return None
    }
}

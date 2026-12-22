package mutsumi_proto.transport.vmess

// 对照 mihomo transport/vmess/user.go。
// 差异：
//   - gofrs/uuid → mutsumi_base.common.utils.UUID（bytes 已是 canonical 大端序）；
//   - nextID 的碰撞兜底循环：Go 靠 hash.Hash 的 Sum-不消费状态 + 持续 Write；
//     Cangjie MD5.finish 消费状态，改为逐轮重建摘要链（字节流等价）。

import std.collection.ArrayList

import mutsumi_base.common.md5.MD5
// 字段名 UUID 遮蔽类型名——import 别名 VUUID 消歧
import mutsumi_base.common.utils.UUID as VUUID

// ID cmdKey length
public let IDBytesLen: Int64 = 16

// The ID of an entity, in the form of a UUID.
public struct ID {
    public let UUID: VUUID
    public let CmdKey: Array<Byte>

    public init(uuid!: VUUID, cmdKey!: Array<Byte>) {
        this.UUID = uuid
        this.CmdKey = cmdKey
    }
}

// newID returns an ID with given UUID.
public func newID(u: VUUID): ID {
    let h = MD5()
    h.write(u.bytes)
    h.write("c48619fe-8f02-49e0-b9e9-edf763e17e21".toArray())
    return ID(uuid: u, cmdKey: h.finish())
}

func bytesEqual(a: Array<Byte>, b: Array<Byte>): Bool {
    if (a.size != b.size) {
        return false
    }
    for (i in 0..a.size) {
        if (a[i] != b[i]) {
            return false
        }
    }
    return true
}

// nextID：md5(u || "16167dc8-…") 生成下一 ID；与 u 相同（2^-128）时
// 追加 "533eff8a-…" 盐继续摘要直至不同（与 Go 循环字节流等价）。
public func nextID(u: VUUID): VUUID {
    let salt1 = "16167dc8-16b6-4e6d-b8bb-65dd68113a81".toArray()
    let salt2 = "533eff8a-4113-4b10-b5ce-0f5d76b98cd2".toArray()
    var extra = 0
    while (true) {
        let h = MD5()
        h.write(u.bytes)
        h.write(salt1)
        for (_ in 0..extra) {
            h.write(salt2)
        }
        let newid = h.finish()
        if (!bytesEqual(newid, u.bytes)) {
            return VUUID(newid)
        }
        extra += 1
    }
    // Cangjie 不做 while(true) 发散分析——不可达兜底
    throw Exception("nextID: unreachable")
}

// newAlterIDs returns an array of `alterID` IDs (primary included at the tail).
public func newAlterIDs(primary: ID, alterIDCount: UInt16): Array<ID> {
    let ids = ArrayList<ID>()
    var prevID = primary.UUID
    for (_ in 0..Int64(alterIDCount)) {
        let newid = nextID(prevID)
        ids.add(ID(uuid: newid, cmdKey: primary.CmdKey))
        prevID = newid
    }
    ids.add(primary)
    return ids.toArray()
}

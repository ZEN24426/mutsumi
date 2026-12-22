package mutsumi_proto.transport.vless

// 对照 mihomo transport/vless/addons.go。
// Addons 是上游 protobuf 消息（proto3：string Flow=1、bytes Seed=2）；
// wire 编解码手写（WriteAddons 与 proto.Marshal 字节级一致——
// proto3 字段升序、LEN wire、零值跳过）。

import std.collection.ArrayList

// Addons 对照上游 config.pb.go 的 Addons 消息。
public struct Addons {
    public let Flow: String
    public let Seed: Array<Byte>

    public init(Flow!: String, Seed!: Array<Byte>) {
        this.Flow = Flow
        this.Seed = Seed
    }
}

// readUvarint 从 data[offset] 起读一个 uvarint，返回 (值, 新 offset, 错误)。
// 对照 Go encoding/binary.ReadUvarint（EOF → "EOF" 语义错误）。
public func readUvarint(data: Array<Byte>, offset: Int64): (UInt64, Int64, Option<Exception>) {
    var x: UInt64 = 0
    var s: UInt64 = 0
    var i = offset
    while (i < data.size) {
        let b = UInt32(data[i])
        if (b < 0x80) {
            return (x | (UInt64(b) << s), i + 1, None)
        }
        x = x | (UInt64(b & 0x7f) << s)
        s += 7
        if (s >= 64) {
            return (0, i, Some(Exception("binary: varint overflows a 64-bit integer")))
        }
        i += 1
    }
    return (0, i, Some(Exception("EOF")))
}

// writeUvarint 追加一个 uvarint 到 out。
public func writeUvarint(out: ArrayList<Byte>, x0: UInt64): Unit {
    var x = x0
    while (x >= 0x80) {
        out.add(UInt8((x & 0x7f) | 0x80))
        x >>= 7
    }
    out.add(UInt8(x))
}

// ReadAddons 解析 protobuf wire 字节为 Addons。
// 对照上游 ReadAddons：tag uvarint → wire type（0 VARINT/5 I32/1 I64/2 LEN）；
// LEN 分支 field 1=Flow/2=Seed；group(3,4) 拒绝。
public func ReadAddons(data: Array<Byte>): (Addons, Option<Exception>) {
    var flow: String = ""
    var seed: Array<Byte> = Array<Byte>(0, repeat: 0)
    var off: Int64 = 0
    while (off < data.size) {
        let (tag, noff, terr) = readUvarint(data, off)
        if (terr.isSome()) {
            return (Addons(Flow: "", Seed: Array<Byte>(0, repeat: 0)), terr)
        }
        off = noff
        let number = Int32(tag >> 3)
        let typ = UInt8(tag & 7)
        match (typ) {
            case 0 =>
                // VARINT
                let (_, voff, verr) = readUvarint(data, off)
                if (verr.isSome()) {
                    return (Addons(Flow: "", Seed: Array<Byte>(0, repeat: 0)), verr)
                }
                off = voff
            case 5 =>
                // I32
                if (off + 4 > data.size) {
                    return (Addons(Flow: "", Seed: Array<Byte>(0, repeat: 0)), Some(Exception("EOF")))
                }
                off += 4
            case 1 =>
                // I64
                if (off + 8 > data.size) {
                    return (Addons(Flow: "", Seed: Array<Byte>(0, repeat: 0)), Some(Exception("EOF")))
                }
                off += 8
            case 2 =>
                // LEN
                let (bytesLen, loff, lerr) = readUvarint(data, off)
                if (lerr.isSome()) {
                    return (Addons(Flow: "", Seed: Array<Byte>(0, repeat: 0)), lerr)
                }
                off = loff
                if (off + Int64(bytesLen) > data.size) {
                    return (Addons(Flow: "", Seed: Array<Byte>(0, repeat: 0)), Some(Exception("EOF")))
                }
                let start = off // lambda 捕获需不可变绑定
                let bytesData = Array<Byte>(Int64(bytesLen), { i => data[start + i] })
                off += Int64(bytesLen)
                match (number) {
                    case 1 =>
                        flow = String.fromUtf8(bytesData)
                    case 2 =>
                        seed = bytesData
                    case _ =>
                        // 其他 LEN 字段忽略（对齐 Go：switch number 只识别 1/2）
                        ()
                }
            case _ =>
                // group (3,4) has been deprecated we unneeded support
                return (Addons(Flow: "", Seed: Array<Byte>(0, repeat: 0)),
                    Some(Exception("unknown protobuf message tag: ${UInt64(tag)}")))
        }
    }
    return (Addons(Flow: flow, Seed: seed), None)
}

// WriteAddons 序列化 Addons 为 protobuf wire 字节。
// 与 proto.Marshal(Addons) 字节级一致。
public func WriteAddons(addons: Addons): Array<Byte> {
    let out = ArrayList<Byte>()
    let flowArr = addons.Flow.toArray()
    if (flowArr.size > 0) {
        writeUvarint(out, (UInt64(1) << 3) | 2) // (field << 3) bit-or wire_type
        writeUvarint(out, UInt64(flowArr.size))
        for (b in flowArr) {
            out.add(b)
        }
    }
    if (addons.Seed.size > 0) {
        writeUvarint(out, (UInt64(2) << 3) | 2)
        writeUvarint(out, UInt64(addons.Seed.size))
        for (b in addons.Seed) {
            out.add(b)
        }
    }
    return out.toArray()
}

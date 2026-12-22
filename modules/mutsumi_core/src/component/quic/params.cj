package mutsumi_core.component.quic

// RFC 9000 §18 QUIC 传输参数编码（客户端子集）。

import std.collection.ArrayList

public class TransportParams {
    public var maxIdleTimeoutMs: UInt64 = 30000
    public var maxUdpPayloadSize: UInt64 = 1350
    public var initialMaxData: UInt64 = 67108864
    public var initialMaxStreamDataBidiLocal: UInt64 = 16777216
    public var initialMaxStreamDataBidiRemote: UInt64 = 16777216
    public var initialMaxStreamDataUni: UInt64 = 16777216
    public var initialMaxStreamsBidi: UInt64 = 100
    public var initialMaxStreamsUni: UInt64 = 100
    public var maxDatagramFrameSize: UInt64 = 1200
    public var activeConnectionIdLimit: UInt64 = 2
    public var disableActiveMigration: Bool = true
    public var initialSourceConnectionId: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var originalDestinationConnectionId: Array<Byte> = Array<Byte>(0, repeat: 0)

    public init() {
    }

    public func Encode(): Array<Byte> {
        let out = ArrayList<Byte>()
        if (originalDestinationConnectionId.size > 0) {
            appendBytes(out, 0x00, originalDestinationConnectionId)
        }
        appendParam(out, 0x01, maxIdleTimeoutMs)
        appendParam(out, 0x03, maxUdpPayloadSize)
        appendParam(out, 0x04, initialMaxData)
        appendParam(out, 0x05, initialMaxStreamDataBidiLocal)
        appendParam(out, 0x06, initialMaxStreamDataBidiRemote)
        appendParam(out, 0x07, initialMaxStreamDataUni)
        appendParam(out, 0x08, initialMaxStreamsBidi)
        appendParam(out, 0x09, initialMaxStreamsUni)
        appendParam(out, 0x0e, activeConnectionIdLimit)
        if (initialSourceConnectionId.size > 0) {
            appendBytes(out, 0x0f, initialSourceConnectionId)
        }
        if (disableActiveMigration) {
            appendBytes(out, 0x0c, Array<Byte>(0, repeat: 0))
        }
        appendParam(out, 0x20, maxDatagramFrameSize)
        return out.toArray()
    }
}

func appendParam(out: ArrayList<Byte>, id: UInt64, value: UInt64): Unit {
    let vb = EncodeVarint(value)
    AppendVarint(id, out)
    AppendVarint(UInt64(vb.size), out)
    for (b in vb) {
        out.add(b)
    }
}

func appendBytes(out: ArrayList<Byte>, id: UInt64, value: Array<Byte>): Unit {
    AppendVarint(id, out)
    AppendVarint(UInt64(value.size), out)
    for (b in value) {
        out.add(b)
    }
}
package mutsumi_proto.transport.hysteria2

// Hysteria2 应用层协议（sing-quic/hysteria2/internal/protocol 对照）：
// - QUIC 双向流首部 TCPRequest（0x401 + addr + padding），响应 TCPResponse
// - QUIC DATAGRAM 载荷 UDPMessage（session/packet/fragment/addr/data）
// 地址使用 Hysteria2 的字符串形式（host:port）。

import std.collection.{ArrayList, HashMap}

import mutsumi_core.component.quic.{AppendVarint, ReadVarint, VarintLen}

public let FrameTypeTCPRequest: UInt64 = 0x401
public let MaxAddressLength: Int64 = 2048
public let MaxMessageLength: Int64 = 2048
public let MaxPaddingLength: Int64 = 4096
public let MaxUDPSize: Int64 = 4096
public let AuthURLHost: String = "hysteria"
public let AuthURLPath: String = "/auth"
public let HeaderAuth: String = "Hysteria-Auth"
public let HeaderUDPEnabled: String = "Hysteria-UDP"
public let HeaderCCRX: String = "Hysteria-CC-RX"
public let HeaderPadding: String = "Hysteria-Padding"
public let StatusAuthOK: Int64 = 233

// 分片预算的在线字节口径：一条 hy2 UDP 消息要整条装进一个 DATAGRAM 帧、该帧独占一个 QUIC 包，
// 否则片数翻倍＝丢包暴露面翻倍（UDP 转发丢一片整包就废）。
//   在线字节 = QUIC 短头 1 + DCID(≤20，RFC 9000 §17.2) + 包号 4 + AEAD tag 16
//            + DATAGRAM 帧头 1 + 长度 varint(≤2)
//            + UDP 消息头 4(sessionId)+2(packetId)+1(fragId)+1(fragCount)+ 地址长度 varint + 地址串
//            + 分片载荷。
// 上限取 1280（RFC 9000 §14 的最小路径 MTU），与本实现已在用的包络一致：
// 流路径帧预算 1200B + 头尾 29B = 1229B，且对外通告 max_udp_payload_size=1350。
public let QuicPacketCeiling: Int64 = 1280
public let QuicShortHeaderMax: Int64 = 1 + 20 + 4 + 16
public let DatagramFrameHeaderMax: Int64 = 1 + 2
public let UdpMessageHeaderFixed: Int64 = 4 + 2 + 1 + 1
public let MinFragmentPayload: Int64 = 1000

// MaxFragmentPayload：按地址长度现算分片上限。frameCeiling 是对端通告的
// max_datagram_frame_size（未知传 0＝只受本端包络约束）。
public func MaxFragmentPayload(addrLen: Int64, frameCeiling: Int64): Int64 {
    let fixed = QuicShortHeaderMax + DatagramFrameHeaderMax + UdpMessageHeaderFixed +
        VarintLen(UInt64(addrLen)) + addrLen
    var budget = QuicPacketCeiling - fixed
    if (frameCeiling > 0 && frameCeiling - fixed < budget) {
        budget = frameCeiling - fixed
    }
    // 地址长到连头都塞不下包络时（上限 MaxAddressLength=2048）分片再小也救不了，
    // 退回旧值 1000，至少不比现状差。
    if (budget < MinFragmentPayload) {
        return MinFragmentPayload
    }
    return budget
}

public func WriteTCPRequest(addr: String, payload: Array<Byte>, padding: Array<Byte>): Array<Byte> {
    let out = ArrayList<Byte>()
    AppendVarint(FrameTypeTCPRequest, out)
    AppendVarint(UInt64(addr.toArray().size), out)
    for (b in addr.toArray()) {
        out.add(b)
    }
    AppendVarint(UInt64(padding.size), out)
    for (b in padding) {
        out.add(b)
    }
    for (b in payload) {
        out.add(b)
    }
    return out.toArray()
}

// ReadTCPRequest 返回 (addr, payload)。服务端/测试用。
public func ReadTCPRequest(data: Array<Byte>): Option<(String, Array<Byte>)> {
    let typeOpt = ReadVarint(data, 0)
    if (typeOpt.isNone()) {
        return None
    }
    let (ft, p0) = typeOpt.getOrThrow()
    if (ft != FrameTypeTCPRequest) {
        return None
    }
    let addrLenOpt = ReadVarint(data, p0)
    if (addrLenOpt.isNone()) {
        return None
    }
    let (addrLen, p1) = addrLenOpt.getOrThrow()
    if (addrLen == 0 || Int64(addrLen) > MaxAddressLength || p1 + Int64(addrLen) > data.size) {
        return None
    }
    let addr = String.fromUtf8(data[p1..p1 + Int64(addrLen)])
    var pos = p1 + Int64(addrLen)
    let padLenOpt = ReadVarint(data, pos)
    if (padLenOpt.isNone()) {
        return None
    }
    let (padLen, p2) = padLenOpt.getOrThrow()
    if (Int64(padLen) > MaxPaddingLength || p2 + Int64(padLen) > data.size) {
        return None
    }
    pos = p2 + Int64(padLen)
    return Some((addr, data[pos..data.size]))
}

public func WriteTCPResponse(ok: Bool, message: String, padding: Array<Byte>, payload: Array<Byte>): Array<Byte> {
    let msg = message.toArray()
    let out = ArrayList<Byte>()
    out.add(if (ok) { UInt8(0) } else { UInt8(1) })
    AppendVarint(UInt64(msg.size), out)
    for (b in msg) {
        out.add(b)
    }
    AppendVarint(UInt64(padding.size), out)
    for (b in padding) {
        out.add(b)
    }
    for (b in payload) {
        out.add(b)
    }
    return out.toArray()
}

public func ReadTCPResponse(data: Array<Byte>): Option<(Bool, String, Array<Byte>)> {
    if (data.size < 1) {
        return None
    }
    let ok = data[0] == 0
    let lenOpt = ReadVarint(data, 1)
    if (lenOpt.isNone()) {
        return None
    }
    let (msgLen, p1) = lenOpt.getOrThrow()
    if (Int64(msgLen) > MaxMessageLength || p1 + Int64(msgLen) > data.size) {
        return None
    }
    let message = String.fromUtf8(data[p1..p1 + Int64(msgLen)])
    var pos = p1 + Int64(msgLen)
    let padOpt = ReadVarint(data, pos)
    if (padOpt.isNone()) {
        return None
    }
    let (padLen, p2) = padOpt.getOrThrow()
    if (Int64(padLen) > MaxPaddingLength || p2 + Int64(padLen) > data.size) {
        return None
    }
    pos = p2 + Int64(padLen)
    return Some((ok, message, data[pos..data.size]))
}

public class UDPMessage {
    public var sessionId: UInt32 = 0
    public var packetId: UInt16 = 0
    public var fragmentId: UInt8 = 0
    public var fragmentCount: UInt8 = 1
    public var address: String = ""
    public var data: Array<Byte> = Array<Byte>(0, repeat: 0)

    public init() {
    }
}

public func SerializeUDPMessage(msg: UDPMessage): Array<Byte> {
    let addr = msg.address.toArray()
    let out = ArrayList<Byte>()
    out.add(UInt8((msg.sessionId >> 24) & 0xff))
    out.add(UInt8((msg.sessionId >> 16) & 0xff))
    out.add(UInt8((msg.sessionId >> 8) & 0xff))
    out.add(UInt8(msg.sessionId & 0xff))
    out.add(UInt8((msg.packetId >> 8) & 0xff))
    out.add(UInt8(msg.packetId & 0xff))
    out.add(msg.fragmentId)
    out.add(msg.fragmentCount)
    AppendVarint(UInt64(addr.size), out)
    for (b in addr) {
        out.add(b)
    }
    for (b in msg.data) {
        out.add(b)
    }
    return out.toArray()
}

public func ParseUDPMessage(data: Array<Byte>): Option<UDPMessage> {
    if (data.size < 9) {
        return None
    }
    let msg = UDPMessage()
    msg.sessionId = (UInt32(data[0]) << 24) | (UInt32(data[1]) << 16) |
        (UInt32(data[2]) << 8) | UInt32(data[3])
    msg.packetId = UInt16((UInt16(data[4]) << 8) | UInt16(data[5]))
    msg.fragmentId = data[6]
    msg.fragmentCount = data[7]
    if (msg.fragmentCount == 0) {
        return None
    }
    let addrLenOpt = ReadVarint(data, 8)
    if (addrLenOpt.isNone()) {
        return None
    }
    let (addrLen, p1) = addrLenOpt.getOrThrow()
    if (Int64(addrLen) > MaxAddressLength || p1 + Int64(addrLen) > data.size) {
        return None
    }
    msg.address = String.fromUtf8(data[p1..p1 + Int64(addrLen)])
    let pos = p1 + Int64(addrLen)
    msg.data = data[pos..data.size]
    return Some(msg)
}
// FragmentUDPMessage：按 maxPayload 拆分 UDP 数据报；同一 packetId 下 fragId 0..n-1。
public func FragmentUDPMessage(msg: UDPMessage, maxPayload: Int64): ArrayList<UDPMessage> {
    let out = ArrayList<UDPMessage>()
    if (maxPayload <= 0) {
        out.add(msg)
        return out
    }
    let total = (Int64(msg.data.size) + maxPayload - 1) / maxPayload
    if (total <= 1) {
        msg.fragmentId = 0
        msg.fragmentCount = 1
        out.add(msg)
        return out
    }
    var i: Int64 = 0
    while (i < total) {
        let start = i * maxPayload
        let end = if (i == total - 1) { Int64(msg.data.size) } else { start + maxPayload }
        let frag = UDPMessage()
        frag.sessionId = msg.sessionId
        frag.packetId = msg.packetId
        frag.fragmentId = UInt8(i)
        frag.fragmentCount = UInt8(total)
        frag.address = msg.address
        frag.data = msg.data[start..end]
        out.add(frag)
        i += 1
    }
    return out
}

class UdpFragEntry {
    let parts: Array<Option<Array<Byte>>>
    let addrs: Array<String>
    var received: Int64 = 0
    var deadline: Int64

    init(total: Int64, nowMs: Int64, ttlMs: Int64) {
        this.parts = Array<Option<Array<Byte>>>(total, { _ => None })
        this.addrs = Array<String>(total, { _ => "" })
        this.deadline = nowMs + ttlMs
    }
}

public class UDPReassembler {
    private let entries: HashMap<Int64, UdpFragEntry> = HashMap<Int64, UdpFragEntry>()
    private var lastSweep: Int64 = 0
    private let ttlMs: Int64 = 8000
    private let maxEntries: Int64 = 2048

    public init() {
    }

    // 对照 sing-quic hysteria2/packet.go 的 udpDefragger.feed：
    //   * fragmentTotal <=1 直通；>=total 的分片号是垃圾，丢弃；
    //   * **同一 packetId 上 total 变了就整槽重建并收下这片**（上游 mihomo 对
    //     hysteria v1 的同类修复是 ba0cfd09）——旧写法只 return None，把带旧 total
    //     的条目挂到 TTL 清扫，等于这条新报文从这片起全丢；
    //   * 地址取 0 号分片（参考实现用 messages[0].destination），不是"最先到的那片"；
    //   * 拼出来长度为 0 不出包（参考实现 finalLength > 0 才返回）。
    public func Accept(msg: UDPMessage, nowMs: Int64): Option<(String, Array<Byte>)> {
        if (msg.fragmentCount <= 1) {
            return Some((msg.address, msg.data))
        }
        let total = Int64(msg.fragmentCount)
        let idx = Int64(msg.fragmentId)
        if (idx < 0 || idx >= total) {
            return None
        }
        if (nowMs - lastSweep >= ttlMs) {
            sweep(nowMs)
            lastSweep = nowMs
        }
        let key = (Int64(msg.sessionId) << 32) | Int64(msg.packetId)
        var entry: UdpFragEntry
        if (let Some(e) <- entries.get(key)) {
            if (Int64(e.parts.size) == total) {
                entry = e
            } else {
                entry = UdpFragEntry(total, nowMs, ttlMs)
                entries.add(key, entry)
            }
        } else {
            if (Int64(entries.size) >= maxEntries) {
                sweep(nowMs)
                if (Int64(entries.size) >= maxEntries) {
                    return None
                }
            }
            entry = UdpFragEntry(total, nowMs, ttlMs)
            entries.add(key, entry)
        }
        entry.deadline = nowMs + ttlMs
        if (entry.parts[idx].isSome()) {
            return None
        }
        entry.parts[idx] = Some(msg.data)
        entry.addrs[idx] = msg.address
        entry.received += 1
        if (entry.received < total) {
            return None
        }
        let out = ArrayList<Byte>()
        for (p in entry.parts) {
            if (let Some(d) <- p) {
                for (b in d) {
                    out.add(b)
                }
            }
        }
        let _ = entries.remove(key)
        if (out.size == 0) {
            return None
        }
        return Some((entry.addrs[0], out.toArray()))
    }

    private func sweep(nowMs: Int64): Unit {
        let expired = ArrayList<Int64>()
        for ((k, e) in entries) {
            if (nowMs > e.deadline) {
                expired.add(k)
            }
        }
        for (k in expired) {
            let _ = entries.remove(k)
        }
    }
}
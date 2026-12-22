package mutsumi_core.component.quic

// Hysteria2 Gecko 混淆（sing-quic hysteria2/gecko.go 对照）：
// 仅对 QUIC 长头包（首字节 0x80）分片，每片格式
// [0x80][msgID][chunkIdx<<4|chunks][padLen BE16][pad][chunk]，
// 再交给 Salamander 逐片包装。

import std.collection.{ArrayList, HashMap}

import mutsumi_base.common.crypto.blake2b

public let GeckoFragmentFlag: Byte = 0x80
public let GeckoHeaderLen: Int64 = 5
public let GeckoMinChunks: Int64 = 2
public let GeckoMaxChunks: Int64 = 8
public let GeckoDefaultMinPacket: Int64 = 512
public let GeckoDefaultMaxPacket: Int64 = 1200
public let GeckoReassemblyTtlMs: Int64 = 8000

class GeckoEntry {
    let chunks: Array<Option<Array<Byte>>>
    let total: Int64
    var received: Int64 = 0
    let deadline: Int64

    init(total: Int64, deadline: Int64) {
        this.total = total
        this.chunks = Array<Option<Array<Byte>>>(total, { _ => None })
        this.deadline = deadline
    }
}

public class GeckoAssembler {
    private let entries: HashMap<Int64, GeckoEntry> = HashMap<Int64, GeckoEntry>()
    private var lastSweep: Int64 = 0

    public init() {
    }

    public func Accept(frame: Array<Byte>, nowMs: Int64): Option<Array<Byte>> {
        if (frame.size < GeckoHeaderLen || (frame[0] & 0x80) == 0) {
            return None
        }
        let msgId = Int64(frame[1])
        let chunkIdx = Int64(frame[2] >> 4)
        let total = Int64(frame[2] & 0x0f)
        if (total < GeckoMinChunks || total > GeckoMaxChunks || chunkIdx >= total) {
            return None
        }
        let padLen = (Int64(frame[3]) << 8) | Int64(frame[4])
        let start = GeckoHeaderLen + padLen
        if (start > frame.size) {
            return None
        }
        if (nowMs - lastSweep >= GeckoReassemblyTtlMs) {
            sweep(nowMs)
            lastSweep = nowMs
        }
        let key = msgId
        var entry: GeckoEntry
        if (let Some(e) <- entries.get(key)) {
            if (e.total != total) {
                return None
            }
            entry = e
        } else {
            entry = GeckoEntry(total, nowMs + GeckoReassemblyTtlMs)
            entries.add(key, entry)
        }
        if (entry.chunks[chunkIdx].isSome()) {
            return None
        }
        let payload = Array<Byte>(frame.size - start, repeat: 0)
        for (i in 0..payload.size) {
            payload[i] = frame[start + i]
        }
        entry.chunks[chunkIdx] = Some(payload)
        entry.received += 1
        if (entry.received < entry.total) {
            return None
        }
        let out = ArrayList<Byte>()
        for (opt in entry.chunks) {
            if (let Some(c) <- opt) {
                for (b in c) {
                    out.add(b)
                }
            }
        }
        let _ = entries.remove(key)
        return Some(out.toArray())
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

// GeckoFragment：把长头包切成 2..8 片并加 padding。msgId 由调用方递增。
public func GeckoFragment(packet: Array<Byte>, msgId: UInt8, minPacket: Int64,
    maxPacket: Int64, saltLen: Int64, randBytes: Array<Byte>): ArrayList<Array<Byte>> {
    let out = ArrayList<Array<Byte>>()
    if (packet.size == 0 || (packet[0] & 0x80) == 0) {
        out.add(packet)
        return out
    }
    var chunks = GeckoMinChunks
    if (randBytes.size > 0) {
        chunks = GeckoMinChunks + Int64(randBytes[0]) % (GeckoMaxChunks - GeckoMinChunks + 1)
    }
    let chunkSize = packet.size / chunks
    var ri = 1
    for (i in 0..chunks) {
        let start = i * chunkSize
        let end = if (i < chunks - 1) { start + chunkSize } else { packet.size }
        let chunkLen = end - start
        let base = saltLen + GeckoHeaderLen + chunkLen
        var padLen: Int64 = 0
        let lo = if (base > minPacket) { base } else { minPacket }
        if (lo <= maxPacket) {
            var r = 0
            if (randBytes.size > 0) {
                r = Int64(randBytes[ri % randBytes.size])
                ri += 1
            }
            padLen = lo - base + r % (maxPacket - lo + 1)
        }
        let frame = Array<Byte>(GeckoHeaderLen + padLen + chunkLen, repeat: 0)
        frame[0] = GeckoFragmentFlag
        frame[1] = msgId
        frame[2] = UInt8((i << 4) | chunks)
        frame[3] = UInt8((padLen >> 8) & 0xff)
        frame[4] = UInt8(padLen & 0xff)
        for (p in 0..padLen) {
            frame[GeckoHeaderLen + p] = if (randBytes.size > 0) { randBytes[(ri + p) % randBytes.size] } else { 0 }
        }
        for (p in 0..chunkLen) {
            frame[GeckoHeaderLen + padLen + p] = packet[start + p]
        }
        out.add(frame)
    }
    return out
}
package mutsumi_core.component.quic

// RFC 9000 §19 QUIC 帧编解码（客户端互操作所需子集）。
// 覆盖 Hysteria2/quic-go 常见帧：PADDING/PING/ACK/CRYPTO/STREAM/MAX_*/
// BLOCKED/CONNECTION_CLOSE/HANDSHAKE_DONE/DATAGRAM。

import std.collection.ArrayList

public let FramePadding: Int64 = 0x00
public let FramePing: Int64 = 0x01
public let FrameAck: Int64 = 0x02
public let FrameAckEcn: Int64 = 0x03
public let FrameResetStream: Int64 = 0x04
public let FrameStopSending: Int64 = 0x05
public let FrameCrypto: Int64 = 0x06
public let FrameNewToken: Int64 = 0x07
public let FrameStream: Int64 = 0x08
public let FrameMaxData: Int64 = 0x10
public let FrameMaxStreamData: Int64 = 0x11
public let FrameMaxStreamsBidi: Int64 = 0x12
public let FrameMaxStreamsUni: Int64 = 0x13
public let FrameDataBlocked: Int64 = 0x14
public let FrameStreamDataBlocked: Int64 = 0x15
public let FrameStreamsBlockedBidi: Int64 = 0x16
public let FrameStreamsBlockedUni: Int64 = 0x17
public let FrameNewConnectionId: Int64 = 0x18
public let FrameRetireConnectionId: Int64 = 0x19
public let FramePathChallenge: Int64 = 0x1a
public let FramePathResponse: Int64 = 0x1b
public let FrameConnectionClose: Int64 = 0x1c
public let FrameConnectionCloseApp: Int64 = 0x1d
public let FrameHandshakeDone: Int64 = 0x1e
public let FrameDatagram: Int64 = 0x30
public let FrameDatagramLen: Int64 = 0x31

public class AckRange {
    public var start: Int64
    public var end: Int64

    public init(start: Int64, end: Int64) {
        this.start = start
        this.end = end
    }
}

let EmptyFrameBytes: Array<Byte> = Array<Byte>(0, repeat: 0)
let EmptyFrameAckRanges: ArrayList<AckRange> = ArrayList<AckRange>()

public class QuicFrame {
    public var kind: Int64
    public var ackDelay: UInt64 = 0
    // 默认成员共享空对象：每帧省 4 个空数组 + 1 个空列表的分配（热路径每包约 2 帧）。
    public var ackRanges: ArrayList<AckRange> = EmptyFrameAckRanges
    public var streamId: Int64 = 0
    public var offset: Int64 = 0
    public var fin: Bool = false
    public var hasLength: Bool = true
    public var data: Array<Byte> = EmptyFrameBytes
    public var errorCode: UInt64 = 0
    public var frameType: UInt64 = 0
    public var reason: String = ""
    public var maxValue: UInt64 = 0
    public var connectionId: Array<Byte> = EmptyFrameBytes
    public var statelessResetToken: Array<Byte> = EmptyFrameBytes
    public var token: Array<Byte> = EmptyFrameBytes

    public init(kind: Int64) {
        this.kind = kind
    }
}

public func EncodeAckFrame(ranges: ArrayList<AckRange>, ackDelay: UInt64, ecn: Bool): Array<Byte> {
    let out = ArrayList<Byte>()
    out.add(UInt8(if (ecn) { FrameAckEcn } else { FrameAck }))
    if (ranges.size == 0) {
        // 非法调用：至少一个区间；编码为空 ACK 由调用方保证。
        AppendVarint(0, out)
        AppendVarint(0, out)
        AppendVarint(1, out)
        AppendVarint(0, out)
        return out.toArray()
    }
    let largest = ranges[0]
    AppendVarint(UInt64(largest.end), out)
    AppendVarint(ackDelay, out)
    AppendVarint(UInt64(ranges.size - 1), out)
    AppendVarint(UInt64(largest.end - largest.start), out)
    var i: Int64 = 1
    while (i < ranges.size) {
        let prev = ranges[i - 1]
        let cur = ranges[i]
        // 缺口 = 前一区间起点 - 当前区间终点 - 2
        AppendVarint(UInt64(prev.start - cur.end - 2), out)
        AppendVarint(UInt64(cur.end - cur.start), out)
        i += 1
    }
    if (ecn) {
        AppendVarint(0, out) // ECT0
        AppendVarint(0, out) // ECT1
        AppendVarint(0, out) // CE
    }
    return out.toArray()
}

func putVarintAt(out: Array<Byte>, at: Int64, value: UInt64): Int64 {
    if (value <= 0x3f) {
        out[at] = UInt8(value)
        return at + 1
    } else if (value <= 0x3fff) {
        out[at] = UInt8(0x40 | UInt8(value >> 8))
        out[at + 1] = UInt8(value & 0xff)
        return at + 2
    } else if (value <= 0x3fffffff) {
        out[at] = UInt8(0x80 | UInt8(value >> 24))
        out[at + 1] = UInt8((value >> 16) & 0xff)
        out[at + 2] = UInt8((value >> 8) & 0xff)
        out[at + 3] = UInt8(value & 0xff)
        return at + 4
    }
    out[at] = UInt8(0xc0 | UInt8(value >> 56))
    var shift = 48
    var p = at + 1
    while (shift > 0) {
        out[p] = UInt8((value >> shift) & 0xff)
        p += 1
        shift -= 8
    }
    out[p] = UInt8(value & 0xff)
    return p + 1
}

public func EncodeStreamFrame(streamId: Int64, offset: Int64, data: Array<Byte>, fin: Bool,
    withLength: Bool): Array<Byte> {
    var kind = FrameStream
    if (fin) {
        kind |= 0x01
    }
    if (withLength) {
        kind |= 0x02
    }
    if (offset > 0) {
        kind |= 0x04
    }
    var hlen: Int64 = 1 + VarintLen(UInt64(streamId))
    if (offset > 0) {
        hlen += VarintLen(UInt64(offset))
    }
    if (withLength) {
        hlen += VarintLen(UInt64(data.size))
    }
    let dlen = Int64(data.size)
    let out = Array<Byte>(hlen + dlen, repeat: 0)
    out[0] = UInt8(kind)
    var p = putVarintAt(out, 1, UInt64(streamId))
    if (offset > 0) {
        p = putVarintAt(out, p, UInt64(offset))
    }
    if (withLength) {
        p = putVarintAt(out, p, UInt64(dlen))
    }
    if (dlen > 0) {
        out[hlen..(hlen + dlen)] = data
    }
    return out
}

// 帧头（≤21B 小列表）+ 载荷：一次精确分配，载荷整段切片赋值。
// 旧实现对载荷逐字节 out.add，1100B 分片每帧要过一遍单元素循环 + ArrayList 扩容。
func joinFrame(hdr: ArrayList<Byte>, data: Array<Byte>): Array<Byte> {
    let hlen = Int64(hdr.size)
    let dlen = Int64(data.size)
    let out = Array<Byte>(hlen + dlen, repeat: 0)
    out[0..hlen] = hdr.toArray()
    if (dlen > 0) {
        out[hlen..(hlen + dlen)] = data
    }
    return out
}

public func EncodeCryptoFrame(offset: Int64, data: Array<Byte>): Array<Byte> {
    let hdr = ArrayList<Byte>()
    hdr.add(UInt8(FrameCrypto))
    AppendVarint(UInt64(offset), hdr)
    AppendVarint(UInt64(data.size), hdr)
    return joinFrame(hdr, data)
}

public func EncodeDatagramFrame(data: Array<Byte>, withLength: Bool): Array<Byte> {
    let hdr = ArrayList<Byte>()
    hdr.add(UInt8(if (withLength) { FrameDatagramLen } else { FrameDatagram }))
    if (withLength) {
        AppendVarint(UInt64(data.size), hdr)
    }
    return joinFrame(hdr, data)
}

public func EncodeConnectionClose(errorCode: UInt64, frameType: UInt64, reason: String, app: Bool): Array<Byte> {
    let out = ArrayList<Byte>()
    out.add(UInt8(if (app) { FrameConnectionCloseApp } else { FrameConnectionClose }))
    AppendVarint(errorCode, out)
    if (!app) {
        AppendVarint(frameType, out)
    }
    AppendVarint(UInt64(reason.toArray().size), out)
    for (b in reason.toArray()) {
        out.add(b)
    }
    return out.toArray()
}

public func EncodeMaxStreamDataFrame(streamId: Int64, limit: UInt64): Array<Byte> {
    let out = ArrayList<Byte>()
    AppendVarint(UInt64(FrameMaxStreamData), out)
    AppendVarint(UInt64(streamId), out)
    AppendVarint(limit, out)
    return out.toArray()
}

public func EncodeEmptyFrame(kind: Int64): Array<Byte> {
    let out = ArrayList<Byte>()
    AppendVarint(UInt64(kind), out)
    return out.toArray()
}

public func EncodeVarintFrame(kind: Int64, value: UInt64): Array<Byte> {
    let out = ArrayList<Byte>()
    out.add(UInt8(kind))
    AppendVarint(value, out)
    return out.toArray()
}


// TryParseStreamFrames：整包只含 STREAM 帧时零分配解析；任何其他帧/畸形/超过槽数返回 -1，
// 由调用方回退到 DecodeFramesPool。成功返回帧数，数据区间仍是 payload 上的偏移。
public func TryParseStreamFrames(payload: Array<Byte>, payloadSize: Int64, ids: Array<Int64>, offsets: Array<Int64>,
    dataOffs: Array<Int64>, lens: Array<Int64>, fins: Array<Bool>, tmp: Array<Int64>): Int64 {
    if (payloadSize <= 0 || payloadSize > Int64(payload.size)) { return -1 }
    var pos: Int64 = 0
    var count: Int64 = 0
    while (pos < payloadSize) {
        if (count >= Int64(ids.size)) { return -1 }
        let raw = payload[pos]
        if ((raw & 0xF8) != 0x08) { return -1 }
        let kind = Int64(raw)
        pos += 1
        if (!ReadVarintInto(payload, pos, tmp)) { return -1 }
        let sid = tmp[0]
        pos = tmp[1]
        var off: Int64 = 0
        if ((kind & 0x04) != 0) {
            if (!ReadVarintInto(payload, pos, tmp)) { return -1 }
            off = tmp[0]
            pos = tmp[1]
        }
        var dlen: Int64 = 0
        if ((kind & 0x02) != 0) {
            if (!ReadVarintInto(payload, pos, tmp)) { return -1 }
            dlen = tmp[0]
            pos = tmp[1]
        } else {
            dlen = payloadSize - pos
        }
        if (dlen < 0 || pos + dlen > payloadSize) { return -1 }
        ids[count] = sid
        offsets[count] = off
        dataOffs[count] = pos
        lens[count] = dlen
        fins[count] = (kind & 0x01) != 0
        count += 1
        pos += dlen
    }
    return count
}

public func DecodeFrames(payload: Array<Byte>): (ArrayList<QuicFrame>, Option<Exception>) {
    let frames = ArrayList<QuicFrame>()
    let err = decodeFramesWith(payload, None, frames)
    return (frames, err)
}

// 复用帧对象解码：热路径每包不再分配 ArrayList + 每帧 QuicFrame。
public func DecodeFramesPool(payload: Array<Byte>, pool: ArrayList<QuicFrame>,
    out: ArrayList<QuicFrame>): Option<Exception> {
    return decodeFramesWith(payload, Some(pool), out)
}

private func resetFrame(frame: QuicFrame, kind: Int64): Unit {
    frame.kind = kind
    frame.ackDelay = 0
    frame.ackRanges = EmptyFrameAckRanges
    frame.streamId = 0
    frame.offset = 0
    frame.fin = false
    frame.hasLength = true
    frame.data = EmptyFrameBytes
    frame.errorCode = 0
    frame.frameType = 0
    frame.reason = ""
    frame.maxValue = 0
    frame.connectionId = EmptyFrameBytes
    frame.statelessResetToken = EmptyFrameBytes
    frame.token = EmptyFrameBytes
}

private func decodeFramesWith(payload: Array<Byte>, poolOpt: Option<ArrayList<QuicFrame>>,
    frames: ArrayList<QuicFrame>): Option<Exception> {
    frames.clear()
    var frameCount: Int64 = 0
    var pos: Int64 = 0
    while (pos < payload.size) {
        let typeOpt = ReadVarint(payload, pos)
        if (typeOpt.isNone()) {
            return Some(QUICException("truncated frame type"))
        }
        let (rawType, p0) = typeOpt.getOrThrow()
        pos = p0
        let kind = Int64(rawType)
        if (kind == FramePadding) {
            // 连续 PADDING 合并为一个帧记录，减少对象分配
            while (pos < payload.size && payload[pos] == 0) {
                pos += 1
            }
            let pf = if (let Some(pool) <- poolOpt) {
                if (frameCount < pool.size) {
                    let f = pool[frameCount]
                    resetFrame(f, FramePadding)
                    f
                } else {
                    let f = QuicFrame(FramePadding)
                    pool.add(f)
                    f
                }
            } else {
                QuicFrame(FramePadding)
            }
            frameCount += 1
            frames.add(pf)
            continue
        }
        let frame = if (let Some(pool) <- poolOpt) {
            if (frameCount < pool.size) {
                let f = pool[frameCount]
                resetFrame(f, kind)
                f
            } else {
                let f = QuicFrame(kind)
                pool.add(f)
                f
            }
        } else {
            QuicFrame(kind)
        }
        frameCount += 1
        if (kind == FramePing || kind == FrameHandshakeDone) {
            frames.add(frame)
            continue
        }
        if (kind == FrameAck || kind == FrameAckEcn) {
            let largestOpt = ReadVarint(payload, pos)
            if (largestOpt.isNone()) {
                return Some(QUICException("bad ack largest"))
            }
            let (largest, p1) = largestOpt.getOrThrow()
            pos = p1
            let delayOpt = ReadVarint(payload, pos)
            if (delayOpt.isNone()) {
                return Some(QUICException("bad ack delay"))
            }
            let (delay, p2) = delayOpt.getOrThrow()
            pos = p2
            let countOpt = ReadVarint(payload, pos)
            if (countOpt.isNone()) {
                return Some(QUICException("bad ack count"))
            }
            let (rangeCount, p3) = countOpt.getOrThrow()
            pos = p3
            let firstOpt = ReadVarint(payload, pos)
            if (firstOpt.isNone()) {
                return Some(QUICException("bad ack first range"))
            }
            let (firstRange, p4) = firstOpt.getOrThrow()
            pos = p4
            let largestI = Int64(largest)
            let firstI = Int64(firstRange)
            if (firstI > largestI) {
                return Some(QUICException("invalid ack range"))
            }
            frame.ackDelay = delay
            frame.ackRanges = ArrayList<AckRange>()
            frame.ackRanges.add(AckRange(largestI - firstI, largestI))
            var prevStart = largestI - firstI
            var n: UInt64 = 0
            while (n < rangeCount) {
                let gapOpt = ReadVarint(payload, pos)
                if (gapOpt.isNone()) {
                    return Some(QUICException("bad ack gap"))
                }
                let (gap, p5) = gapOpt.getOrThrow()
                pos = p5
                let lenOpt = ReadVarint(payload, pos)
                if (lenOpt.isNone()) {
                    return Some(QUICException("bad ack range length"))
                }
                let (rlen, p6) = lenOpt.getOrThrow()
                pos = p6
                let end = prevStart - Int64(gap) - 2
                let start = end - Int64(rlen)
                if (end < 0 || start < 0) {
                    return Some(QUICException("invalid ack gap"))
                }
                frame.ackRanges.add(AckRange(start, end))
                prevStart = start
                n += 1
            }
            if (kind == FrameAckEcn) {
                var e: Int64 = 0
                while (e < 3) {
                    let ecnOpt = ReadVarint(payload, pos)
                    if (ecnOpt.isNone()) {
                        return Some(QUICException("bad ack ecn"))
                    }
                    let (_, pe) = ecnOpt.getOrThrow()
                    pos = pe
                    e += 1
                }
            }
            frames.add(frame)
            continue
        }
        if (kind == FrameCrypto) {
            let offOpt = ReadVarint(payload, pos)
            if (offOpt.isNone()) {
                return Some(QUICException("bad crypto offset"))
            }
            let (off, p1) = offOpt.getOrThrow()
            pos = p1
            let lenOpt = ReadVarint(payload, pos)
            if (lenOpt.isNone()) {
                return Some(QUICException("bad crypto length"))
            }
            let (dlen, p2) = lenOpt.getOrThrow()
            pos = p2
            if (pos + Int64(dlen) > payload.size) {
                return Some(QUICException("truncated crypto data"))
            }
            frame.offset = Int64(off)
            frame.data = payload[pos..pos + Int64(dlen)]
            pos += Int64(dlen)
            frames.add(frame)
            continue
        }
        if (kind >= FrameStream && kind <= 0x0f) {
            // STREAM 帧类型低 3 位：OFF(0x04) LEN(0x02) FIN(0x01)
            let fin = (kind & 0x01) != 0
            let hasLen = (kind & 0x02) != 0
            let hasOff = (kind & 0x04) != 0
            let sidOpt = ReadVarint(payload, pos)
            if (sidOpt.isNone()) {
                return Some(QUICException("bad stream id"))
            }
            let (sid, p1) = sidOpt.getOrThrow()
            pos = p1
            var off: UInt64 = 0
            if (hasOff) {
                let offOpt = ReadVarint(payload, pos)
                if (offOpt.isNone()) {
                    return Some(QUICException("bad stream offset"))
                }
                let (o, p2) = offOpt.getOrThrow()
                off = o
                pos = p2
            }
            var dlen: Int64 = 0
            if (hasLen) {
                let lenOpt = ReadVarint(payload, pos)
                if (lenOpt.isNone()) {
                    return Some(QUICException("bad stream length"))
                }
                let (l, p3) = lenOpt.getOrThrow()
                dlen = Int64(l)
                pos = p3
            } else {
                dlen = payload.size - pos
            }
            if (pos + dlen > payload.size) {
                return Some(QUICException("truncated stream data"))
            }
            frame.streamId = Int64(sid)
            frame.offset = Int64(off)
            frame.fin = fin
            frame.hasLength = hasLen
            frame.data = payload[pos..pos + dlen]
            pos += dlen
            frames.add(frame)
            continue
        }
        if (kind == FrameDatagram || kind == FrameDatagramLen) {
            if (kind == FrameDatagramLen) {
                let lenOpt = ReadVarint(payload, pos)
                if (lenOpt.isNone()) {
                    return Some(QUICException("bad datagram length"))
                }
                let (l, p1) = lenOpt.getOrThrow()
                pos = p1
                if (pos + Int64(l) > payload.size) {
                    return Some(QUICException("truncated datagram"))
                }
                frame.data = payload[pos..pos + Int64(l)]
                pos += Int64(l)
            } else {
                frame.data = payload[pos..payload.size]
                pos = payload.size
            }
            frames.add(frame)
            continue
        }
        if (kind == FrameNewToken) {
            let lenOpt = ReadVarint(payload, pos)
            if (lenOpt.isNone()) {
                return Some(QUICException("bad new token length"))
            }
            let (tl, p1) = lenOpt.getOrThrow()
            pos = p1
            if (pos + Int64(tl) > payload.size) {
                return Some(QUICException("truncated new token"))
            }
            frame.token = payload[pos..pos + Int64(tl)]
            pos += Int64(tl)
            frames.add(frame)
            continue
        }
        if (kind == FrameConnectionClose || kind == FrameConnectionCloseApp) {
            let codeOpt = ReadVarint(payload, pos)
            if (codeOpt.isNone()) {
                return Some(QUICException("bad close code"))
            }
            let (code, p1) = codeOpt.getOrThrow()
            pos = p1
            frame.errorCode = code
            if (kind == FrameConnectionClose) {
                let ftOpt = ReadVarint(payload, pos)
                if (ftOpt.isNone()) {
                    return Some(QUICException("bad close frame type"))
                }
                let (ft, p2) = ftOpt.getOrThrow()
                frame.frameType = ft
                pos = p2
            }
            let rlOpt = ReadVarint(payload, pos)
            if (rlOpt.isNone()) {
                return Some(QUICException("bad close reason length"))
            }
            let (rl, p3) = rlOpt.getOrThrow()
            pos = p3
            if (pos + Int64(rl) > payload.size) {
                return Some(QUICException("truncated close reason"))
            }
            frame.reason = String.fromUtf8(payload[pos..pos + Int64(rl)])
            pos += Int64(rl)
            frames.add(frame)
            continue
        }
        if (kind == FrameResetStream) {
            let a = ReadVarint(payload, pos)
            if (a.isNone()) {
                return Some(QUICException("bad reset stream"))
            }
            let (sid, p1) = a.getOrThrow()
            pos = p1
            let b = ReadVarint(payload, pos)
            if (b.isNone()) {
                return Some(QUICException("bad reset error"))
            }
            let (ec, p2) = b.getOrThrow()
            pos = p2
            let c = ReadVarint(payload, pos)
            if (c.isNone()) {
                return Some(QUICException("bad reset final size"))
            }
            let (fs, p3) = c.getOrThrow()
            pos = p3
            frame.streamId = Int64(sid)
            frame.errorCode = ec
            frame.maxValue = fs
            frames.add(frame)
            continue
        }
        if (kind == FrameStopSending) {
            let a = ReadVarint(payload, pos)
            if (a.isNone()) {
                return Some(QUICException("bad stop sending"))
            }
            let (sid, p1) = a.getOrThrow()
            pos = p1
            let b = ReadVarint(payload, pos)
            if (b.isNone()) {
                return Some(QUICException("bad stop error"))
            }
            let (ec, p2) = b.getOrThrow()
            pos = p2
            frame.streamId = Int64(sid)
            frame.errorCode = ec
            frames.add(frame)
            continue
        }
        if (kind == FrameNewConnectionId) {
            let seqOpt = ReadVarint(payload, pos)
            if (seqOpt.isNone()) {
                return Some(QUICException("bad new cid seq"))
            }
            let (seq, p1) = seqOpt.getOrThrow()
            pos = p1
            let retireOpt = ReadVarint(payload, pos)
            if (retireOpt.isNone()) {
                return Some(QUICException("bad retire prior"))
            }
            let (retire, p2) = retireOpt.getOrThrow()
            pos = p2
            if (pos >= payload.size) {
                return Some(QUICException("bad new cid length"))
            }
            let cidLen = Int64(payload[pos])
            pos += 1
            if (cidLen < 1 || cidLen > 20 || pos + cidLen + 16 > payload.size) {
                return Some(QUICException("bad new cid"))
            }
            frame.maxValue = seq
            frame.offset = Int64(retire)
            frame.connectionId = payload[pos..pos + cidLen]
            pos += cidLen
            frame.statelessResetToken = payload[pos..pos + 16]
            pos += 16
            frames.add(frame)
            continue
        }
        if (kind == FrameRetireConnectionId || kind == FramePathChallenge || kind == FramePathResponse) {
            let vOpt = ReadVarint(payload, pos)
            if (vOpt.isNone()) {
                return Some(QUICException("bad frame varint"))
            }
            let (v, p1) = vOpt.getOrThrow()
            frame.maxValue = v
            pos = p1
            if (kind != FrameRetireConnectionId) {
                if (pos + 8 > payload.size) {
                    return Some(QUICException("truncated path token"))
                }
                frame.token = payload[pos..pos + 8]
                pos += 8
            }
            frames.add(frame)
            continue
        }
        // 其余单 varint 帧：MAX_DATA/MAX_STREAM_DATA/MAX_STREAMS/BLOCKED 等
        let firstVal = ReadVarint(payload, pos)
        if (firstVal.isNone()) {
            return Some(QUICException("bad varint frame ${kind}"))
        }
        let (v1, p1) = firstVal.getOrThrow()
        pos = p1
        if (kind == FrameMaxStreamData || kind == FrameStreamDataBlocked) {
            frame.streamId = Int64(v1)
            let second = ReadVarint(payload, pos)
            if (second.isNone()) {
                return Some(QUICException("bad stream varint frame"))
            }
            let (v2, p2) = second.getOrThrow()
            frame.maxValue = v2
            pos = p2
        } else {
            frame.maxValue = v1
        }
        frames.add(frame)
    }
    return None
}

package mutsumi_core.component.quic

// RFC 9000 §12/§13：单包号空间的收包区间、ACK 帧生成与在途包记录。
// 丢包检测用包阈值（kPacketThreshold=3）+ 时间阈值；时间基准是 µs（批 167），
// 由调用方按 Congestion.LossDelayUs() 传入，握手期 space 仍用保守超时。

import std.collection.{ArrayList, HashMap}
import std.time.DateTime

// µs 时间基准：RTT 样本与 LossDelay 需要亚毫秒精度，DateTime 只暴露 ms 与 ns 两档。
func NowUs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toNanoseconds() / 1000
}

public class SentPacket {
    public let packetNumber: Int64
    public let sentAtUs: Int64
    public let ackEliciting: Bool
    public let size: Int64
    public var declaredLost: Bool = false
    public var payload: Array<Byte> = Array<Byte>(0, repeat: 0)

    public init(packetNumber: Int64, sentAtUs: Int64, ackEliciting: Bool, size: Int64) {
        this.packetNumber = packetNumber
        this.sentAtUs = sentAtUs
        this.ackEliciting = ackEliciting
        this.size = size
    }

    public init(packetNumber: Int64, sentAtUs: Int64, ackEliciting: Bool, size: Int64,
        payload: Array<Byte>) {
        this.packetNumber = packetNumber
        this.sentAtUs = sentAtUs
        this.ackEliciting = ackEliciting
        this.size = size
        this.payload = payload
    }
}

public class PacketNumberSpace {
    public var nextPacketNumber: Int64 = 0
    public var largestReceived: Int64 = -1
    public var largestAcked: Int64 = -1
    // 降序区间：ranges[0].end 最大。
    public var ackRanges: ArrayList<AckRange> = ArrayList<AckRange>()
    public var ackElicitingPending: Bool = false
    public var sent: HashMap<Int64, SentPacket> = HashMap<Int64, SentPacket>()

    public init() {
    }

    public func NextPacketNumber(): Int64 {
        let pn = nextPacketNumber
        nextPacketNumber += 1
        return pn
    }

    // Contains 判断包号是否已记录（ACK 区间内）。
    public func Contains(pn: Int64): Bool {
        for (r in ackRanges) {
            if (pn >= r.start && pn <= r.end) {
                return true
            }
        }
        return false
    }

    // MarkReceived 记录已成功处理的包号（含乱序）；区间保持降序并可双向合并。
    public func MarkReceived(pn: Int64): Unit {
        if (pn > largestReceived) {
            largestReceived = pn
        }
        var i = 0
        while (i < ackRanges.size && ackRanges[i].end > pn) {
            i += 1
        }
        let hasHigh = i > 0
        let hasLow = i < ackRanges.size
        let joinHigh = hasHigh && pn + 1 == ackRanges[i - 1].start
        let joinLow = hasLow && ackRanges[i].end + 1 == pn
        if (joinHigh && joinLow) {
            let h = ackRanges[i - 1]
            let l = ackRanges[i]
            ackRanges[i - 1] = AckRange(l.start, h.end)
            ackRanges.remove(at: i)
        } else if (joinHigh) {
            let h = ackRanges[i - 1]
            ackRanges[i - 1] = AckRange(pn, h.end)
        } else if (joinLow) {
            let l = ackRanges[i]
            ackRanges[i] = AckRange(l.start, pn)
        } else {
            ackRanges.add(AckRange(pn, pn), at: i)
        }
        // ACK 帧不能无限增长：区间过多会使 ACK 包超过 MTU 被对端丢弃，保留最近 32 段即可。
        while (ackRanges.size > 32) {
            ackRanges.remove(at: ackRanges.size - 1)
        }
    }

    public func OnPacketReceived(pn: Int64): Bool {
        if (Contains(pn)) {
            return true
        }
        MarkReceived(pn)
        return false
    }

    public func OnAckReceived(ranges: ArrayList<AckRange>): Unit {
        var i = 0
        while (i < ranges.size) {
            let r = ranges[i]
            if (r.end > largestAcked) {
                largestAcked = r.end
            }
            var pn = r.start
            while (pn <= r.end) {
                let removed = sent.remove(pn)
                if (removed.isSome()) {
                    let sp = removed.getOrThrow()
                    if (sp.ackEliciting) {
                        ackElicitingPending = sent.size > 0
                    }
                }
                pn += 1
            }
            i += 1
        }
    }

    // DeclareLost 返回超过包阈值仍未确认的在途包（RFC 9002 §6.1.1）。
    public func DeclareLost(packetThreshold: Int64): ArrayList<SentPacket> {
        let lost = ArrayList<SentPacket>()
        if (largestAcked < 0) {
            return lost
        }
        for ((_, sp) in sent) {
            if (!sp.declaredLost && sp.packetNumber <= largestAcked - packetThreshold) {
                sp.declaredLost = true
                lost.add(sp)
            }
        }
        return lost
    }

    // RetransmitExpired：PTO 简化版。超时未确认的报文从 sent 移除并返回其帧，
    // 由连接用新包号重发（QUIC 不允许原包号重传）。
    public func RetransmitExpired(nowUs: Int64, timeoutUs: Int64, packetThreshold: Int64): ArrayList<Array<Byte>> {
        let out = ArrayList<Array<Byte>>()
        let expired = ArrayList<Int64>()
        for ((pn, sp) in sent) {
            if (sp.declaredLost || sp.payload.size == 0) {
                continue
            }
            // 同 RFC 9002 §6.1.2：时间阈值仅在存在更大的已确认包号后才生效，
            // 否则 space 里最新的包会在 ACK 到达前被误判丢失。
            let ackedBeyond = largestAcked >= 0 && pn <= largestAcked
            let tooOld = ackedBeyond && nowUs - sp.sentAtUs >= timeoutUs
            let belowAck = largestAcked >= 0 && pn <= largestAcked - packetThreshold
            if (tooOld || belowAck) {
                sp.declaredLost = true
                out.add(sp.payload)
                expired.add(pn)
            }
        }
        for (pn in expired) {
            let _ = sent.remove(pn)
        }
        return out
    }

    public func BuildAckFrame(ackDelay: UInt64, ecn: Bool): Option<Array<Byte>> {
        if (ackRanges.size == 0) {
            return None
        }
        return Some(EncodeAckFrame(ackRanges, ackDelay, ecn))
    }
}
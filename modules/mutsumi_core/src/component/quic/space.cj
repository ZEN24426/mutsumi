package mutsumi_core.component.quic

// RFC 9000 §12/§13：单包号空间的收包区间、ACK 帧生成与在途包记录。
// 丢包检测用包阈值（kPacketThreshold=3）+ 时间阈值；时间基准是 µs（批 167），
// 由调用方按 Congestion.LossDelayUs() 传入，握手期 space 仍用保守超时。

import std.collection.{ArrayList, HashMap}
import std.time.DateTime

let NoPayloadBytes: Array<Byte> = Array<Byte>(0, repeat: 0)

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
    public var payload: Array<Byte> = NoPayloadBytes
    public var hasPayload: Bool = false

    public init(packetNumber: Int64, sentAtUs: Int64, ackEliciting: Bool, size: Int64,
        tracked: Bool) {
        this.packetNumber = packetNumber
        this.sentAtUs = sentAtUs
        this.ackEliciting = ackEliciting
        this.size = size
        this.hasPayload = tracked
    }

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
        this.hasPayload = payload.size > 0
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
            h.start = l.start
            ackRanges.remove(at: i)
        } else if (joinHigh) {
            ackRanges[i - 1].start = pn
        } else if (joinLow) {
            ackRanges[i].end = pn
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

    // AckInFlight：拿 sent 的键去和 ACK 区间求交，而不是按区间逐包号扫。
    // 旧实现对每个区间 for pn in start..end 做 sent.get/remove，区间跨度随连接累计包号线性
    // 增长（loopback 无丢包时整个连接合并成一段，实测单帧跨度 1.6 万~3 万个包号），
    // 于是 ACK 处理随已发包数平方增长——8 流比单流慢、越传越慢的根因。
    // 返回 (已确认字节, 该包的 RTT 样本 µs, 命中的包号列表)；命中的包同时从 sent 摘除。
    public func AckInFlight(ranges: ArrayList<AckRange>, nowUs: Int64): (Int64, Int64, ArrayList<Int64>) {
        var acked: Int64 = 0
        var largestPn: Int64 = -1
        var rtt: Int64 = 0
        let hit = ArrayList<Int64>()
        for ((pn, sp) in sent) {
            if (!inRanges(ranges, pn)) {
                continue
            }
            hit.add(pn)
            acked += sp.size
            if (pn > largestPn) {
                largestPn = pn
                if (nowUs >= sp.sentAtUs) {
                    rtt = nowUs - sp.sentAtUs
                }
            }
        }
        for (pn in hit) {
            if (let Some(sp) <- sent.remove(pn)) {
                if (sp.ackEliciting) {
                    ackElicitingPending = sent.size > 0
                }
            }
        }
        for (r in ranges) {
            if (r.end > largestAcked) {
                largestAcked = r.end
            }
        }
        return (acked, rtt, hit)
    }

    // 区间是有序的，但这里不做「降序早退」：对端 ACK 的区间顺序不归本端保证，
    // 顺序假设一旦错就会静默漏确认（丢包恢复直接失效），宁可多比几次。
    private func inRanges(ranges: ArrayList<AckRange>, pn: Int64): Bool {
        for (r in ranges) {
            if (pn >= r.start && pn <= r.end) {
                return true
            }
        }
        return false
    }

    // OldestAckEliciting：最老的 n 个仍在途、带帧载荷的 ack-eliciting 包号（升序）。
    // PTO 探测重发用；n 固定很小（RFC 9002 §6.2.4 建议 1~2 个）。
    public func OldestAckEliciting(n: Int64): ArrayList<Int64> {
        let picked = ArrayList<Int64>()
        for ((pn, sp) in sent) {
            if (!sp.ackEliciting || sp.declaredLost || !sp.hasPayload) {
                continue
            }
            var i = 0
            while (i < picked.size && picked[i] < pn) {
                i += 1
            }
            picked.add(pn, at: i)
            if (Int64(picked.size) > n) {
                picked.remove(at: picked.size - 1)
            }
        }
        return picked
    }

    // OldestUnackedSentAtUs：最老的仍未确认、可重发的 ack-eliciting 包的发送时刻；没有则 -1。
    // PTO 的计时基准（RFC 9002 §6.2.1）——不看 largestAcked，所以「一个 ACK 都没回来」也起算。
    public func OldestUnackedSentAtUs(): Int64 {
        var oldest: Int64 = -1
        for ((_, sp) in sent) {
            if (!sp.ackEliciting || sp.declaredLost || !sp.hasPayload) {
                continue
            }
            if (oldest < 0 || sp.sentAtUs < oldest) {
                oldest = sp.sentAtUs
            }
        }
        return oldest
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
            if (sp.declaredLost || !sp.hasPayload) {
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
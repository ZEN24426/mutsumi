package mutsumi_core.component.quic

// 简化拥塞控制（Hysteria2 Brutal/BBR 的仓颉子集）：
// - Brutal：按配置下行带宽设置初始窗口（rate * 50ms），不做显式 pacing；
// - 自适应：慢启动 + 拥塞避免 + 丢包减半（类 BBR/CUBIC 的窗口行为）。
// 真正的 BBR 带宽/RTT 模型与 pacing 后续可替换本类实现。

public class Congestion {
    // 初始窗口对齐参考实现：mihomo SetCongestionController 未配置时取 cwnd=32 包。
    public var cwnd: Int64 = 32 * 1200
    // ssthresh 按 RFC 9002 §7.1 的口径取「慢启动直到首次丢包」，落到数 MB 级天花板而不是 64KB：
    // 旧值让低 RTT 路径 1~2 个 RTT 就退出慢启动，此后每 RTT 只 +1200B，单流下行被窗口钉死
    // （实测 ~21 MB/s、CPU 仅 ~26%、重传 0，即阻塞来自窗口而非算力）。
    // 不取无穷是给 sent 表留顶：判丢与 PTO 每 2ms 线性扫 sent，窗口无上限时在途内存与 Tick
    // 成本都随吞吐线性膨胀。首次丢包仍按 ×0.7 收敛，小堆/有丢包场景不会一路灌到 2MiB。
    public var ssthresh: Int64 = 2 * 1024 * 1024
    public var lossEvents: Int64 = 0
    public var maxCwnd: Int64 = 16 * 1024 * 1024
    public var brutal: Bool = false
    public var pacingRateBps: Int64 = 0
    // RTT 一律 µs：ms 量化会把 loopback/低 RTT 路径的样本压成 0~1ms，
    // 使 LossDelay 被放大两个数量级（批 167 归因实测 rtt0 腿样本=0/1/2ms）。
    // 初值取 quic-go DefaultInitialRTT=100ms，首样本直接采纳而非 EWMA。
    public var srttUs: Int64 = 100000
    public var rttVarUs: Int64 = 0
    public var latestRttUs: Int64 = 0
    public var minRttUs: Int64 = 100000
    private var hasSample: Bool = false

    public init() {
    }

    public func SrttMs(): Int64 {
        return srttUs / 1000
    }

    public func MinRttMs(): Int64 {
        return minRttUs / 1000
    }

    // LossDelayUs：quic-go 口径 9/8 * max(latestRTT, smoothedRTT)，取代原先硬编码的 400ms。
    // 下限不是 quic-go 的 1ms 而是 25ms（RFC 9002 §A.3 的 kDefaultMaxAckDelay）：
    // quic-go 在"收到 ACK 的那一刻"判丢并做 ack-delay 修正，我们是在周期 Tick 里扫全部在途包，
    // 且未做 ack-delay 修正——对端可以把 ACK 攒到 25ms（我方自身 flushAcks 也攒 2ms），
    // 下限低于 ACK 节奏时每个包都会在 ACK 回程前被判丢（批 167 首版取 1ms 实测吞吐塌 8~70×）。
    public func LossDelayUs(): Int64 {
        var rtt = srttUs
        if (latestRttUs > rtt) {
            rtt = latestRttUs
        }
        let delay = rtt * 9 / 8
        if (delay < 25000) {
            return 25000
        }
        return delay
    }

    // PtoUs：RFC 9002 §6.2.1 的探测超时 = smoothed_rtt + max(4*rttvar, 1ms) + max_ack_delay。
    // 与 LossDelayUs 的区别：LossDelay 只在「已被更大的包号越过」时判丢，PTO 是「一个 ACK 都没回来」
    // 时的兜底——尾包丢包或反向 ACK 全丢时只有它能把 inflight 救回来。
    public func PtoUs(): Int64 {
        var v = srttUs + rttVarUs * 4 + 25000
        if (v < 1000 + 25000) {
            v = 1000 + 25000
        }
        return v
    }

    public func ConfigureBrutal(rateBps: Int64): Unit {
        if (rateBps <= 0) {
            return
        }
        brutal = true
        // 窗口 = 1.5 * 带宽 * 50ms，允许在 50ms RTT 下跑满配置带宽。
        cwnd = rateBps / 1000 * 75
        if (cwnd < 32 * 1200) {
            cwnd = 32 * 1200
        }
        if (cwnd > maxCwnd) {
            cwnd = maxCwnd
        }
        ssthresh = cwnd
        pacingRateBps = rateBps
    }

    public func DisableBrutal(): Unit {
        brutal = false
        pacingRateBps = 0
        ssthresh = cwnd
    }

    public func OnAck(ackedBytes: Int64, rttSampleUs: Int64): Unit {
        if (rttSampleUs > 0 && rttSampleUs < 60000000) {
            latestRttUs = rttSampleUs
            if (!hasSample) {
                hasSample = true
                srttUs = rttSampleUs
                rttVarUs = rttSampleUs / 2
            } else {
                var dev = srttUs - rttSampleUs
                if (dev < 0) {
                    dev = -dev
                }
                rttVarUs = (rttVarUs * 3 + dev) / 4
                srttUs = (srttUs * 7 + rttSampleUs) / 8
            }
            if (rttSampleUs < minRttUs) {
                minRttUs = rttSampleUs
            }
        }
        if (brutal) {
            // Brutal 由应用给定速率，窗口只随 RTT 微调。
            let target = pacingRateBps / 1000 * (MinRttMs() + 20) * 3 / 2
            if (target > 32 * 1200 && target < maxCwnd) {
                cwnd = target
            }
            return
        }
        if (cwnd < ssthresh) {
            cwnd += ackedBytes
        } else {
            cwnd += 1200 * ackedBytes / cwnd
        }
        if (cwnd > maxCwnd) {
            cwnd = maxCwnd
        }
    }

    public func OnLoss(): Unit {
        lossEvents += 1
        if (!brutal) {
            ssthresh = cwnd * 7 / 10
            if (ssthresh < 2 * 1200) {
                ssthresh = 2 * 1200
            }
            cwnd = ssthresh
        } else {
            // Brutal 不因丢包收缩窗口（Hysteria2 语义），仅记录。
        }
    }

    public func CanSend(inflight: Int64, size: Int64): Bool {
        return inflight + size <= cwnd
    }
}
package mutsumi_core.component.ratelimit

// 限速读取器（批 150-E6）。
//
// 对照 utls/reality.go:137-166 的 rateLimitedConn / newRateLimitedConn：
//   - BytesPerSec == 0 直接返回原 conn（即不启用，上游默认就是这个）；
//   - burst < rate 时 burst = rate（桶容量取 burst）；
//   - 只有 Read 被包：先扣 After，After > 0 时**不**限速（哪怕本次读的字节比剩余额度多，
//     Go 的 if/else 也不会把零头分给桶），落到 else 才桶阻塞；Write 原样透传。

import mutsumi_base.common.io as io
import mutsumi_contract.constant

// LimitFallback（限速回退值类）已下沉到 mutsumi_contract.constant（#123 接缝边 2）：
// listener.config 只需要这个形状，不该为了它反向引本包的限速实现体。

public class RateLimitedReader <: io.Reader {
    private let inner: io.Reader
    /// 免限速额度（Go 的 After，int64）
    private var after: Int64
    private let bucket: Bucket

    public init(inner: io.Reader, after: Int64, bucket: Bucket) {
        this.inner = inner
        this.after = after
        this.bucket = bucket
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let (n, err) = inner.Read(buffer, offset, length)
        if (n != 0) {
            if (this.after > 0) {
                this.after = this.after - n
            } else {
                this.bucket.Wait(n)
            }
        }
        (n, err)
    }
}

/// 对照 newRateLimitedConn：不启用时返回原 reader，所以调用方总可以无条件包一层。
/// bucket 建不出来（rate 为 NaN/负/极大这类 Go 会 panic 的输入）时同样退化为原 reader。
public func newRateLimitedReader(r: io.Reader, limit: constant.LimitFallback): io.Reader {
    newRateLimitedReader(r, limit, RealClock())
}

/// 注入时钟版（批 150-E6 回归用它把逐 tick 行为钉成确定值）。
public func newRateLimitedReader(r: io.Reader, limit: constant.LimitFallback, clock: Clock): io.Reader {
    if (!limit.Enabled()) {
        return r
    }
    var burst = limit.BurstBytesPerSec
    if (burst < limit.BytesPerSec) {
        burst = limit.BytesPerSec
    }
    match (newBucketWithRate(Float64(limit.BytesPerSec), burst, clock)) {
        case None => r
        case Some(b) => RateLimitedReader(r, limit.AfterBytes, b)
    }
}

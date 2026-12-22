package mutsumi_core.ntp.ntp

// 对齐 mihomo ntp/ntp/service.go。
// 差异：
//   - 上游 ntp.Exchange 走 sing ntp + SingDialer/代理拨号链 → 此处 std.net
//     UdpSocket 直连手写 NTP 客户端（48 字节包：LI=0/VN=4/Mode=3，
//     offset = ((t2-t1)+(t3-t4))/2）；dialerProxy 非空 Warnln 不支持 [-]；
//   - setSystemTime（写系统时钟，需 root）[-]：WriteToSystem 时 Warnln 一次；
//   - time.Ticker + ctx → sleep 循环 + AtomicBool 取消标志；
//   - 上游 interval 参数为分钟数（executor 传 NTP config.Interval int）。

import std.collection.ArrayList
import std.convert.*
import std.net.{IPAddress, IPSocketAddress, UdpSocket}
import std.sync.{AtomicBool, Mutex}
import std.time.DateTime

import mutsumi_contract.constant
import mutsumi_log.log
import mutsumi_core.ntp

var globalSrv: Option<Service> = None
var globalMu = Mutex()

// Service NTP 定时同步服务。
public class Service {
    public let server: IPSocketAddress
    public let intervalMinutes: Int64
    public let syncSystemTime: Bool
    let stopped = AtomicBool(false)

    public init(server: IPSocketAddress, intervalMinutes: Int64, syncSystemTime: Bool) {
        this.server = server
        this.intervalMinutes = intervalMinutes
        this.syncSystemTime = syncSystemTime
    }

    // Start 启动服务（spawn 轮询线程）。
    public func Start(): Unit {
        log.Infoln("NTP service start, sync system time is ${syncSystemTime}")
        spawn {
            this.loopUpdate()
        }
    }

    // Stop 停止服务。
    public func Stop(): Unit {
        log.Infoln("NTP service stop")
        stopped.store(true)
    }

    // update 执行一次 NTP 同步（最多 3 次重试）。
    public func update(): Option<Exception> {
        var lastErr: Option<Exception> = None
        for (_ in 0..3) {
            if (stopped.load()) {
                return None
            }
            let (offsetMs, err) = exchange(server)
            if (err.isSome()) {
                lastErr = err
                continue
            }
            let o = offsetMs.getOrThrow()
            if (o > 0) {
                log.Infoln("System clock is ahead of NTP time by ${o}ms")
            } else if (o < 0) {
                log.Infoln("System clock is behind NTP time by ${-o}ms")
            }
            ntp.SetOffset(o)
            if (syncSystemTime) {
                log.Warnln("write NTP time to system clock is not supported")
            }
            return None
        }
        return lastErr
    }

    // loopUpdate 轮询主体（对齐上游 loopUpdate：defer SetOffset(0) 收尾）。
    private func loopUpdate(): Unit {
        while (!stopped.load()) {
            let err = update()
            if (err.isSome()) {
                log.Warnln("Sync time failed: ${err.getOrThrow().message}")
            }
            // ticker 等效：interval 分钟内 500ms 分片轮询取消标志
            var waited: Int64 = 0
            let totalMs = intervalMinutes * 60 * 1000
            while (waited < totalMs && !stopped.load()) {
                sleep(Duration.millisecond * 500)
                waited += 500
            }
        }
        ntp.SetOffset(0)
    }
}

// ReCreateNTPService 重建全局 NTP 服务（server 空或 interval<=0 关闭）。
public func ReCreateNTPService(server: String, intervalMinutes: Int64, dialerProxy: String,
    tunnel: constant.Tunnel, syncSystemTime: Bool): Unit {
    try {
        globalMu.lock()
        if (let Some(s) <- globalSrv) {
            s.Stop()
            globalSrv = None
        }
        if (server == "" || intervalMinutes <= 0) {
            return
        }
        if (dialerProxy != "") {
            log.Warnln("NTP dialer-proxy is not supported, using direct connection")
        }
        // 解析 host:port（上游 M.ParseSocksaddr）
        let (host, port) = splitHostPort(server)
        let addr = IPSocketAddress(IPAddress.parse(host), UInt16(port))
        globalSrv = Some(Service(addr, intervalMinutes, syncSystemTime))
        (globalSrv.getOrThrow()).Start()
    } finally {
        globalMu.unlock()
    }
}

// splitHostPort 拆 "host:port"（上游 net.JoinHostPort 的逆操作）。
private func splitHostPort(s: String): (String, Int64) {
    let idx = s.lastIndexOf(':')
    if (idx.isNone()) {
        return (s, 123)
    }
    let i = idx.getOrThrow()
    let host = s[0..i]
    if (host.startsWith("[") && host.endsWith("]")) {
        // [v6] 去括号
        return (host[1..host.size - 1], Int64.tryParse(s[i + 1..s.size]) ?? 123)
    }
    return (host, Int64.tryParse(s[i + 1..s.size]) ?? 123)
}

// exchange 单次 NTP 查询：48 字节请求（LI=0/VN=4/Mode=3）→ 48 字节响应 →
// offset = ((t2-t1)+(t3-t4))/2（毫秒）。
// 时间戳：响应 32..40 = Receive(t2)、40..48 = Transmit(t3)；t1 = 发送前、t4 = 收到后。
// 拨号模式对齐 dialer.cj dialUDP：本地按目标族绑定 0.0.0.0/::，sendTo/receiveFrom。
private func exchange(server: IPSocketAddress): (Option<Int64>, Option<Exception>) {
    var sock: Option<UdpSocket> = None
    try {
        // std.net 无公开 IPv4Address 类型判族：v6 字符串含 ':'（IPv4Address 未导出，探针实证）
        let isV4 = !server.address.toString().contains(":")
        let localIP = IPAddress.parse(if (isV4) { "0.0.0.0" } else { "::" })
        let s = UdpSocket(bindAt: IPSocketAddress(localIP, UInt16(0)))
        sock = Some(s)
        s.receiveTimeout = Some(Duration.second * 5)
        s.bind()
        let t1 = DateTime.now().toUnixTimeStamp().toMilliseconds()
        let req = Array<UInt8>(48, repeat: 0)
        req[0] = 0x1B // LI=0, VN=4, Mode=3
        s.sendTo(server, req)
        let buf = Array<UInt8>(48, repeat: 0)
        let (_, got) = s.receiveFrom(buf)
        let t4 = DateTime.now().toUnixTimeStamp().toMilliseconds()
        s.close()
        sock = None
        if (got < 48) {
            return (None, Some(Exception("short NTP response: ${got} bytes")))
        }
        let t2 = ntpSecondsToUnixMs(buf, 32)
        let t3 = ntpSecondsToUnixMs(buf, 40)
        // t2/t3 为 0 表示服务器未填充（Kiss-o'-Death 等），视为失败
        if (t2 == 0 && t3 == 0) {
            return (None, Some(Exception("empty NTP timestamps")))
        }
        let offset = ((t2 - t1) + (t3 - t4)) / 2
        return (Some(offset), None)
    } catch (e: Exception) {
        if (let Some(s) <- sock) {
            try {
                s.close()
            } catch (_: Exception) {
            }
        }
        return (None, Some(e))
    }
}

// ntpSecondsToUnixMs 从 48 字节响应中解析 8 字节 NTP 时间戳（32b 秒 + 32b 小数，
// 1900 纪元）为 Unix 毫秒。
private func ntpSecondsToUnixMs(buf: Array<UInt8>, off: Int64): Int64 {
    let seconds = (Int64(buf[off]) << 24) | (Int64(buf[off + 1]) << 16) |
        (Int64(buf[off + 2]) << 8) | Int64(buf[off + 3])
    let frac = (Int64(buf[off + 4]) << 24) | (Int64(buf[off + 5]) << 16) |
        (Int64(buf[off + 6]) << 8) | Int64(buf[off + 7])
    if (seconds == 0) {
        return 0
    }
    // NTP 1900 纪元 → Unix 1970：差 2208988800 秒
    let unixSec = seconds - 2208988800
    let fracMs = frac * 1000 / 4294967296
    return unixSec * 1000 + fracMs
}

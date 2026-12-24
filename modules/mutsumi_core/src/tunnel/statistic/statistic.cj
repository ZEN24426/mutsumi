package mutsumi_core.tunnel.statistic

// 对齐 mihomo tunnel/statistic（manager.go + tracker.go）。
// 差异：
//   - Go 的包级 init（DefaultManager + go handle()）改为顶层 let 初始化 +
//     spawn 后台 ticker（Cangjie 顶层初始化器支持表达式求值）；
//   - os.Getpid 由调用方/宿主注入或以 /proc/self 探测——std 无 getpid，
//     Memory() 首次调用时延迟扫描 /proc/self/stat（即本进程，Linux 下
//     /proc/self 恒指向当前进程，无需 pid）；
//   - TrackerInfo 的原子字段直接暴露 AtomicInt64。

import std.collection.ArrayList
import std.fs
import std.sync.AtomicInt64
import std.time.DateTime

import mutsumi_base.common.atomic
import mutsumi_base.common.buf
import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_base.common.pool.RawSlab
import mutsumi_base.common.utils
import mutsumi_base.common.xsync
import mutsumi_core.component.memory
import mutsumi_contract.constant

// Tracker：连接追踪器（TCP/UDP 通用）。
public interface Tracker {
    func ID(): String
    func Info(): TrackerInfo
}

// TrackerInfo：单连接统计信息。
public class TrackerInfo {
    public let UUID: utils.UUID
    public let Metadata: constant.Metadata
    public let UploadTotal: AtomicInt64
    public let DownloadTotal: AtomicInt64
    public let Start: DateTime
    public var Chain: constant.Chain
    public var ProviderChain: constant.Chain
    public var Rule: String
    public var RulePayload: String

    public init(uuid: utils.UUID, metadata: constant.Metadata, uploadTotal: Int64, downloadTotal: Int64,
        start: DateTime, chain: constant.Chain, providerChain: constant.Chain) {
        this.UUID = uuid
        this.Metadata = metadata
        this.UploadTotal = atomic.NewInt64(uploadTotal)
        this.DownloadTotal = atomic.NewInt64(downloadTotal)
        this.Start = start
        this.Chain = chain
        this.ProviderChain = providerChain
        this.Rule = ""
        this.RulePayload = ""
    }
}

// Snapshot：全局统计快照。
public class Snapshot {
    public let DownloadTotal: Int64
    public let UploadTotal: Int64
    public let Connections: Array<TrackerInfo>
    public let Memory: UInt64

    public init(downloadTotal: Int64, uploadTotal: Int64, connections: Array<TrackerInfo>, mem: UInt64) {
        this.DownloadTotal = downloadTotal
        this.UploadTotal = uploadTotal
        this.Connections = connections
        this.Memory = mem
    }
}

public class Manager {
    let connections = xsync.New<String, Tracker>()
    let uploadTemp: AtomicInt64 = atomic.NewInt64(0)
    let downloadTemp: AtomicInt64 = atomic.NewInt64(0)
    let uploadBlip: AtomicInt64 = atomic.NewInt64(0)
    let downloadBlip: AtomicInt64 = atomic.NewInt64(0)
    let uploadTotal: AtomicInt64 = atomic.NewInt64(0)
    let downloadTotal: AtomicInt64 = atomic.NewInt64(0)
    var mem: UInt64 = 0

    public init() {
    }

    public func Join(c: Tracker): Unit {
        connections.Store(c.ID(), c)
    }

    public func Leave(c: Tracker): Unit {
        connections.Delete(c.ID())
    }

    public func Get(id: String): Option<Tracker> {
        return connections.Load(id)
    }

    public func Range(f: (Tracker) -> Bool): Unit {
        connections.Range({ _: String, value: Tracker => f(value) })
    }

    public func PushUploaded(size: Int64): Unit {
        uploadTemp.fetchAdd(size)
        uploadTotal.fetchAdd(size)
    }

    public func PushDownloaded(size: Int64): Unit {
        downloadTemp.fetchAdd(size)
        downloadTotal.fetchAdd(size)
    }

    public func Now(): (Int64, Int64) {
        return (uploadBlip.load(), downloadBlip.load())
    }

    public func Total(): (Int64, Int64) {
        return (uploadTotal.load(), downloadTotal.load())
    }

    public func Memory(): UInt64 {
        updateMemory()
        return mem
    }

    public func MakeSnapshot(): Snapshot {
        let list = ArrayList<TrackerInfo>()
        Range({ c: Tracker =>
            list.add(c.Info())
            true
        })
        return Snapshot(downloadTotal.load(), uploadTotal.load(), list.toArray(), mem)
    }

    public func ResetStatistic(): Unit {
        uploadTemp.store(0)
        uploadBlip.store(0)
        uploadTotal.store(0)
        downloadTemp.store(0)
        downloadBlip.store(0)
        downloadTotal.store(0)
    }

    func updateMemory(): Unit {
        // /proc/self/stat 即本进程（std 无 getpid）
        match (getSelfMemoryInfo()) {
            case Some(stat) =>
                mem = stat.RSS
            case None =>
                ()
        }
    }

    func handle(): Unit {
        while (true) {
            sleep(Duration.second)
            uploadBlip.store(uploadTemp.swap(0))
            downloadBlip.store(downloadTemp.swap(0))
        }
    }
}

// getSelfMemoryInfo：读 /proc/self/statm（std 无 getpid，
// Linux /proc/self 恒指向当前进程）。
func getSelfMemoryInfo(): Option<memory.MemoryInfoStat> {
    let bytes: Array<Byte>
    try {
        bytes = fs.File.readFrom("/proc/self/statm")
    } catch (e: Exception) {
        return None
    }
    let fields = String.fromUtf8(bytes).split(" ")
    if (fields.size < 2) {
        return None
    }
    var vms: UInt64 = 0
    var rss: UInt64 = 0
    for (i in 0..2) {
        var v: UInt64 = 0
        var ok = true
        for (c in fields[i].toArray()) {
            if (c < 48 || c > 57) {
                ok = false
                break
            }
            v = v * 10 + UInt64(c - 48)
        }
        if (!ok) {
            return None
        }
        if (i == 0) {
            vms = v
        } else {
            rss = v
        }
    }
    return Some(memory.MemoryInfoStat(rss * 4096, vms * 4096))
}

// TrafficAcc：连接内累加、到阈值再推全局。
// 原来每块数据都要做 2 次全局原子 RMW（manager 的 temp+total）加 1 次连接原子 RMW，
// 高并发下这几条缓存行在所有连接之间来回弹；改为连接本地累加、每 64KB 推一次。
// 尾数必须由 Close 补齐，否则短连接的小流量会整体丢失。
class TrafficAcc {
    static let Threshold: Int64 = 64 * 1024

    let manager: Manager
    let info: TrackerInfo
    let pushToManager: Bool
    let up: AtomicInt64 = atomic.NewInt64(0)
    let down: AtomicInt64 = atomic.NewInt64(0)

    init(manager: Manager, info: TrackerInfo, pushToManager: Bool) {
        this.manager = manager
        this.info = info
        this.pushToManager = pushToManager
    }

    func addUp(n: Int64): Unit {
        if (n <= 0) {
            return
        }
        if (up.fetchAdd(n) + n >= TrafficAcc.Threshold) {
            flushUp()
        }
    }

    func addDown(n: Int64): Unit {
        if (n <= 0) {
            return
        }
        if (down.fetchAdd(n) + n >= TrafficAcc.Threshold) {
            flushDown()
        }
    }

    func flushUp(): Unit {
        let take = up.swap(0)
        if (take > 0) {
            if (pushToManager) {
                manager.PushUploaded(take)
            }
            info.UploadTotal.fetchAdd(take)
        }
    }

    func flushDown(): Unit {
        let take = down.swap(0)
        if (take > 0) {
            if (pushToManager) {
                manager.PushDownloaded(take)
            }
            info.DownloadTotal.fetchAdd(take)
        }
    }

    func flush(): Unit {
        flushUp()
        flushDown()
    }
}

// ---- TCP tracker ----

public class TCPTracker <: Tracker & constant.Conn & net.SlabConn & net.WriteCloser {
    let conn: constant.Conn
    let info: TrackerInfo
    let manager: Manager
    let acc: TrafficAcc
    // 内层整链都堆外合格才走快路径；记账仍在本层，绝不因提速丢掉流量统计。
    let slabInner: Option<net.SlabConn>

    init(conn: constant.Conn, manager: Manager, info: TrackerInfo, pushToManager: Bool) {
        this.conn = conn
        this.manager = manager
        this.info = info
        this.acc = TrafficAcc(manager, info, pushToManager)
        this.slabInner = net.SlabChain(conn)
    }

    // 半关闭透传：Relay 每个方向结束时只关写半边，不透传就会退化成整条 Close，
    // 把对向仍在跑的字节流一起掐断（实测 256 并发下载因此挂死）。
    public func CloseWrite(): Unit {
        match (conn as net.WriteCloser) {
            case Some(w) =>
                w.CloseWrite()
            case None =>
                Close()
        }
    }

    public func PendingSlab(slab: RawSlab): (Int64, Option<Exception>) {
        match (slabInner) {
            case Some(x) =>
                let (n, err) = x.PendingSlab(slab)
                if (n > 0) {
                    acc.addDown(n)
                }
                return (n, err)
            case None =>
                return (0, None)
        }
    }

    // splice 整段绕过 ReadSlab/WriteSlab，字节数必须在这里补记，否则流量统计与
    // traffic 规则（quota / 明细）会因为看不见零拷贝流量而失准。
    public func OnSpliced(n: Int64, asRead: Bool): Unit {
        if (n <= 0) {
            return
        }
        if (asRead) {
            acc.addDown(n)
        } else {
            acc.addUp(n)
        }
    }

    public func NativePeer(): Option<net.NativeTcpConn> {
        match (slabInner) {
            case Some(s) =>
                return s.NativePeer()
            case None =>
                return None
        }
    }

    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        match (slabInner) {
            case Some(s) =>
                let (n, err) = s.ReadSlab(slab)
                acc.addDown(n)
                return (n, err)
            case None =>
                return (0, Some(Exception("tcp tracker: inner is not slab-capable")))
        }
    }

    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        match (slabInner) {
            case Some(s) =>
                let err = s.WriteSlab(slab, length)
                if (err.isNone()) {
                    acc.addUp(length)
                }
                return err
            case None =>
                return Some(Exception("tcp tracker: inner is not slab-capable"))
        }
    }

    public func ID(): String {
        return info.UUID.toString()
    }

    public func Info(): TrackerInfo {
        return info
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let (n, err) = conn.Read(b, offset, length)
        acc.addDown(n)
        return (n, err)
    }

    public func ReadBuffer(buffer: buf.Buffer): Option<Exception> {
        let err = conn.ReadBuffer(buffer)
        acc.addDown(Int64(buffer.Len()))
        return err
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let (n, err) = conn.Write(b, offset, length)
        acc.addUp(n)
        return (n, err)
    }

    public func WriteBuffer(buffer: buf.Buffer): Option<Exception> {
        let upload = Int64(buffer.Len())
        let err = conn.WriteBuffer(buffer)
        acc.addUp(upload)
        return err
    }

    public func Close(): Unit {
        acc.flush()
        manager.Leave(this)
        conn.Close()
    }

    public func Upstream(): Any {
        return conn
    }

    public func ReaderReplaceable(): Bool {
        return conn.ReaderReplaceable()
    }

    public func WriterReplaceable(): Bool {
        return conn.WriterReplaceable()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }

    public func Chains(): constant.Chain {
        return info.Chain
    }

    public func ProviderChains(): constant.Chain {
        return info.ProviderChain
    }

    public func AppendToChains(adapter: constant.ProxyAdapter): Unit {
        conn.AppendToChains(adapter)
    }

    public func RemoteDestination(): String {
        return conn.RemoteDestination()
    }
}

public func NewTCPTracker(conn: constant.Conn, manager: Manager, metadata: constant.Metadata,
    rule: Option<constant.Rule>, uploadTotal: Int64, downloadTotal: Int64, pushToManager: Bool): TCPTracker {
    metadata.RemoteDst = conn.RemoteDestination()

    let info = TrackerInfo(utils.NewUUIDV4(), metadata, uploadTotal, downloadTotal,
        DateTime.now(), conn.Chains(), conn.ProviderChains())

    if (pushToManager) {
        if (uploadTotal > 0) {
            manager.PushUploaded(uploadTotal)
        }
        if (downloadTotal > 0) {
            manager.PushDownloaded(downloadTotal)
        }
    }

    if (rule.isSome()) {
        info.Rule = rule.getOrThrow().RuleType().toString()
        info.RulePayload = rule.getOrThrow().Payload()
    }

    let t = TCPTracker(conn, manager, info, pushToManager)
    manager.Join(t)
    return t
}

// ---- UDP tracker ----

public class UDPTracker <: Tracker & constant.PacketConn {
    let conn: constant.PacketConn
    let info: TrackerInfo
    let manager: Manager
    let acc: TrafficAcc

    init(conn: constant.PacketConn, manager: Manager, info: TrackerInfo, pushToManager: Bool) {
        this.conn = conn
        this.manager = manager
        this.info = info
        this.acc = TrafficAcc(manager, info, pushToManager)
    }

    public func ID(): String {
        return info.UUID.toString()
    }

    public func Info(): TrackerInfo {
        return info
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        let (n, addr, err) = conn.ReadFrom(buffer, offset, length)
        acc.addDown(n)
        return (n, addr, err)
    }

    public func WaitReadFrom(): net.WaitReadFromResult {
        let r = conn.WaitReadFrom()
        acc.addDown(Int64(r.Data.size))
        return r
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        let (n, err) = conn.WriteTo(buffer, offset, length, addr)
        acc.addUp(n)
        return (n, err)
    }

    public func Close(): Unit {
        acc.flush()
        manager.Leave(this)
        conn.Close()
    }

    public func Upstream(): Any {
        return conn
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }

    public func Chains(): constant.Chain {
        return info.Chain
    }

    public func ProviderChains(): constant.Chain {
        return info.ProviderChain
    }

    public func AppendToChains(adapter: constant.ProxyAdapter): Unit {
        conn.AppendToChains(adapter)
    }

    public func RemoteDestination(): String {
        return conn.RemoteDestination()
    }

    public func ResolveUDP(ctx: context.Context, metadata: constant.Metadata): Unit {
        conn.ResolveUDP(ctx, metadata)
    }
}

public func NewUDPTracker(conn: constant.PacketConn, manager: Manager, metadata: constant.Metadata,
    rule: Option<constant.Rule>, uploadTotal: Int64, downloadTotal: Int64, pushToManager: Bool): UDPTracker {
    metadata.RemoteDst = conn.RemoteDestination()

    let info = TrackerInfo(utils.NewUUIDV4(), metadata, uploadTotal, downloadTotal,
        DateTime.now(), conn.Chains(), conn.ProviderChains())

    if (pushToManager) {
        if (uploadTotal > 0) {
            manager.PushUploaded(uploadTotal)
        }
        if (downloadTotal > 0) {
            manager.PushDownloaded(downloadTotal)
        }
    }

    if (rule.isSome()) {
        info.Rule = rule.getOrThrow().RuleType().toString()
        info.RulePayload = rule.getOrThrow().Payload()
    }

    let ut = UDPTracker(conn, manager, info, pushToManager)
    manager.Join(ut)
    return ut
}

// DefaultManager：全局统计管理器（顶层初始化 + 后台 ticker）。
public let DefaultManager = Manager()

// 启动 1s ticker（对齐 Go init 中 go handle()）。
let _ = spawn {
    DefaultManager.handle()
}

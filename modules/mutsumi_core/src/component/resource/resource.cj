package mutsumi_core.component.resource

// 对齐 mihomo component/resource/{vehicle,fetcher}.go：
// FileVehicle（本地文件）、HTTPVehicle（fail-fast：std 无 HTTP 客户端，Read 抛明确异常）、
// Fetcher<V>（Initial 本地→bundle→remote 回退、hash 去重、backoff、interval 拉取循环）。
// 差异记录：
//  1. HTTPVehicle.Read 抛 UnsupportedException（HTTP 组件后置，届时替换实现）；
//  2. fswatch 不可用：File 车辆不自动热重载（Go 为 inotify 即时重载），仅 Initial/Update 读取；
//  3. os.Chtimes 不可用：hash 相同路径跳过 touch；
//  4. bundle（7z）未移植：BundleFile 恒为 None，解析层不传 bundle。
// Vehicle.Read/Write 为异常契约（对齐 MiaoMeng constant/provider 接口定义）。
// Fetcher.Initial/Update 返回 Option<V>：None 表示 hash 未变（same），Some(v) 为新内容；失败抛异常。

import std.collection.HashMap
import std.fs
import std.sync.{AtomicInt64, Mutex}
import std.time.DateTime

import mutsumi_base.common.context.{Context, Background, WithCancel, CancelContext}
import mutsumi_base.common.utils.{HashType, MakeHash}
import mutsumi_core.component.profile.cachefile
import mutsumi_core.component.slowdown.Backoff
import mutsumi_contract.constant.provider as P
import mutsumi_log.log.{Infoln, Warnln, Debugln, Errorln}

// DefaultHttpTimeout 对齐上游常量（HTTP 车辆启用后使用）。
public let DefaultHttpTimeout: Duration = Duration.second * 20

// BundleFile：读 bundle 内文件全部字节的闭包（异常抛出）。七zip 未移植，调用方传 None。
public type BundleFile = () -> Array<Byte>

// Parser 将字节解析为目标类型（异常抛出）。
public type Parser<V> = (Array<Byte>) -> V

private var etagEnabled: Bool = false

public func ETag(): Bool {
    return etagEnabled
}

public func SetETag(b: Bool): Unit {
    etagEnabled = b
}

// safeWrite：父目录不存在则递归创建（0755），整文件写回（0666）。
private func safeWrite(path: String, buf: Array<Byte>): Unit {
    let dir = parentDir(path)
    if (dir != "" && !fs.exists(dir)) {
        fs.Directory.create(dir, recursive: true)
    }
    fs.File.writeTo(path, buf)
}

private func parentDir(path: String): String {
    let idx = path.lastIndexOf("/")
    if (let Some(i) <- idx) {
        if (i <= 0) {
            return ""
        }
        return path[0..i]
    }
    return ""
}

// === FileVehicle ===

public class FileVehicle <: P.Vehicle {
    private let pathV: String

    public init(path: String) {
        this.pathV = path
    }

    public func Type(): P.VehicleType {
        return P.VehicleType.File
    }

    public func Path(): String {
        return pathV
    }

    public func Url(): String {
        return "file://" + pathV
    }

    public func Read(_: Context, _: HashType): (Array<Byte>, HashType) {
        let buf = fs.File.readFrom(pathV)
        return (buf, MakeHash(buf))
    }

    public func Proxy(): String {
        return ""
    }

    public func Write(buf: Array<Byte>): Unit {
        safeWrite(pathV, buf)
    }
}

// === HTTPVehicle（fail-fast 占位） ===

public class HTTPVehicle <: P.Vehicle {
    private let urlV: String
    private let pathV: String
    private let proxyV: String
    private let headerV: HashMap<String, String> // MiaoMeng 简化：单值头
    private let timeoutV: Duration
    private let sizeLimitV: Int64

    public init(url: String, path: String, proxy: String, header: HashMap<String, String>, timeout: Duration, sizeLimit: Int64) {
        this.urlV = url
        this.pathV = path
        this.proxyV = proxy
        this.headerV = header
        this.timeoutV = timeout
        this.sizeLimitV = sizeLimit
    }

    public func Url(): String {
        return urlV
    }

    public func Type(): P.VehicleType {
        return P.VehicleType.HTTP
    }

    public func Path(): String {
        return pathV
    }

    public func Proxy(): String {
        return proxyV
    }

    public func Write(buf: Array<Byte>): Unit {
        safeWrite(pathV, buf)
    }

    public func Read(_: Context, oldHash: HashType): (Array<Byte>, HashType) {
        let etagOn = ETag()
        let reqHeader = HashMap<String, String>()
        for (k in headerV.keys()) {
            reqHeader.add(k, headerV.get(k).getOrThrow())
        }
        var setInm = false
        if (etagOn && oldHash.IsValid()) {
            match (cachefile.Cache().GetETagWithHash(urlV)) {
                case Some(e) =>
                    if (e.Hash.Equal(oldHash) && e.ETag != "") {
                        reqHeader.add("If-None-Match", e.ETag)
                        setInm = true
                    }
                case None =>
                    ()
            }
        }
        let resp = httpGet(urlV, reqHeader, timeoutV, sizeLimitV, proxyV, allowNotModified: etagOn)
        if (etagOn && setInm && resp.StatusCode == 304) {
            return (Array<Byte>(0, repeat: 0), oldHash)
        }
        let hash = MakeHash(resp.Body)
        if (etagOn) {
            match (resp.Headers.get("etag")) {
                case Some(t) =>
                    cachefile.Cache().SetETagWithHash(urlV, hash, t)
                case None =>
                    cachefile.Cache().SetETagWithHash(urlV, hash, "")
            }
        }
        return (resp.Body, hash)
    }
}

// === Fetcher ===

public class Fetcher<V> {
    private let ctx: CancelContext
    private let ctxCancel: () -> Unit
    private let nameV: String
    private let vehicleV: P.Vehicle
    private let bundleFileV: Option<BundleFile>
    private var updatedAtV: DateTime = DateTime.now()
    private var hashV: HashType = MakeHash(Array<Byte>(0, repeat: 0))
    private let parserV: Parser<V>
    private let intervalV: Duration
    private let onUpdateV: Option<(V) -> Unit>
    private let loadBufMutex: Mutex = Mutex()
    private var backoffV: Backoff
    private let loopStartedFlag = AtomicInt64(0)
    private let stoppedFlag = AtomicInt64(0)

    public init(name: String, interval: Duration, vehicle: P.Vehicle, bundleFile: Option<BundleFile>,
        parser: Parser<V>, onUpdate: (V) -> Unit) {
        let (cctx, cancel) = WithCancel(Background())
        this.ctx = cctx
        this.ctxCancel = cancel
        this.nameV = name
        this.vehicleV = vehicle
        this.bundleFileV = bundleFile
        this.parserV = parser
        this.onUpdateV = Some(onUpdate)
        this.intervalV = interval
        var minBackoff = Duration.second * 10
        if (interval < minBackoff) {
            minBackoff = interval
        }
        this.backoffV = Backoff(2.0, false, minBackoff, interval)
    }

    public func Name(): String {
        return nameV
    }

    public func Vehicle(): P.Vehicle {
        return vehicleV
    }

    public func VehicleType(): P.VehicleType {
        return vehicleV.Type()
    }

    public func UpdatedAt(): DateTime {
        return updatedAtV
    }

    // Initial 本地文件 → bundle → remote 依次回退。
    // None 表示内容未变（hash 命中）；Some(v) 为解析产物；全部失败抛最后一个错误。
    public func Initial(): Option<V> {
        // 本地文件存在优先
        if (fs.exists(vehicleV.Path())) {
            let buf = fs.File.readFrom(vehicleV.Path())
            let modTime = fileModTime(vehicleV.Path())
            let r = loadBuf(buf, MakeHash(buf), false)
            updatedAtV = modTime
            if (r.isSome()) {
                startPullLoop(false)
                return r
            }
        }

        // bundle 回退
        if (let Some(bf) <- bundleFileV) {
            try {
                let buf = bf()
                let r = loadBuf(buf, MakeHash(buf), true)
                updatedAtV = DateTime.now()
                if (r.isSome()) {
                    Infoln("[Provider] ${nameV} extract successful from bundle file")
                    startPullLoop(false)
                    return r
                }
            } catch (e: Exception) {
                Warnln("[Provider] ${nameV} read bundle file error: ${e.message}")
            }
        }

        // remote 回退
        let contents = Update()

        startPullLoop(false)

        if (contents[0].isSome()) {
            return contents[0]
        }
        if (contents[1]) { // same：本地与远端 hash 一致但本地解析失败，视为异常
            throw IllegalStateException("fetcher ${nameV}: content unchanged but unparsed")
        }
        throw IllegalStateException("fetcher ${nameV}: initial failed")
    }

    // Update 从 vehicle 读取并解析。(None, true) 表示内容未变；失败抛异常。
    public func Update(): (Option<V>, Bool) {
        var read: Option<(Array<Byte>, HashType)> = None
        try {
            read = Some(vehicleV.Read(ctx, hashV))
        } catch (e: Exception) {
            backoffV.AddAttempt()
            throw e
        }
        let (buf, hash) = read.getOrThrow()
        let r = loadBuf(buf, hash, vehicleV.Type() != P.VehicleType.File)
        return (r, r.isNone())
    }

    // SideUpdate 外部投喂内容（远程推送场景）。
    public func SideUpdate(buf: Array<Byte>): (Option<V>, Bool) {
        return (loadBuf(buf, MakeHash(buf), true), false)
    }

    public func Close(): Unit {
        ctxCancel()
    }

    // AwaitStopped 等待拉取纤程真正退出；未启动循环视为已停。
    public func AwaitStopped(): Bool {
        if (loopStartedFlag.load() == 0) {
            return true
        }
        var waited: Int64 = 0
        while (stoppedFlag.load() == 0) {
            if (waited >= 3000) {
                return false
            }
            sleep(Duration.millisecond * 5)
            waited += 5
        }
        return true
    }

    // Closed：只读探针，供 Provider.Closed() 转发（任务 #114）。语义同 HealthCheck.closed——
    // true 表示 pullLoop 已被请求终止（它在下一轮 ctx.Done() 检查时退出），不等于"纤程已回收"。
    public func Closed(): Bool {
        return ctx.Done()
    }

    // loadBuf 解析并按需回写（互斥）；None 表示 hash 未变（same）；失败抛异常。
    private func loadBuf(buf: Array<Byte>, hash: HashType, updateFile: Bool): Option<V> {
        loadBufMutex.lock()
        if (hashV.Equal(hash)) {
            // os.Chtimes 不可用：跳过 touch
            updatedAtV = DateTime.now()
            backoffV.Reset()
            loadBufMutex.unlock()
            return None
        }
        var contents: Option<V> = None
        try {
            contents = Some(parserV(buf))
        } catch (e: Exception) {
            backoffV.AddAttempt()
            loadBufMutex.unlock()
            throw e
        }
        let v = contents.getOrThrow()
        backoffV.Reset()
        if (updateFile) {
            try {
                vehicleV.Write(buf)
            } catch (e: Exception) {
                loadBufMutex.unlock()
                throw e
            }
        }
        updatedAtV = DateTime.now()
        hashV = hash
        loadBufMutex.unlock()
        if (let Some(cb) <- onUpdateV) {
            cb(v)
        }
        return Some(v)
    }

    // startPullLoop：File 车辆无 fswatch（不自动热重载，Debugln 注明）；
    // 其他车辆 interval>0 时启动拉取循环。
    private func startPullLoop(forceUpdate: Bool): Unit {
        if (vehicleV.Type() == P.VehicleType.File) {
            Debugln("[Provider] ${nameV}: file vehicle auto-reload disabled (fswatch unavailable)")
            return
        }
        if (intervalV > Duration.Zero && !ctx.Done()) {
            let fetcher = this
            loopStartedFlag.store(1)
            spawn {
                fetcher.pullLoop(forceUpdate)
            }
        }
    }

    private func sleepInterruptible(d: Duration): Unit {
        var rem = d
        let step = Duration.millisecond * 50
        while (rem > Duration.Zero && !ctx.Done()) {
            let cur = if (rem > step) {
                step
            } else {
                rem
            }
            sleep(cur)
            rem = rem - cur
        }
    }

    private func pullLoop(forceUpdate: Bool): Unit {
        try {
            if (forceUpdate) {
                Warnln("[Provider] ${nameV} not updated for a long time, force refresh")
                updateWithLog()
            }
            while (!ctx.Done()) {
                var iv = intervalV
                let attempt = backoffV.Attempt()
                if (attempt > 0.0) {
                    let d = backoffV.forAttempt(attempt)
                    if (d < iv) {
                        iv = d
                    }
                }
                if (iv < Duration.millisecond * 100) {
                    iv = Duration.millisecond * 100
                }
                sleepInterruptible(iv)
                if (ctx.Done()) {
                    return
                }
                updateWithLog()
            }
        } finally {
            stoppedFlag.store(1)
        }
    }

    private func updateWithLog(): Unit {
        var same = false
        try {
            let r = Update()
            same = r[1]
        } catch (e: Exception) {
            Errorln("[Provider] ${nameV} pull error: ${e.message}")
            return
        }
        if (same) {
            Debugln("[Provider] ${nameV}'s content doesn't change")
            return
        }
        Infoln("[Provider] ${nameV}'s content update")
    }
}

private func fileModTime(path: String): DateTime {
    try {
        let f = fs.File(path, fs.OpenMode.Read)
        let mt = f.info.lastModificationTime
        f.close()
        return mt
    } catch (e: Exception) {
        return DateTime.now()
    }
}

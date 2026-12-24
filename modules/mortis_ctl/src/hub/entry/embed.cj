package mortis_ctl.hub.entry

// 嵌入式非阻塞生命周期入口（gaps B-1..B-8 的内核侧收口）。
//
// 与 CLI 模板（ArmSignals + Main(argv)）的关系：本类**全程不触碰**
// entry.ArmSignals / SignalPump（B-2：信号机是进程级独占，与 OHOS 运行时
// 不可共存），也不进任何常驻阻塞循环（B-1）；CLI 路径逐行为不变。
//
// 三条硬约束的落点（gaps §2.3）：
//   ① route.SetEmbedMode(true) 在构造的第一件事——宿主独占控制面写侧；
//   ② 不 ArmSignals；
//   ③ Stop 返回"收尾清单逐项执行 + 可证项已证"的收据：TUN 用
//      listener.StopTunAndWait 证明读纤程退出，控制器监听用
//      route.CloseServers 显式摘除（B-6：executor.Shutdown 不覆盖这些）。
//      不可证项（statistic ticker B-4、包初始化副作用）如实记入日志，
//      不宣称"已停干净"。
//
// B-3 口径：内核全局状态散在包顶层 var，Stop→Start 一律按**冷启**对待，
// Start 在 Stopped 态会打告警，由宿主自行核验装配结果。
//
// P1 平台隔离缝（同批落地，OHOS 侧按需装配前调用）：
//   executor.SetNetfilterAllowed(false) / executor.SetNetCmdRunner(...)
//   listener.SetTunAutoSetup(false)     / listener.SetTunCmdRunner(...)

import std.collection.ArrayList
import std.sync.Mutex

import mutsumi_inbound.listener
import mortis_ctl.config
import mortis_ctl.hub
import mortis_ctl.hub.executor
import mortis_ctl.hub.route
import mutsumi_log.log

public enum EmbedState {
    | Idle
    | Starting
    | Running
    | Failed
    | Stopping
    | Stopped
}

// B-3：同进程只允许一个内核实例/控制器，构造第二次直接 throw。
var embedControllerTaken = false
let embedControllerTakenMux = Mutex()

// EmbedController 嵌入式启停控制器：Start/Reload 提交装配任务立即返回，
// Stop 执行可核验的收尾清单。所有公开方法可并发调用（内部互斥）。
public class EmbedController {
    private let mux = Mutex()
    // 内部用字符串记账（Cangjie 简单枚举不支持 ==/插值），对外以 EmbedState 呈现。
    private var state: String = "idle"
    private var busy = false
    private var stopPending = false
    private var lastError: Option<String> = None

    public init() {
        embedControllerTakenMux.lock()
        if (embedControllerTaken) {
            embedControllerTakenMux.unlock()
            throw Exception("embed: only one EmbedController is allowed per process (B-3: kernel globals are not resettable)")
        }
        embedControllerTaken = true
        embedControllerTakenMux.unlock()
        // 约束①：宿主独占控制面（关 PUT/PATCH /configs、restart、rules 改写、upgrade）
        route.SetEmbedMode(true)
        // 约束 B-5：内核绝不允许以 iptables 失败为由杀死宿主
        executor.SetIptablesFatal(false)
    }

    /// State 当前生命周期状态。
    public func State(): EmbedState {
        this.mux.lock()
        let e = match (this.state) {
            case "starting" => Starting
            case "running" => Running
            case "failed" => Failed
            case "stopping" => Stopping
            case "stopped" => Stopped
            case _ => Idle
        }
        this.mux.unlock()
        return e
    }

    /// Busy 是否有装配/重载任务在跑。
    public func Busy(): Bool {
        this.mux.lock()
        let b = this.busy
        this.mux.unlock()
        return b
    }

    /// LastError 最近一次失败原因（Start 失败 / Reload 失败 / Stop 未证项）。
    public func LastError(): Option<String> {
        this.mux.lock()
        let e = this.lastError
        this.mux.unlock()
        return e
    }

    /// Start 提交初始装配，立即返回（不阻塞调用线程，不触碰信号）。
    /// 完成与否经 WaitReady()/State()/LastError() 观测——对应 gaps B-8
    /// "Start=提交装配+轮询就绪，不承诺同步完成"。
    public func Start(configBytes!: Array<Byte> = Array<Byte>(0, repeat: 0),
        options!: Array<(config.Config) -> Unit> = Array<(config.Config) -> Unit>()): Option<Exception> {
        this.mux.lock()
        let allowed = (this.state == "idle" || this.state == "stopped") && !this.stopPending
        if (!allowed || this.busy) {
            let s = this.state
            let b = this.busy
            this.mux.unlock()
            if (b) {
                return Some(Exception("embed: another operation is in flight"))
            }
            return Some(Exception("embed: Start not allowed in state ${s}"))
        }
        if (this.state == "stopped") {
            log.Warnln("embed: Start after Stop is handled as a cold start; kernel globals are not reset by the kernel (B-3)")
        }
        this.state = "starting"
        this.busy = true
        this.stopPending = false
        this.lastError = None
        this.mux.unlock()
        let bytes = configBytes
        let opts = options
        spawn {
            let err = hub.Parse(bytes, options: opts)
            this.mux.lock()
            this.busy = false
            match (err) {
                case Some(e) =>
                    this.lastError = Some(e.message)
                    this.state = "failed"
                case None =>
                    this.state = "running"
            }
            this.mux.unlock()
        }
        return None
    }

    /// Reload 提交一次配置重载（hub.Parse 全链，等价 REST PUT /configs 的信号无关版）。
    /// 失败不改写运行态：状态保持 Running，原因记入 LastError。
    public func Reload(configBytes: Array<Byte>): Option<Exception> {
        this.mux.lock()
        if (this.state != "running" || this.busy || this.stopPending) {
            let s = this.state
            let b = this.busy
            let sp = this.stopPending
            this.mux.unlock()
            if (sp) {
                return Some(Exception("embed: Stop is in progress"))
            }
            if (b) {
                return Some(Exception("embed: another operation is in flight"))
            }
            return Some(Exception("embed: Reload requires state Running (current: ${s})"))
        }
        this.busy = true
        this.mux.unlock()
        let bytes = configBytes
        spawn {
            let err = hub.Parse(bytes)
            this.mux.lock()
            this.busy = false
            match (err) {
                case Some(e) =>
                    this.lastError = Some("reload: ${e.message}")
                    log.Errorln("embed: reload failed: ${e.message}")
                case None =>
                    ()
            }
            this.mux.unlock()
        }
        return None
    }

    /// WaitReady 等待当前装配/重载任务落地（Running 或 Failed），不承诺"全就绪"。
    public func WaitReady(timeoutMs: Int64): Bool {
        var waited: Int64 = 0
        var ready = false
        while (waited <= timeoutMs) {
            this.mux.lock()
            ready = !this.busy && (this.state == "running" || this.state == "failed")
            this.mux.unlock()
            if (ready) {
                return true
            }
            sleep(Duration.millisecond * 5)
            waited = waited + 5
        }
        return false
    }

    /// Stop 执行收尾清单并返回收据：None = 可证项全部证毕；Some = 有未证/失败项
    /// （外部 fd 与内核状态均不受影响，可复查 LastError）。幂等：非运行态调用直接成功。
    public func Stop(releaseRules!: Bool = true): Option<Exception> {
        // 等待并发 Stop / 在途 Reload 落定：Stop 期间置 stopPending 阻止新 Reload，
        // 直到 busy 清零后再原子切到 stopping。
        while (true) {
            this.mux.lock()
            let st = this.state
            if (st == "starting") {
                // 装配在途：拒绝并发 Stop，宿主等 WaitReady 再停
                this.mux.unlock()
                return Some(Exception("embed: Stop rejected while assembling; wait for WaitReady first (B-8)"))
            }
            if (st == "stopping") {
                this.mux.unlock()
                sleep(Duration.millisecond * 5)
                continue
            }
            let live = st == "running" || st == "failed"
            if (!live) {
                this.mux.unlock()
                // Stop(releaseRules:false) 之后仍允许再一次默认 Stop() 补做规则映射释放。
                if (st == "stopped" && releaseRules) {
                    try {
                        let remaining = executor.ShutdownRules()
                        if (remaining > 0) {
                            return Some(Exception("rule mmap regions still live after stop: ${remaining}"))
                        }
                    } catch (e: Exception) {
                        return Some(Exception("rule shutdown: ${e.message}"))
                    }
                }
                return None // idle/stopped：幂等空操作
            }
            if (this.busy) {
                this.stopPending = true
                this.mux.unlock()
                sleep(Duration.millisecond * 5)
                continue
            }
            this.stopPending = false
            this.state = "stopping"
            this.mux.unlock()
            break
        }
        var problems = ArrayList<String>()
        // ① TUN：外部 fd 场景的唯一"证明退出"路径（G-1/G-3）；不关宿主 fd。
        try {
            if (!listener.StopTunAndWait(2000)) {
                problems.add("tun read fiber did not exit within 2000ms")
            }
        } catch (e: Exception) {
            problems.add("tun stop: ${e.message}")
        }
        // ② 上游 Shutdown 面：监听器清理 + tproxy 规则摘除 + fakeip 落盘。
        try {
            executor.Shutdown()
        } catch (e: Exception) {
            problems.add("executor shutdown: ${e.message}")
        }
        // ②b 规则 provider / .mrule 映射释放（D-1 B：Stop(releaseRules:false) 保留旧热启语义）。
        if (releaseRules) {
            try {
                let remaining = executor.ShutdownRules()
                if (remaining > 0) {
                    problems.add("rule mmap regions still live after stop: ${remaining}")
                }
            } catch (e: Exception) {
                problems.add("rule shutdown: ${e.message}")
            }
        }
        // ③ REST 控制器监听（B-6：Shutdown 路径不含它）。
        try {
            route.CloseServers()
        } catch (e: Exception) {
            problems.add("controller close: ${e.message}")
        }
        this.mux.lock()
        this.state = "stopped"
        this.stopPending = false
        this.busy = false
        if (problems.size > 0) {
            var joined = ""
            for (p in problems) {
                if (joined != "") {
                    joined = joined + "; "
                }
                joined = joined + p
            }
            this.lastError = Some(joined)
        } else {
            this.lastError = None
        }
        this.mux.unlock()
        if (problems.size == 0) {
            log.Warnln("embed: kernel stopped; verifiable items proved (tun fiber exited, controller closed). " +
                "Process-lifetime side effects remain: statistic ticker (B-4)")
        } else {
            log.Warnln("embed: kernel stopped with unverified items: ${problems.size}")
        }
        return if (problems.size == 0) {
            None
        } else {
            Some(Exception("embed: stop completed with problems: ${problems.size} item(s), see LastError"))
        }
    }
}

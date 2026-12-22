package mortis_ctl.hub.entry

// 对齐 mihomo main.go（253 行）：程序入口逻辑。
// 覆盖：flag 解析（std.argopt）、版本/测试配置/正常启动三模式、
// hub.Parse 全链装配、CLI 薄壳复用的 Main(argv)。
// 差异：
//   1. 上游 package main 的逻辑库化到 hub/entry，便于 verify 直接测试；
//      CLI 可执行工程（mihomo-cli）仅做薄壳转发。
//   2. Go flag → std.argopt：ArgumentSpec.Long 匹配 -name/--name 双形态
//     （探针实证），RequiredValue 消费下一参数，NoValue 为布尔开关；
//     env 默认值（CLASH_*）先填 EntryOptions 再被 flag 覆盖。
//   3. 信号处理 [~]：std.posix 无信号注册 API，改用 libc FFI（mutsumi_base.common.signal：
//      pthread_sigmask 屏蔽 + sigtimedwait 同步取 + sigaction(SIG_IGN) 兜底）。可观测语义与
//      上游 for/select 一致：SIGHUP 重载同一份 configBytes、SIGINT/SIGTERM 跑 executor.Shutdown
//      后 exit 0。实现形态不同（原因见 SignalPump 注释与 signal.cj 头部的七条探针结论）：
//      主线程用 100ms 片占住等待位，初始装配与重载都放在 spawn 任务里；上游 Go 是全线程屏蔽 +
//      异步 handler 转 channel。仓颉运行时的线程掩码固定是 [PIPE]（改不了），所以主线程离开
//      等待位的极小窗口里信号会投到运行时线程上——SIG_IGN 让那次投递只丢信号、不打死进程。
//      另外：掩码要贴在**线程组组长**上（CLI main 的第一条语句调 entry.ArmSignals()），并且
//      "贴着信号循环"再补一次（所以它排在读配置之后）——pthread_sigmask 只作用于调用线程，而
//      仓颉任务在让位点之后可能被换到另一个 OS 线程继续跑；组长未屏蔽时内核会把进程级信号在
//      入队前就丢掉，等待位永远收不到。SignalPump.Reliable()/LeaderMasked() 用于核对，
//      失败时告警降级。
//      装配顺序也保持上游语义：初始 hub.Parse 期间收到的 SIGHUP 只攒一次，重载任务自己等初始
//      装配落地后才做（executor.applyMux 只保证串行、不保证顺序，不等会让旧配置盖掉新配置）。
//      屏蔽失败时退回旧行为（同步装配 + 纯阻塞死循环，由信号默认动作终止）。
//   4. 子命令 convert-ruleset/generate/age [-]（provider.ConvertMain、
//     generator、age 均未移植），显式报错退出。
//   5. maxprocs [-]（Go runtime GOMAXPROCS 调整无对应物）；
//     post-up/post-down 脚本 [-]（common/cmd 未移植），解析后告警。
//   6. GeoAutoUpdate 时上游 RegisterGeoUpdater 定时器 [-]（updater
//     未实现注册器），仅日志提示。
//   7. defer executor.Shutdown() [+]：阻塞模式下取到 SIGINT/SIGTERM 后显式调用
//      executor.Shutdown()（listener.Cleanup + StoreFakePoolState），与上游 main 返回
//      时跑 defer 等价；[-] 差异只剩 post-down 脚本与 tproxy iptables 清理未移植。
//      非阻塞模式（测试用 block: false）仍由调用方自行 Shutdown。

import std.argopt.*
import std.collection.{ArrayList}
import std.convert.*
import std.env.{getVariable, getStdIn, getWorkingDirectory}
import std.sync.AtomicInt64

import mutsumi_schema.common.convert.{TryDecodeBase64}
import mutsumi_base.common.signal
import mutsumi_core.component.geodata
import mutsumi_core.component.updater
import mortis_ctl.config
import mutsumi_contract.constant
import mortis_ctl.hub
import mortis_ctl.hub.executor
import mutsumi_log.log

// EntryOptions 承载 main.go 的 flag 变量组（class 以便 argopt 回调闭包改写字段）。
public class EntryOptions {
    public var version: Bool = false
    public var testConfig: Bool = false
    public var geodataMode: Bool = false
    public var homeDir: String = ""
    public var configFile: String = ""
    public var configString: String = ""
    public var ageSecretKey: String = ""
    public var externalUI: String = ""
    public var externalController: String = ""
    public var externalControllerTLS: String = ""
    public var externalControllerUnix: String = ""
    public var externalControllerPipe: String = ""
    public var externalControllerRoutingMark: Int64 = 0
    public var secret: String = ""
    public var postUp: String = ""
    public var postDown: String = ""

    public init() {}
}

// getIntEnv 读整型环境变量（上游 getIntEnv，默认 0）。
func getIntEnv(key: String): Int64 {
    if (let Some(v) <- getVariable(key)) {
        if (let Some(n) <- Int64.tryParse(v)) {
            return n
        }
    }
    return 0
}

// fromEnv 以 CLASH_* 环境变量为初值构建选项（上游 flag 默认值语义）。
public func fromEnv(): EntryOptions {
    let o = EntryOptions()
    if (let Some(v) <- getVariable("CLASH_HOME_DIR")) { o.homeDir = v }
    if (let Some(v) <- getVariable("CLASH_CONFIG_FILE")) { o.configFile = v }
    if (let Some(v) <- getVariable("CLASH_CONFIG_STRING")) { o.configString = v }
    if (let Some(v) <- getVariable("CLASH_AGE_SECRET_KEY")) { o.ageSecretKey = v }
    if (let Some(v) <- getVariable("CLASH_OVERRIDE_EXTERNAL_UI_DIR")) { o.externalUI = v }
    if (let Some(v) <- getVariable("CLASH_OVERRIDE_EXTERNAL_CONTROLLER")) { o.externalController = v }
    if (let Some(v) <- getVariable("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS")) { o.externalControllerTLS = v }
    if (let Some(v) <- getVariable("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX")) { o.externalControllerUnix = v }
    if (let Some(v) <- getVariable("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE")) { o.externalControllerPipe = v }
    o.externalControllerRoutingMark = getIntEnv("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK")
    if (let Some(v) <- getVariable("CLASH_OVERRIDE_SECRET")) { o.secret = v }
    if (let Some(v) <- getVariable("CLASH_POST_UP")) { o.postUp = v }
    if (let Some(v) <- getVariable("CLASH_POST_DOWN")) { o.postDown = v }
    return o
}

// parseFlags 解析命令行（argv 含程序路径，Go os.Args 语义）。
// flag 名与上游一致：-d/-f/-config/-age-secret-key/-ext-ui/-ext-ctl/
// -ext-ctl-tls/-ext-ctl-unix/-ext-ctl-pipe/-ext-ctl-routing-mark/-secret/
// -post-up/-post-down/-m/-v/-t。
public func parseFlags(argv: Array<String>): EntryOptions {
    let o = fromEnv()
    let specs: Array<ArgumentSpec> = [
        ArgumentSpec.Long("d", ArgumentMode.RequiredValue, { s => o.homeDir = s }),
        ArgumentSpec.Long("f", ArgumentMode.RequiredValue, { s => o.configFile = s }),
        ArgumentSpec.Long("config", ArgumentMode.RequiredValue, { s => o.configString = s }),
        ArgumentSpec.Long("age-secret-key", ArgumentMode.RequiredValue, { s => o.ageSecretKey = s }),
        ArgumentSpec.Long("ext-ui", ArgumentMode.RequiredValue, { s => o.externalUI = s }),
        ArgumentSpec.Long("ext-ctl", ArgumentMode.RequiredValue, { s => o.externalController = s }),
        ArgumentSpec.Long("ext-ctl-tls", ArgumentMode.RequiredValue, { s => o.externalControllerTLS = s }),
        ArgumentSpec.Long("ext-ctl-unix", ArgumentMode.RequiredValue, { s => o.externalControllerUnix = s }),
        ArgumentSpec.Long("ext-ctl-pipe", ArgumentMode.RequiredValue, { s => o.externalControllerPipe = s }),
        ArgumentSpec.Long("ext-ctl-routing-mark", ArgumentMode.RequiredValue, { s =>
            if (let Some(n) <- Int64.tryParse(s)) {
                o.externalControllerRoutingMark = n
            }
        }),
        ArgumentSpec.Long("secret", ArgumentMode.RequiredValue, { s => o.secret = s }),
        ArgumentSpec.Long("post-up", ArgumentMode.RequiredValue, { s => o.postUp = s }),
        ArgumentSpec.Long("post-down", ArgumentMode.RequiredValue, { s => o.postDown = s }),
        ArgumentSpec.Long("m", ArgumentMode.NoValue, { _ => o.geodataMode = true }),
        ArgumentSpec.Long("v", ArgumentMode.NoValue, { _ => o.version = true }),
        ArgumentSpec.Long("t", ArgumentMode.NoValue, { _ => o.testConfig = true }),
    ]
    parseArguments(argv, specs)
    return o
}

// Poll 每次最多让位几次去找回组长线程（每次 1ms）。安静进程里落回概率约 1/2（probe11 rejoin、
// probe13 的 A 段：200 次让位里 99 次落回），16 次不中的概率看着很小——但这个"概率"不是独立同
// 分布的：组长线程被别的任务占住（或调度器不再把这个任务派回那条线程）时就是**永远回不来**，
// probe13 的 D 段连做 2000 次 sleep(1ms) 一次都没落回，全量回归里也实测到 rejoins=2400 依旧
// offW=150/hits=0。所以让位重join 只能当兜底，真正的前提是"任何会让位的调用之前先把等待位钉在
// 组长线程上"（见 SignalPump.WarmUp）+ 钉不住时说一声（见 Main 进常驻循环前的告警）。
let RejoinSlices: Int64 = 16

// 装配完成后的常驻等待片（5s）。进常驻循环后主循环没有任何需要定时轮询的事（终止和重载都靠
// 信号自己把 sigtimedwait 叫醒，延迟为 0），所以等待片只受一件事影响：**每一次醒来都是一个
// 调度点，都可能被运行时装不到组长线程上**（signal.cj 头部第 6 条），而"投递那一刻必须正挂在
// 等待位上"这条（第 7 条）与等待片长短无关——挂着的比例始终是 ~100%。100ms 片是每秒 10 个
// 调度点，5s 片是每 5 秒 1 个，暴露面小 50 倍。不用无限等待片：那会让这条线程整段时间都卡在
// 裸 FFI 里，运行时的线程回收/退出路径都要等它，收益却和 5s 没有区别。
let SteadyWaitNs: Int64 = 5000000000

// armedSet：进程启动时（CLI main 的第一条语句）就贴好掩码的那个 SignalSet，Main 复用它。
var armedSet: Option<signal.SignalSet> = None

/// ArmSignals 给"线程组组长"贴掩码，必须在 CLI main() 的第一条语句调用。
///
/// 为什么单独有这一步（signal.cj 头部第 5 条探针结论）：内核 __group_send_sig_info 只对线程组
/// 组长做 sig_ignored() 判定与唤醒，组长未屏蔽 + 处置 SIG_IGN 时 kill(pid,sig) 在入队前就被丢弃，
/// 之后 Wait() 再怎么"在等待位线程上补掩码"都收不到（sigwake_probe 的 workerign 模式空转到超时，
/// 同探针的 worker 模式即组长已屏蔽就能收到）。而仓颉主任务在进程刚启动、还没有任何
/// 让位点时确定跑在组长线程上（sig_probe11：main 任务 gettid()==getpid()），这是唯一能保证
/// "掩码贴在组长身上"的时机。掩码贴在组长上一旦成立就不会自己消失（本端从不 Unblock 它）。
/// 但"入队"只是条件的一半，另一半是"占等待位的线程必须就是组长、而且投递那一刻正挂在
/// sigtimedwait 上"（signal.cj 头部第 6、7 条）：那一半由 SignalPump.WarmUp 先把等待位钉住、
/// 之后每轮 Poll 的有界让位重join兜底负责（找回没有确定性办法，所以钉住优先于找回）。
///
/// 返回 true 表示掩码确实贴在了组长线程上；装配期间只给 SIGHUP 装 SIG_IGN，
/// SIGINT/SIGTERM 保持默认动作（对齐上游 signal.Notify 排在初始 Parse 之后的时序：
/// 启动过程中外部 kill -TERM 仍然直接终止进程），进信号循环前再由 Main 统一补齐。
public func ArmSignals(): Bool {
    let s = signal.SignalSet([signal.SIGHUP, signal.SIGINT, signal.SIGTERM])
    if (!s.valid || !s.Block()) {
        return false
    }
    let h = signal.SignalSet([signal.SIGHUP])
    h.Ignore()
    armedSet = Some(s)
    s.LeaderMasked()
}

// SignalPump 上游 signal.Notify + for/select（main.go:239-252）的等价物。
//
// 为什么形态是"主线程轮询 sigwaitinfo + 其它工作丢给任务"，而不是直觉上的"主线程等信号、
// 重载就地同步做"（结论全部来自 signal.cj 头部记录的三条探针 + strace 实证）：
//   1) 进程级信号分两步走：**能否入队**只看线程组组长（组长未屏蔽且处置为 SIG_IGN 就直接丢弃），
//      **谁能取走**才是"从组长开始第一个不屏蔽该信号的线程"。主线程屏蔽并占住等待位时，
//      等待集合会从它的 blocked 里摘掉，于是它第一个命中、稳定收到（20/20）；一旦它离开等待
//      位（在用户代码里跑），信号就会落到运行时那些掩码=[PIPE] 的线程上，按 SIG_DFL 打死进程。
//   2) 所以等待位必须由主线程长期占据：hub.Parse 可能耗时数秒，绝不能在主线程里跑，重载和
//      初始装配都放进 spawn；主线程只用带超时的 sigtimedwait 不停地回岗重挂（装配等待期 100ms
//      片，进常驻循环后换成 SteadyWaitNs=5s 片，见下 d）。
//   3) 剩下那 1us/100ms 的间隙由 SignalSet.Ignore()（进程级 SIG_IGN）兜底：误投的那次只是丢掉
//      一个重载请求，不再打死进程。实测不装 SIG_IGN 时"连发 3 个 HUP"会间歇性 rc=129。
//   4) 前提有三个，分别由三个动作保证：
//      a. "等待位这条线程已屏蔽该信号"——屏蔽与占等待位之间不允许有任何会让位的调用，
//         Reliable() 用来核对；即便核对通过后任务在重载/自旋中被换了线程，SignalSet.Wait()
//         也会在每次进 sigtimedwait 前就地补一次 pthread_sigmask（紧邻的 FFI 调用，中间不让位），
//         并把这次自愈计入 Strands() 供诊断。
//      b. "线程组组长已屏蔽该信号"——否则内核在入队前就把信号丢掉，a 再对也白搭。由 CLI main
//         第一条语句的 ArmSignals() 保证（见其注释）；LeaderMasked() 用来核对。
//      c. "占等待位的线程本身就是组长"。等待位挂在别的线程上时，把信号取走的不是它：内核入队后
//         挑一条"既不 blocked 也没 ignore"的线程唤醒并让它 dequeue，本进程里那种线程多得是
//         （运行时线程掩码=[PIPE]，处置已被我们设成 SIG_IGN），于是信号就地被吃掉。
//         批 152 实测：非组长线程占等待位时进程级投递 10 轮全部 0/10，且这一条**自愈救不了**
//         （strands=1 说明掩码已贴到等待线程上，hits 仍为 0；signal.cj 头部第 6 条，含纯 C 对照）。
//         Poll 每轮会先核对 IsLeaderThread()、不在就有界让位重试（Rejoins() 计数），但这条只能
//         当兜底：安静进程里落回概率约一半，组长线程被别的任务占住时是永久回不来（probe13 D 段
//         2000 次让位 0 次落回）。所以本端把它写成"先钉住再干活"：Main 在任何会让位的调用之前先
//         调 WarmUp 占住等待位，占住期间裸 FFI 会把这条线程钉死（probe13 C 段 16 轮 0 次换线程）；
//         钉不住时打一条告警（Main 进常驻循环前那一次），并提示改用 REST PUT /configs。
//         钉住之后投递率实测达标：152F/G 两段共 16 轮 318/320，丢的 2 个都落在离组/未挂上的窗口里
//         （"未挂上"这条限制见 signal.cj 头部第 7 条）。
//      d. 占住之后尽量少醒来：每一次从 sigtimedwait 醒来再挂回去，都是一个可能换线程的调度点。
//         装配完成的等待期用 100ms 片（必须轮询 ready），进常驻循环后换成 SteadyWaitNs=5s 片
//         （常驻循环里没有别的定时事，终止/重载都由信号自己叫醒，片长不增加任何延迟）。
//
// 重载的合并语义与上游一致：Go 的 chan(os.Signal) 缓冲 1，重载期间到达的 SIGHUP 至多排队
// 一次；这里是 reloadBusy/reloadReq 两个原子位，busy 期间到的信号置 req，任务收尾时消费。
public class SignalPump {
    let set: signal.SignalSet
    let reloadReq = AtomicInt64(0)
    let reloadBusy = AtomicInt64(0)
    let termSig = AtomicInt64(0)
    // 取到的信号总数（含 HUP）。回归用它区分"信号没送到"和"送到了但重载任务没跑"，
    // 这两种表现在 reloads 上完全一样，而根因完全不同。
    let hits = AtomicInt64(0)
    // Poll 为了把等待位挪回线程组组长而让位的次数（诊断用）
    let rejoins = AtomicInt64(0)
    // Poll 进等待位时"这条线程就是组长"/"不是组长"的次数（诊断用：off 不降就说明等待位回不了组）
    let onLeader = AtomicInt64(0)
    let offLeader = AtomicInt64(0)

    public init(set: signal.SignalSet) {
        this.set = set
    }

    /// Rejoins 累计"发现等待位不在组长线程上、让位重试"的次数（诊断用）。
    public func Rejoins(): Int64 {
        this.rejoins.load()
    }

    /// OnLeaderWaits / OffLeaderWaits：Poll 真正进等待位那一刻"这条线程是不是组长"的计数。
    /// off 一直为 0 且 hits=0，说明丢的不是位置而是别的（例如掩码根本没贴上）。
    public func OnLeaderWaits(): Int64 {
        this.onLeader.load()
    }

    public func OffLeaderWaits(): Int64 {
        this.offLeader.load()
    }

    /// Interrupts：等待位被 handler 打断（EINTR）后原地续等的次数（诊断用）。
    public func Interrupts(): Int64 {
        this.set.Interrupts()
    }

    /// Terminated 收到过 SIGINT/SIGTERM。
    public func Terminated(): Bool {
        this.termSig.load() != 0
    }

    /// Hits 累计取到信号的次数（诊断用）。
    public func Hits(): Int64 {
        this.hits.load()
    }

    /// Reliable 占等待位的线程是否还是当初 Block() 的那个线程。为假时（任务被仓颉调度器换到
    /// 别的 OS 线程，屏蔽位却留在原线程上）内核会把进程级信号投给"第一个不屏蔽它的线程"，
    /// 表现为 SIGHUP 重载静默丢失、终止信号按默认动作打死进程。Wait() 已会就地补屏蔽自愈，
    /// 所以这里只是进循环前的一次性自检（比如 FFI 不可用、掩码根本没装上）。
    public func Reliable(): Bool {
        this.set.MaskedHere()
    }

    /// Strands 泵在运行期间遇到"任务换了 OS 线程、掩码需要重贴"的次数（诊断用，0 是常态）。
    public func Strands(): Int64 {
        this.set.Strands()
    }

    /// WaiterThread **当前**正挂在等待位上的那条 OS 线程身份（0 = 此刻没挂着，Wait 返回即清零）。
    /// 回归注入用：进程级投递要过"组长"闸门，测试想单独验泵的语义就得用 pthread_kill 定向投给
    /// 正占等待位的线程（见 signal.cj 的 ParkThread——这个身份只能现读，不能提前抄下来攒着用）。
    /// 产品代码不读它。
    public func WaiterThread(): UInt64 {
        this.set.ParkThread()
    }

    /// Poll 取一次信号（等待片默认 100ms，常驻循环传 SteadyWaitNs）。这是"占住等待位"的动作，
    /// 主循环必须不停地调它。
    ///
    /// 进等待位之前先核对"当前这条线程是不是线程组组长"，不是就让位重试（有界）。
    /// 原因见 signal.cj 头部第 6 条：等待位挂在非组长线程上时，内核会挑一条"不屏蔽也不忽略
    /// 该信号"的运行时线程投递，那边按 SIG_IGN 就地吃掉，等待位永远收不到——批 152 实测非组长
    /// 占位 10 轮全部 0/10，而占在组长上时 152F/G 两段共 16 轮 318/320。
    /// 让位重试只是兜底：安静进程里落回概率约一半（probe13 A 段 200 次让位 99 次落回），
    /// 但组长线程被别的任务占住时就永远回不来（probe13 D 段 2000 次让位 0 次落回，全量回归里
    /// 也实测到 rejoins=2400 仍回不去），所以真正的前提是调用方**在任何让位点之前先用 WarmUp
    /// 把等待位钉住**；钉不住时由 Main 在进常驻循环前打一次告警。
    /// 已经占在组长上时一次都不让位——占住等待位期间本来也不会让位（纯 FFI），所以正常状态下
    /// 这个循环是空转，Rejoins() 只在任务真被换走时才涨。
    /// 另有第 7 条：投递那一刻必须"正挂在 sigtimedwait 上"，所以等待片里除了上面的有界让位以外
    /// 不放任何会让位的调用；片长本身不影响这一条（挂着的时间占比始终接近 1），只影响调度点个数。
    public func Poll(reload: () -> Unit, sliceNs!: Int64 = 100000000): Unit {
        this.rejoin()
        if (signal.IsLeaderThread()) {
            this.onLeader.fetchAdd(1)
        } else {
            this.offLeader.fetchAdd(1)
        }
        match (this.set.Wait(timeoutNs: sliceNs)) {
            case Some(sig) => this.take(sig, reload)
            case None => ()   // 超时（EINTR 已在 Wait 内部续等掉了）
        }
    }

    /// WarmUp 先挂一片极短的等待位（默认 2ms），返回挂的那一刻在不在线程组组长线程上。
    ///
    /// 为什么值得单独有一个动作：等待位一旦被裸 FFI 钉住就不会再换线程（probe13 C 段：主任务
    /// 只用阻塞 FFI 自旋等 16 轮，0 次换线程），而"换走之后想找回组长线程"没有确定性办法——
    /// probe13 的 D 段连做 2000 次 sleep(1ms) 让位，一次都没落回组长（组长线程被别的任务占住时
    /// 就是永久的）。所以**任何会让位的调用（spawn / 日志 / IO）之前**先把等待位挂上，
    /// 比事后赌调度器肯不肯派回来可靠得多。
    /// rejoinMax 比 Poll 的兜底预算大得多（默认 512 次 ≈ 0.5s）：这是进程生命周期里唯一
    /// "位置还能 guaranteed 站对"的时机，多花半秒远比事后永久收不到 SIGHUP 划算；而 CLI 从
    /// ArmSignals 到这里的读配置、解析已经让任务换过线程了，所以这一步确实需要重试。
    public func WarmUp(reload: () -> Unit, sliceNs!: Int64 = 2000000, rejoinMax!: Int64 = 512): Bool {
        var tries: Int64 = 0
        while (!signal.IsLeaderThread() && tries < rejoinMax) {
            sleep(Duration.millisecond)
            tries = tries + 1
            this.rejoins.fetchAdd(1)
        }
        let onLeader = signal.IsLeaderThread()
        if (onLeader) {
            this.onLeader.fetchAdd(1)
        } else {
            this.offLeader.fetchAdd(1)
        }
        match (this.set.Wait(timeoutNs: sliceNs)) {
            case Some(sig) => this.take(sig, reload)
            case None => ()
        }
        onLeader
    }

    // 发现等待位不在组长线程上就让位重试（有界）。见 Poll 的注释。
    func rejoin(): Unit {
        var tries: Int64 = 0
        while (!signal.IsLeaderThread() && tries < RejoinSlices) {
            sleep(Duration.millisecond)
            tries = tries + 1
            this.rejoins.fetchAdd(1)
        }
    }

    func take(sig: Int64, reload: () -> Unit): Unit {
        this.hits.fetchAdd(1)
        if (sig == signal.SIGHUP) {
            this.RequestReload(reload)
        } else if (sig == signal.SIGINT || sig == signal.SIGTERM) {
            this.termSig.store(sig)
        }
    }

    func RequestReload(reload: () -> Unit): Unit {
        if (this.reloadBusy.swap(1) == 0) {
            spawn {
                reload()
                while (this.reloadReq.swap(0) != 0) {
                    reload()
                }
                this.reloadBusy.store(0)
            }
        } else {
            this.reloadReq.store(1)
        }
    }
}

// startupNotices 上游 Parse 成功后的两段提示（post-up/post-down 脚本与定时 geo 更新未移植）。
func startupNotices(o: EntryOptions): Unit {
    if (updater.GeoAutoUpdate()) {
        // RegisterGeoUpdater [-]：定时 geo 更新未移植，仅提示
        log.Infoln("geo auto update enabled (scheduled updater not supported [-])")
    }
    if (o.postUp != "") {
        // common/cmd ExecShell [-]
        log.Warnln("post-up script is not supported in this port [-]: '${o.postUp}' ignored")
    }
    if (o.postDown != "") {
        log.Warnln("post-down script is not supported in this port [-]: '${o.postDown}' ignored")
    }
}

// Main 程序主流程（上游 main()）：返回进程退出码。
// block: 阻塞主线程并接管信号（正常 CLI 运行：SIGHUP 重载、SIGINT/SIGTERM 收尾退出）；
// block: false 供测试直接断言装配结果（不进入信号循环、不做 executor.Shutdown()）。
public func Main(argv: Array<String>, block!: Bool = true): Int32 {
    // 子命令（上游 os.Args[1] 检查；三者均 [-] 未移植）
    if (argv.size > 1) {
        if (argv[1] == "convert-ruleset" || argv[1] == "generate" || argv[1] == "age") {
            log.Errorln("subcommand '${argv[1]}' is not supported in this port [-]")
            return 1
        }
    }

    let o = parseFlags(argv)

    if (o.version) {
        // 上游：Mihomo Meta %s %s %s with %s %s（GOOS/GOARCH/runtime 固定）
        println("Mihomo Meta ${constant.Version} linux x86_64 with cangjie ${constant.BuildTime}")
        return 0
    }

    if (o.homeDir != "") {
        if (!o.homeDir.startsWith("/")) { // filepath.IsAbs
            let cwd = getWorkingDirectory()
            o.homeDir = "${cwd}/${o.homeDir}" // filepath.Join
        }
        constant.Path.SetHomeDir(o.homeDir)
    }

    if (o.geodataMode) {
        geodata.SetGeodataMode(true)
    }

    if (o.ageSecretKey != "") {
        // age 解密 [-]（第十七批决策）
        log.Warnln("age decrypt is not supported in this port [-]: age-secret-key ignored")
    }

    // 组长线程上的掩码由 CLI main 第一条语句的 ArmSignals() 负责（下面读配置/Parse 都可能让位，
    // 让位后仓颉会把任务换到别的 OS 线程，那时再 Block 就贴不到组长身上了）；本函数自己也带一次
    // Block()，所以即便调用方没 ArmSignals（库内测试、直接嵌入）也只是退化成"组长未屏蔽"这一
    // 已知风险，并由上面的 LeaderMasked 告警指出。
    var configBytes: Array<Byte> = Array<Byte>(0, repeat: 0)
    if (o.configString != "") {
        try {
            configBytes = TryDecodeBase64(o.configString)
        } catch (e: Exception) {
            log.Errorln("Initial configuration error: ${e.message}")
            return 1
        }
    } else if (o.configFile == "-") {
        match (getStdIn().readToEnd()) {
            case Some(s) =>
                configBytes = s.toArray()
            case None =>
                configBytes = Array<Byte>(0, repeat: 0)
        }
    } else {
        if (o.configFile != "") {
            if (!o.configFile.startsWith("/")) {
                let cwd = getWorkingDirectory()
                o.configFile = "${cwd}/${o.configFile}"
            }
        } else {
            o.configFile = "${constant.Path.HomeDir()}/${constant.Path.Config()}"
        }
        constant.Path.SetConfig(o.configFile)

        if (let Some(e) <- config.Init(constant.Path.HomeDir())) {
            log.Errorln("Initial configuration directory error: ${e.message}")
            return 1
        }
    }

    if (o.testConfig) {
        if (configBytes.size != 0) {
            let (_, err) = executor.ParseWithBytes(configBytes)
            if (err.isSome()) {
                if (let Some(e) <- err) {
                    log.Errorln("${e.message}")
                }
                println("configuration test failed")
                return 1
            }
        } else {
            let (_, err) = executor.Parse()
            if (err.isSome()) {
                if (let Some(e) <- err) {
                    log.Errorln("${e.message}")
                }
                println("configuration file ${constant.Path.Config()} test failed")
                return 1
            }
        }
        println("configuration file ${constant.Path.Config()} test is successful")
        return 0
    }

    let options = ArrayList<(config.Config) -> Unit>()
    if (o.externalUI != "") {
        options.add(hub.WithExternalUI(o.externalUI))
    }
    if (o.externalController != "") {
        options.add(hub.WithExternalController(o.externalController))
    }
    if (o.externalControllerTLS != "") {
        options.add(hub.WithExternalControllerTLS(o.externalControllerTLS))
    }
    if (o.externalControllerUnix != "") {
        options.add(hub.WithExternalControllerUnix(o.externalControllerUnix))
    }
    if (o.externalControllerPipe != "") {
        options.add(hub.WithExternalControllerPipe(o.externalControllerPipe))
    }
    if (o.externalControllerRoutingMark != 0) {
        options.add(hub.WithExternalControllerRoutingMark(o.externalControllerRoutingMark))
    }
    if (o.secret != "") {
        options.add(hub.WithSecret(o.secret))
    }

    let opts = options.toArray()
    if (block) {
        // 从这里到 SignalPump.WarmUp 挂上等待位之间不允许有任何会让位的调用（日志、IO、channel）：
        // 掉了组长线程之后再想找回来没有确定性办法（signal.cj 头部第 6 条）。下面两条 Warnln 都在
        // 异常分支里（正常路径不执行），真要触发时位置本来就已经不可靠，多打一行无妨。
        // -t/-v 这些提前返回的路径不会进循环；若 CLI 调过 ArmSignals()，组长线程上仍留有
        // [HUP,INT,TERM] 掩码（SIGHUP 已 SIG_IGN，INT/TERM 保持默认动作可直接终止进程）。
        // 复用 CLI main 第一条语句里 ArmSignals() 贴好组长掩码的那个集合（没调用它时退回新建），
        // 这里的 Block() 只负责把掩码也贴到"即将占等待位的这条线程"上。
        let s = match (armedSet) {
            case Some(p) => p
            case None => signal.SignalSet([signal.SIGHUP, signal.SIGINT, signal.SIGTERM])
        }
        let masked = s.valid && s.Block()
        if (masked && !s.LeaderMasked()) {
            // 组长线程没贴上掩码：外部 kill -HUP 会在入队前被内核丢弃（sigwake_probe workerign），
            // 等待位永远收不到。正常路径不会走到这里（mihomo-cli 一进来就 ArmSignals）。
            log.Warnln("signal mask missed the thread-group leader: SIGHUP reload may be dropped [-]")
        }
        if (masked && !s.Ignore()) {
            // SIG_IGN 兜底单独判：它失败只是"主线程不在等待位的那次投递会把进程打死"，
            // 不能因此回落到不屏蔽分支（那样主线程已屏蔽、外部又再也杀不死这个进程）。
            log.Warnln("signal disposition guard unavailable: stray SIGHUP/SIGTERM may kill the process [-]")
        }
        if (masked) {
            let p = SignalPump(s)
            let reliable = p.Reliable()
            let bytes = configBytes
            let ready = AtomicInt64(0)
            let exitCode = AtomicInt64(0)
            let reload = { =>
                // 上游是"初始 hub.Parse 跑完才进 select"，所以装配期间的 SIGHUP 只会在
                // chan 里攒一次、装配完成后才重载。本端两个 hub.Parse 都在任务里跑，
                // executor 的 applyMux 只保证串行、不保证顺序——不等待的话"旧配置后应用"
                // 会盖掉这次重载。等 ready 的是重载任务，主线程照常占住等待位。
                while (ready.load() == 0) {
                    sleep(Duration.millisecond * 10)
                }
                if (let Some(e) <- hub.Parse(bytes, options: opts)) {
                    log.Errorln("Parse config error: ${e.message}")
                }
            }
            // 顺序是这里的重点：**先花一次 WarmUp 把等待位钉住，再允许出现后面那些会让位的调用**
            // （spawn、日志、IO）。上面读配置/装配选项早就让过位了，所以 WarmUp 自带较大的找回预算；
            // 挂上之后裸 FFI 会把这条线程钉住（probe13 C 段 16 轮 0 次换线程），而一旦先 spawn 再
            // 回来找组长线程就没有确定性办法了（probe13 D 段 2000 次让位 0 次落回）。
            // 上游：select { termSign -> return; hupSign -> hub.Parse(configBytes, options...) }
            // 连"初始装配"也放进任务：主线程从屏蔽成功的那一刻起就占住信号等待位，
            // 否则装配期间（provider/geo 可能耗时数秒）收到信号就是 SIG_DFL 打死进程。
            let onLeader = p.WarmUp(reload)
            if (!reliable) {
                log.Warnln("signal wait moved off the masked thread: SIGHUP reload may be lost [-]")
            }
            if (!onLeader) {
                log.Warnln("signal wait cannot occupy the thread-group leader: SIGHUP reload may be lost [-]")
            }
            spawn {
                if (let Some(e) <- hub.Parse(bytes, options: opts)) {
                    log.FatalLine("Parse config error: ${e.message}")
                    exitCode.store(1)
                } else {
                    startupNotices(o)
                }
                ready.store(1)
            }
            while (ready.load() == 0) {
                p.Poll(reload)
            }
            if (exitCode.load() != 0) {
                // 上游 log.Fatalln：直接 exit(1)，defer executor.Shutdown 不执行
                return 1
            }
            // 进常驻循环前最后一次核对位置：WarmUp 的 512 次找回预算 + 整个装配期都没能把等待位
            // 挪回组长线程的话，此后外部 kill -HUP 大概率被别的线程按 SIG_IGN 吃掉。这件事产品侧
            // 无法自愈，只能说出来：重载还有 REST PUT /configs 这条不依赖信号的路。
            // 打日志本身是个让位点，所以只在这里、且只在真站错过的时候打这一次。
            if (p.OnLeaderWaits() == 0) {
                log.Warnln("signal wait never occupied the thread-group leader (${p.OffLeaderWaits()} waits): SIGHUP reload may be ignored, use REST PUT /configs [-]")
            }
            // 常驻循环用 5s 片：循环里没有任何需要定时轮询的事（终止/重载都由信号把等待位叫醒），
            // 片越长经历的重排调度点越少，被换离组长线程的概率就越低（见 SteadyWaitNs）。
            while (!p.Terminated()) {
                p.Poll(reload, sliceNs: SteadyWaitNs)
            }
            // 等价 defer executor.Shutdown()：清理监听器 + 落盘 fake-ip 状态
            executor.Shutdown()
            return 0
        } else {
            log.Warnln("signal mask unavailable: SIGHUP reload and graceful exit disabled [-]")
            // 屏蔽失败（权限受限/非 Linux 语义）：保持旧行为——同步装配 + 纯阻塞，
            // 由外部信号的默认动作终止进程。
            if (let Some(e) <- hub.Parse(configBytes, options: opts)) {
                log.FatalLine("Parse config error: ${e.message}")
                return 1
            }
            startupNotices(o)
            while (true) {
                sleep(Duration.second)
            }
        }
    }

    // 非阻塞（verify 用）：同步装配，收尾交给调用方
    if (let Some(e) <- hub.Parse(configBytes, options: opts)) {
        log.FatalLine("Parse config error: ${e.message}")
        return 1
    }
    startupNotices(o)
    return 0
}

package mutsumi_base.common.signal

import mutsumi_base.common.pool.{TinySlabPool, CopyArrayToRaw, CopyRawToArray}

// 信号处理（对齐上游 main.go:237-252 的 signal.Notify 语义）。
//
// std.posix 只暴露信号常量与 kill()，没有注册处理函数的 API，所以这里走 libc FFI：
// 先 pthread_sigmask(SIG_BLOCK) 把信号从"默认动作"里摘出来，再用 sigtimedwait 同步取。
// 等价于 Go 的 termSign/hupSign 两个 channel + select：取到 SIGINT/SIGTERM 就收尾退出，
// 取到 SIGHUP 就重载配置。区别在于 Go 的 Notify 是异步 handler + channel 转发，
// 而这里是"专用线程阻塞等待"——对我们的场景（主线程除了等信号什么都不做）完全够用。
//
// 探针实证（sig_probe.cj / sig_probe5.cj / sig_probe6.cj，均在 /home/zen/cjtmp）：仓颉运行时的工作线程不会把进程打死，
//   1) 仓颉运行时在 main 之前就建好了工作线程，且每个线程都把掩码设成 [PIPE]（strace 实测
//      rt_sigprocmask(SIG_SETMASK, [PIPE])）；pthread_sigmask 只改调用线程，所以"只屏蔽主
//      线程"永远覆盖不到全进程。
//   2) 内核投递进程级信号时从线程组组长（= 我们的主线程）开始找"第一个不屏蔽它的线程"：
//      主线程正阻塞在 sigwaitinfo/sigtimedwait 上时，等待集合会被临时从 blocked 里摘掉，于是
//      主线程第一个命中 -> 稳定收到（sig_probe5：20/20 连测 5 轮全中）；主线程离开等待位的那
//      几微秒里，信号落到某个运行时线程 -> SIG_DFL -> 整个进程被打死（实测间歇性 rc=129）。
//   3) 所以还得补一层进程级 disposition：给集合内信号装 SIG_IGN。内核 sig_ignored() 对
//      real_blocked 含该信号的主线程不算忽略，等待位照旧收得到（sig_probe6 A：CAUGHT=20/20）；
//      误投到运行时线程的那次只是被丢弃（sig_probe6 B：连发 10 个 HUP 仍存活；不装则 3/3 打死）。
// 结论：Block + 常驻 sigwaitinfo 保证"收得到"，Ignore() 保证"死不了"，缺一不可。
//   4) 但"屏蔽线程"和"等待线程"必须是同一个 OS 线程，而且最好是线程组长（=主线程）。
//      仓颉任务在让位点（sleep/channel/IO）之后可能被换到另一个 OS 线程上继续跑，而
//      pthread_sigmask 只改调用线程：实测 sig_probe10 的 maskyield 模式在 Block 与占等待位之间
//      插几次 sleep 后，4/5 轮 park_tid != block_tid，进程级 SIGHUP 被内核投给"没屏蔽它的组长
//      线程"，那里要么是 SIG_DFL（整进程被打死，实测 rc!=0 且块缓冲 stdout 全丢）要么是
//      SIG_IGN（信号被静默吞掉，之后每个 HUP 都这样丢——这才是 reloads=0 的根因）。
//      所以调用方必须把"屏蔽 + 立刻进信号循环"紧挨着写，中间不能有会让位的调用；
//      MaskedHere() 用来核对这件事（entry.Main 据此决定是否降级并告警）。
//      ——本批把这个约束从"调用方小心"改成"库自己兜住"：Wait() 每次进 FFI 前，若发现
//      当前线程没屏蔽集合内信号，就在当前线程重跑一次 pthread_sigmask，再立刻 sigtimedwait。
//      两者是紧邻的 FFI 调用、中间不让位，所以"占等待位的线程已屏蔽该信号"这条前提恒成立。
//   5) 但"等待位已屏蔽"只解决入队之后谁能取走，入队本身还有另一道闸门：**线程组组长**。
//      内核 __group_send_sig_info 只对组长调 sig_ignored() 和 signal_wake_up()。仓颉运行时
//      的线程（含组长）掩码是 [PIPE]，我们 Block() 的是"执行任务的那条线程"；一旦任务在让位点
//      离开了组长线程，组长就带着"未屏蔽 + 我们装的 SIG_IGN"——内核在把信号放进 shared pending
//      之前就把它丢弃，等待位再怎么自愈也永远收不到（sigwake_probe：worker 模式组长已屏蔽 ->
//      result=12 收到；workerign 模式组长未屏蔽 -> result=-11 空转到超时）。
//      顺带一条同源的实证：probeC.c 里"组长屏蔽 + 组长占等待位 + 两条不屏蔽也不忽略的闲线程 +
//      处置 DFL"那一格整进程 rc=140 —— 误投到没屏蔽的线程上时，没装 SIG_IGN 就是打死而不是丢掉，
//      这正是第 3 条的依据。
//      所以调用方必须在进程刚启动、主任务还确定在组长线程上时就把掩码贴上去：
//      entry.ArmSignals() 是 mihomo-cli main() 的第一条语句，LeaderMasked() 用来核对这件事。
//   6) 光"组长屏蔽了"还不够，在这个仓颉进程里**占住等待位的线程本身也必须是组长**。
//      实测（verify 152H 段：先把驱动任务逼离组长，再让它原地 sigtimedwait，另一个任务连发
//      10 个进程级 SIGUSR2）：10 轮全部 hits=0/10，而 leaderBlk=true、掩码也已自愈到等待线程
//      上（strands=1）——信号没在入队时被丢，是取走它的不是等待位。同样的配置在纯 C 里却是收得到
//      的（probeC.c：组长屏蔽 + SIG_IGN + 非组长线程占等待位 + 两条不屏蔽也不忽略的闲线程 -> 20/20；
//      sigwake_probe 的 worker 模式同），所以这不是通用内核语义，更像是本进程里"还有一堆不屏蔽这些
//      信号、又频繁被仓颉运行时的 SIGUSR1 叫醒的线程"：内核入队后要挑一条"既不 blocked 也没
//      ignore"的线程唤醒并让它 dequeue，挑中运行时线程时信号就按 SIG_IGN 就地丢弃，等待位永远等不到
//      （机制层面没有再往下挖，产品按"等待位必须在组长上"这条实测结论设计）。
//      好消息是"离组"多数时候不是单向的：安静进程里仓颉把任务换回组长线程的概率约一半
//      （probe11 rejoin 模式：400 次 sleep(1ms) 里约 200 次不在组长上、off->on 回升 150+ 次；
//      probe13 A 段 200 次让位 99 次落回；probe14 S 段 1~2 轮就回）。所以 entry.SignalPump
//      每次进等待位之前先核对 IsLeaderThread()，不在就让位重试（有界）。这与掩码自愈是两件事：
//      掩码贴在组长身上不会消失，等待位却会跟着任务跑。
//      但**找回组长线程没有确定性办法**，安静进程里的那点概率不能当依赖：probe13 D 段连做
//      2000 次 sleep(1ms) 一次都没落回，probe14 R 段 3/3 全卡（每轮 spawn 一个阻塞 FFI 任务
//      再等它，反而把组长线程占死）；全量回归里也实测到驱动任务 rejoins=2400 仍 offW=150。
//      结论：唯一的可靠前提是"从一开始就别丢"——entry.Main 在**任何会让位的调用（spawn/日志/IO）
//      之前**先用 SignalPump.WarmUp 挂一片短等待位把线程钉住（占住等待位期间任务被裸 FFI 钉死在
//      这条线程上，probe13 C 段 16 轮 0 次换线程），回不来时由 entry.Main 在进常驻循环前打一条
//      告警（并把重载兜底指向 REST PUT /configs）。
//   7) 还得再收紧一条：等待位不光要"站在组长线程上"，投递那一刻必须**正挂在 sigtimedwait 上**。
//      组长 blocked 含该信号时，内核扫描会跳过组长，选中第一条"不屏蔽它"的运行时线程，那个线程
//      处置是 SIG_IGN -> 就地吃掉；信号并不会像通常那样在组长的私有/共享 pending 里排到下一次挂
//      上去再被取走。实证：verify 152D 段早期写法是"驱动任务自己 kill(getpid(), SIGHUP) 之后再
//      进 Poll"，8 轮里 2 轮 hits 完全不涨（sent=true、leader=true、leaderBlk=true、maskHere=true，
//      连轮 20 次 ×100ms 也没取到）；换成"另一个任务等驱动任务挂上等待位后再发"就稳定命中
//      （与 152F 段 160/160、152G 段 158/160 一致）。同一时序在 152B 段（组长闸门）的 60 轮里
//      也中 1 轮（R57：leader=true、leaderBlk=true、leaderIgn=true 而 caught=false），
//      所以回归按生产语义写成"至多重发 5 次"：组长侧必须重发内取到，非组长侧必须 5 发全空。
//      生产里这个窗口就是每轮等待之间的那几微秒（装配期 100ms 片、常驻循环 SteadyWaitNs=5s 片，
//      窗口宽度与片长无关），命中概率约 1e-4 量级，而且操作员会重发；上游 Go 是全线程屏蔽 + 异步
//      handler，没有这个窗口（本端不能用异步 handler，见下一段），所以按"已知残留差异"记录而不是
//      继续改造。片长影响的是**另一件事**：每次醒来再挂回去都是一个可能把任务换离组长的调度点，
//      所以常驻循环用 5s 片而不是 100ms 片（调度点少 50 倍；常驻循环没有别的定时事，
//      终止/重载都由信号直接把等待位叫醒，不增加延迟）。不用无限片：本批实测过无超时的
//      sigwaitinfo 在信号被运行时抢走后会把整个进程钉死 15 分钟（见下一段 SIGUSR1 的教训）。
// 残留差异：等待位不在组长线程上的那段时间（重join 期间，最坏 RejoinSlices×1ms/Poll）到的
// 信号会被丢弃；另外组长刚离开等待位的那几微秒（第 7 条）也丢。产品侧的表现是"极少数情况下
// 少一次重载"，操作员重发 SIGHUP 或用 REST PUT /configs 即可；EINTR 已在 Wait() 内部原地续等掉，
// 不会再放大这个窗口。
// 为什么不能像 Go 那样"给所有线程装 handler"：仓颉函数指针可以当 C 回调传给 libc（tls.cj 的
// ALPN 选择已验证），但作为信号 handler 被调用时会崩——sig_probe10 handler 模式实测在
// CJ_MCC_StackGrowStub / Mutator::FixExtendedStack 里无限递归 SIGSEGV（信号帧上跑仓颉函数
// 序言的栈增长检查不行）。所以本端只能"屏蔽 + 同步取"，不能用异步 handler。
// 为什么绝不能碰 SIGUSR1：/proc/<verify>/status 的 SigCgt=0x1000006e8，逐位拆出来是
// 4/6/7/8/10/11/33 —— 位 10 就是 SIGUSR1，即仓颉运行时自己 catch 了它做线程控制（日志里
// "<pid> E CJNatvie Handle signal: 10." 是它的 handler 打的）。运行时线程不屏蔽 SIGUSR1，
// 于是进程定向的 SIGUSR1 会和它的 handler 抢同一份 shared pending：谁先 dequeue 不确定。
// 全量套件里实测翻车——回归等信号时被运行时就地取走，无超时的 sigwaitinfo 直接把整个 verify
// 钉死 15 分钟（日志停在两行 "Handle signal: 10."）。本端只用 SIGHUP/SIGINT/SIGTERM
// （运行时不 catch、且我们一律先 Ignore 再等，投递只能落在等待位），SIGUSR1 排除在外。

@C
foreign func sigemptyset(set: CPointer<UInt64>): Int32

@C
foreign func sigaddset(set: CPointer<UInt64>, sig: Int32): Int32

@C
foreign func sigismember(set: CPointer<UInt64>, sig: Int32): Int32

@C
foreign func pthread_sigmask(how: Int32, set: CPointer<UInt64>, old: CPointer<UInt64>): Int32

@C
foreign func sigwaitinfo(set: CPointer<UInt64>, info: CPointer<UInt64>): Int32

@C
foreign func sigtimedwait(set: CPointer<UInt64>, info: CPointer<UInt64>, timeout: CPointer<Int64>): Int32

@C
foreign func sigaction(sig: Int32, act: CPointer<UInt64>, oldAct: CPointer<UInt64>): Int32

@C
foreign func kill(pid: Int32, sig: Int32): Int32

// 定向投给某个 OS 线程（回归的看门狗用：无超时 sigwaitinfo 一旦饿死，只有线程定向投递
// 能把它叫醒——kill(pid) 走的是"组长判定"那条路，掩码搁浅时会被内核直接丢弃）。
@C
foreign func pthread_kill(tid: UInt64, sig: Int32): Int32

@C
foreign func getpid(): Int32

@C
foreign func gettid(): Int32

// pthread_t 在 glibc 是 unsigned long、在 musl/bionic 是指针，两者都是寄存器宽度，按 UInt64 取。
@C
foreign func pthread_self(): UInt64

// errno：glibc/musl/bionic(OHOS) 都提供 __errno_location，返回线程局部 Int32 的地址。
// 仓颉侧读指针只能用 .read()（p[0]/p.value/p.get 都不存在，probe12 实测）。
@C
foreign func __errno_location(): CPointer<Int32>

@C
foreign func clock_gettime(clk: Int32, tp: CPointer<Int64>): Int32

// sigtimedwait 被 handler 打断时返回 EINTR，本端必须把它当成"还没到点"继续等，否则 100ms 的
// 等待片会退化成空转。注意：本环境实测**观察不到**这种打断（probe12：组长上连续 50 次
// sigtimedwait(100ms) 全部走满，minMs=maxMs=100，errno=EAGAIN，eintr=0；批 152 各段 intr 亦恒为 0
// ——等待位的掩码含着 SIGUSR1，运行时的线程控制信号唤不醒它）。这段重试纯属防御。
let EINTR: Int32 = 4
let CLOCK_MONOTONIC: Int32 = 1
// 无限等待形式（timeoutNs<=0）单次调用里最多容忍多少次 EINTR 打断，超过就交回调用方
// 重新核对状态（组长/终止标记），避免运行时信号风暴把等待位变成活锁。
let WaitRetries: Int64 = 1024

// pthread_sigmask 的 how（asm-generic/signal.h，Linux/u64 全平台同值）。
let SIG_BLOCK: Int32 = 0
let SIG_UNBLOCK: Int32 = 1

// sigaction 的 disposition 取值（glibc/bionic 同为函数指针的低位置）。
let SIG_DFL: Int64 = 0
let SIG_IGN: Int64 = 1
// glibc struct sigaction 是 8+128+4(+4)+8 = 152 字节，bionic 是 8+8+8+8 = 32 字节；
// 两者的首字都是 handler，所以这里按 glibc 尺寸给零值数组，只填首字。
let SIGACTION_WORDS: Int64 = 24

// 上游 main.go 只用到这三个；SIGUSR2 供回归测试用（不碰真实终止语义）。
// SIGUSR1 也定义了常量，但**任何地方都不要用它做屏蔽/等待/Ignore 实验**：头注释里的 SigCgt
// 实证它是仓颉运行时的线程控制信号，Ignore()/Default() 会直接把运行时的 handler 踩掉。
// 要验证"默认动作兜底"用 SIGUSR2。
public let SIGHUP: Int64 = 1
public let SIGINT: Int64 = 2
public let SIGUSR1: Int64 = 10
public let SIGUSR2: Int64 = 12
public let SIGTERM: Int64 = 15

// glibc sigset_t 是 128 字节（_NSIG=64 + 内部冗余），bionic 只需 16 字节；
// 按最大的 glibc 尺寸分配，多出来的部分 libc 不会碰。
let SIGSET_WORDS: Int64 = 16

public class SignalSet {
    let sigs: Array<Int64>
    let words: Array<Byte>
    public let valid: Bool
    public let count: Int64
    // 是否处于"应当屏蔽"状态：Block() 置真、Unblock() 置假；Wait() 只在这个前提下自愈
    var masking: Bool = false
    // 最近一次成功 Block() 所在的 OS 线程身份（仅诊断用，判定一律走内核真实掩码）
    var maskThread: UInt64 = 0
    // "**此刻**正挂在 sig*wait 上"的 OS 线程身份，Wait 返回即清零（仅诊断/回归注入用，见 ParkThread）
    var parkThread: UInt64 = 0
    // Wait() 自愈次数：任务在让位点被换到另一个 OS 线程、掩码不在当前线程上的实测次数
    var strands: Int64 = 0
    // Wait() 被 handler 打断（EINTR）后原地续等的次数（诊断用）
    var interrupts: Int64 = 0
    // 是否曾在"线程组组长"上贴过掩码（粘滞，见 LeaderMasked 注释）
    var leaderMasked: Bool = false

    public init(sigs: Array<Int64>) {
        this.sigs = sigs
        this.words = Array<Byte>(SIGSET_WORDS * 8, repeat: 0)
        var ok = false
        var n: Int64 = 0
        let slab = TinySlabPool.Borrow()
        try {
            let sp = unsafe { CPointer<UInt64>(slab.ptr) }
            if (unsafe { sigemptyset(sp) } == 0) {
                ok = true
                for (s in sigs) {
                    if (unsafe { sigaddset(sp, Int32(s)) } != 0) {
                        ok = false
                    } else {
                        n = n + 1
                    }
                }
            }
            CopyRawToArray(slab.ptr, this.words, 0, SIGSET_WORDS * 8)
        } finally {
            TinySlabPool.Release(slab)
        }
        this.valid = ok && n > 0
        this.count = n
    }

    /// 含某个信号（sigismember 原样返回，用于断言构造结果）。
    public func Has(sig: Int64): Bool {
        if (!this.valid) {
            return false
        }
        let slab = TinySlabPool.Borrow()
        try {
            CopyArrayToRaw(this.words, 0, slab.ptr, SIGSET_WORDS * 8)
            let sp = unsafe { CPointer<UInt64>(slab.ptr) }
            return unsafe { sigismember(sp, Int32(sig)) } == 1
        } finally {
            TinySlabPool.Release(slab)
        }
    }

    /// 屏蔽：此后本线程（以及本线程 clone 出的线程）收到的这些信号不会触发默认动作，
    /// 而是挂起等待 sigwaitinfo/sigtimedwait 取走。同时把"应当屏蔽"记下来，交给 Wait() 自愈。
    public func Block(): Bool {
        let ok = applyMask(SIG_BLOCK)
        if (ok) {
            this.masking = true
            this.maskThread = CurrentThread()
            // 粘滞：组长线程一旦屏蔽过就一直是屏蔽状态（本端没人 Unblock 它），所以只要有一次
            // Block 落在组长线程上，进程级投递就不会在入队前被 sig_ignored() 丢掉。
            if (IsLeaderThread()) {
                this.leaderMasked = true
            }
        }
        ok
    }

    /// 本集合是否曾在"线程组组长"上成功屏蔽过——进程级信号能否入队的决定性条件。
    /// 内核 __group_send_sig_info 只对组长做 sig_ignored() 判定与 signal_wake_up()：
    /// 组长未屏蔽 + 处置 SIG_IGN => kill(pid,sig) 直接丢弃，任何等待位都收不到
    /// （sigwake_probe 的 workerign 模式实测 result=-11 空转到超时；组长已屏蔽时同探针的
    /// worker 模式能收到——但那是在纯 C 进程里，仓颉进程里等待位还得本身就站在组长线程上，
    /// 见头部第 6 条）。所以调用方要在进程刚启动、主任务还确定在组长线程上
    /// 时先 ArmSignals() 贴一次掩码，之后的 Wait() 自愈只负责"等待位也屏蔽"。
    public func LeaderMasked(): Bool {
        this.leaderMasked
    }

    /// 解除屏蔽（回归测试收尾用：测试进程不该长期带着被屏蔽的 SIGTERM）。
    public func Unblock(): Bool {
        let ok = applyMask(SIG_UNBLOCK)
        if (ok) {
            this.masking = false
            this.maskThread = UInt64(0)
            if (IsLeaderThread()) {
                this.leaderMasked = false
            }
        }
        ok
    }

    /// 当前 OS 线程对集合内信号的真实屏蔽位（sigset_t 低 64 位，信号 n 对应位 n-1）。
    /// 直接问内核：pthread_sigmask(how, set=NULL, old) 只回读不修改。这是唯一可信的判定依据
    /// ——掩码可能在别处被改，任务也可能换了线程，"记住的 pthread_self 相等"并不等价于"已屏蔽"。
    public func MaskBits(): UInt64 {
        if (!this.valid) {
            return UInt64(0)
        }
        let slab = TinySlabPool.Borrow()
        try {
            let sp = unsafe { CPointer<UInt64>(slab.ptr) }
            unsafe { pthread_sigmask(SIG_BLOCK, CPointer<UInt64>(), sp) }
            return unsafe { CPointer<UInt64>(slab.ptr).read() }
        } finally {
            TinySlabPool.Release(slab)
        }
    }

    /// 集合里的每个信号是否都屏蔽在"当前 OS 线程"上（判定走内核真实掩码）。
    public func MaskedHere(): Bool {
        if (!this.valid) {
            return false
        }
        bitsMasked(this.MaskBits())
    }

    func bitsMasked(bits: UInt64): Bool {
        var all = true
        for (s in this.sigs) {
            // 只覆盖 1..64；越界编号（实时信号高位）一律视为未屏蔽，宁可多补一次
            if (s < 1 || s > 64 || (bits & (UInt64(1) << UInt64(s - 1))) == UInt64(0)) {
                all = false
            }
        }
        all
    }

    /// Wait() 自愈过多少次（>0 说明任务确实换过 OS 线程；entry 的泵用它解释"信号偶尔迟到"）。
    public func Strands(): Int64 {
        this.strands
    }

    /// 等待位被 handler 打断（EINTR）后原地续等的累计次数（诊断用）。
    public func Interrupts(): Int64 {
        this.interrupts
    }

    /// **当前**正挂在 sig*wait 上的 OS 线程身份（pthread_self 的值；没挂在等待位上时是 0）。
    /// 存在的理由：进程级信号必须先过"线程组组长"那道闸门（头部第 5、6、7 条），回归里要
    /// 单独验"等待位本身收到信号之后的行为"（命中计数、busy 合并、终止收尾），就必须绕开
    /// 这道闸门——用 pthread_kill 定向投给这条正占等待位的线程即可（信号直接进它的私有
    /// pending 队列，不看组长脸色）。取值紧贴 FFI 且在 Wait 内完成，中间没有让位点，
    /// 所以"记下的线程"就是"真的挂上去等的线程"；探针 probe13 的 C 段实测：占等待位期间
    /// 任务被裸 FFI 钉死在这条线程上（16 轮 0 次换线程），因此这个值在整个等待片内有效。
    /// Wait 一返回就清零——**这个值不能提前抄下来攒着用**：线程一旦离开等待位就可能换人接手，
    /// 甚至被运行时回收（pthread_kill 拿到 ESRCH）。批 152 的回归就因为抄过 `CurrentThread()`
    /// 再投，实测到"突发 HUP 三个全丢 => 合并语义断言崩"和"pthread_kill 直接失败"两种 flake。
    public func ParkThread(): UInt64 {
        this.parkThread
    }

    // 自愈所需的三段裸 FFI 由 Wait() 直接串起来（见 Wait 注释）：回读掩码 -> 必要时补屏蔽
    // -> sig*wait。中间不夹任何 Cangjie 级调用，避免又冒出新的让位点。

    /// 给集合内信号装 SIG_IGN：这是"死不了"的那一半，屏蔽+等待位只保证"收得到"。
    /// 运行时线程的掩码是 [PIPE]（不受我们控制），主线程不在等待位的极小窗口里信号会被投到
    /// 它们那里——SIG_DFL 直接把整个进程打死，SIG_IGN 只是把这一次丢掉。
    /// 主线程 blocked 含该信号且占住等待位时不受影响（内核 sig_ignored() 看 real_blocked）。
    public func Ignore(): Bool {
        setDisposition(SIG_IGN)
    }

    /// 恢复 SIG_DFL（回归测试收尾用，别把处置方式留给同进程的后续用例）。
    public func Default(): Bool {
        setDisposition(SIG_DFL)
    }

    func setDisposition(handler: Int64): Bool {
        if (!this.valid) {
            return false
        }
        let slab = TinySlabPool.Borrow()
        var ok = true
        try {
            var z: Int64 = 0
            while (z < SIGACTION_WORDS * 8) {
                unsafe { (slab.ptr + z).write(UInt8(0)) }
                z += 1
            }
            var hb = handler
            var k: Int64 = 0
            while (k < 8) {
                unsafe { (slab.ptr + k).write(UInt8(hb & 0xff)) }
                hb = hb >> 8
                k += 1
            }
            let ap = unsafe { CPointer<UInt64>(slab.ptr) }
            for (s in this.sigs) {
                // 只处理真正进了集合的那些（sigaddset 失败的不必、也不该改处置）
                if (this.Has(s) && unsafe { sigaction(Int32(s), ap, CPointer<UInt64>()) } != 0) {
                    ok = false
                }
            }
        } finally {
            TinySlabPool.Release(slab)
        }
        ok
    }

    func applyMask(how: Int32): Bool {
        if (!this.valid) {
            return false
        }
        let slab = TinySlabPool.Borrow()
        try {
            CopyArrayToRaw(this.words, 0, slab.ptr, SIGSET_WORDS * 8)
            let sp = unsafe { CPointer<UInt64>(slab.ptr) }
            let r = unsafe { pthread_sigmask(how, sp, CPointer<UInt64>()) }
            return r == 0
        } finally {
            TinySlabPool.Release(slab)
        }
    }

    /// 同步等待集合内的信号。timeoutNs<=0 表示无限等待；只有"到点没信号"才返回 None。
    ///
    /// 进 sig*wait 之前先在"执行这次调用的 OS 线程"上核对并就地补齐屏蔽位：掩码是线程属性，
    /// 仓颉任务在让位点之后会被换到别的线程，旧掩码就搁浅了；此时内核的 sig_ignored() 只查
    /// 线程组组长，组长带着 SIG_IGN 且没屏蔽 => 信号在入队前就被丢弃（SIGHUP 静默失效、
    /// SIGTERM 也杀不掉）；组长屏蔽了 => 能入队，但唤醒的是"第一个不屏蔽它的线程"（某个运行时
    /// 线程），它按 SIG_IGN 就地吃掉，等待位照样收不到——除非占等待位的这条线程就是组长
    /// （头部第 6 条，先钉住由调用方的 SignalPump.WarmUp 负责、有界让位重join由 Poll 兜底）。
    /// 三段裸 FFI 连续排列、中间不放任何 Cangjie 调用，这样"查掩码的那条线程"就是"等待的那条线程"。
    ///
    /// EINTR 要自己吞掉重试（本环境实测打不断，见 EINTR 处注释，纯属防御）：等待位一旦被打断就
    /// 直接返回 None 的话，调用方的"100ms 等待片"会退化成空转（每轮重新查掩码、重新贴，白烧 CPU，
    /// 而且两次 Poll 之间的空窗被放大成 Poll 总时长）。所以这里记一个绝对截止点，被打断就
    /// 用剩余时间继续等；无限等待形式则最多容忍 WaitRetries 次打断，超过就交回调用方重新核对状态。
    public func Wait(timeoutNs!: Int64 = 0): Option<Int64> {
        if (!this.valid) {
            return None
        }
        let deadline = if (timeoutNs > 0) {
            MonotonicNs() + timeoutNs
        } else {
            Int64(0)
        }
        let sw = TinySlabPool.Borrow()
        let si = TinySlabPool.Borrow()
        let sp = TinySlabPool.Borrow()
        let st = TinySlabPool.Borrow()
        var result: Option<Int64> = None
        var healed = false
        var tries: Int64 = 0
        var keepGoing = true
        try {
            CopyArrayToRaw(this.words, 0, sw.ptr, SIGSET_WORDS * 8)
            let swp = unsafe { CPointer<UInt64>(sw.ptr) }
            let sip = unsafe { CPointer<UInt64>(si.ptr) }
            let spp = unsafe { CPointer<UInt64>(sp.ptr) }
            while (keepGoing) {
                if (this.masking) {
                    let read = unsafe { pthread_sigmask(SIG_BLOCK, CPointer<UInt64>(), spp) } == 0
                    var masked = read
                    if (masked) {
                        // 就地用 sigismember 判（不回读数组元素：那要先结束借用，中间可能又让位）
                        for (s in this.sigs) {
                            if (unsafe { sigismember(spp, Int32(s)) } != 1) {
                                masked = false
                            }
                        }
                    }
                    if (!masked) {
                        healed = unsafe { pthread_sigmask(SIG_BLOCK, swp, CPointer<UInt64>()) } == 0
                    }
                }
                var r: Int32 = -1
                var e: Int32 = 0
                if (timeoutNs <= 0) {
                    // 取值紧贴 sig*wait：这中间只有裸 FFI 和局部赋值，没有让位点，
                    // 所以记下来的就是"真的挂上去等信号的那条线程"（见 ParkThread）。
                    this.parkThread = unsafe { pthread_self() }
                    r = unsafe { sigwaitinfo(swp, sip) }
                    e = unsafe { ErrnoNow() }
                } else {
                    let left = deadline - nowNsInto(st.ptr)
                    if (left <= 0) {
                        keepGoing = false
                    } else {
                        let tptr = unsafe { CPointer<Int64>(st.ptr) }
                        unsafe { tptr.write(left / 1000000000) }
                        unsafe { (tptr + 1).write(left % 1000000000) }
                        this.parkThread = unsafe { pthread_self() }
                        r = unsafe { sigtimedwait(swp, sip, tptr) }
                        e = unsafe { ErrnoNow() }
                    }
                }
                if (r > 0) {
                    result = Some(Int64(r))
                    keepGoing = false
                } else if (e == EINTR && tries < WaitRetries) {
                    tries = tries + 1
                    this.interrupts = this.interrupts + 1
                } else {
                    keepGoing = false
                }
            }
        } finally {
            TinySlabPool.Release(st)
            TinySlabPool.Release(sp)
            TinySlabPool.Release(si)
            TinySlabPool.Release(sw)
        }
        if (healed) {
            this.strands = this.strands + 1
            this.maskThread = CurrentThread()
        }
        // 离开等待位就把身份清零：ParkThread() 于是表示"**此刻**正挂在 sig*wait 上的线程"，
        // 而不是"最近一次挂过的线程"。回归注入靠这一点判定能不能定向投（见 ParkThread 注释）。
        this.parkThread = UInt64(0)
        result
    }
}

/// 当前线程最近一次 FFI 失败留下的 errno（必须在 FFI 之后立刻调，中间不能有别的 libc 调用）。
func ErrnoNow(): Int32 {
    unsafe { __errno_location().read() }
}

func nowNsInto(p: CPointer<UInt8>): Int64 {
    let tp = unsafe { CPointer<Int64>(p) }
    let _ = unsafe { clock_gettime(CLOCK_MONOTONIC, tp) }
    let s = unsafe { tp.read() }
    let n = unsafe { (tp + 1).read() }
    return s * 1000000000 + n
}

/// 单调时钟（纳秒）。只用于给 Wait 划绝对截止点，不受挂钟调整影响。
public func MonotonicNs(): Int64 {
    let slab = TinySlabPool.Borrow()
    try {
        return nowNsInto(slab.ptr)
    } finally {
        TinySlabPool.Release(slab)
    }
}

/// 给本进程发信号（等价 Go 测试里的 syscall.Kill(os.Getpid(), ...)）。
public func SelfSignal(sig: Int64): Bool {
    let pid = unsafe { getpid() }
    unsafe { kill(pid, Int32(sig)) } == 0
}

/// 定向投给某个 OS 线程（只给回归看门狗用）。与 SelfSignal 的区别：pthread_kill 走
/// send_signal 到该线程的私有 pending，绕开"只对组长做 sig_ignored() 判定"这条丢弃路径。
public func SignalThread(tid: UInt64, sig: Int64): Bool {
    tid != UInt64(0) && unsafe { pthread_kill(tid, Int32(sig)) } == 0
}

/// 本进程 pid（日志与回归用）。
public func SelfPid(): Int64 {
    Int64(unsafe { getpid() })
}

/// 当前 OS 线程的内核 tid。tid == pid 说明这条线程就是**线程组组长**：内核投递进程定向
/// 信号时只对组长做 sig_ignored() 判定和唤醒，所以"组长有没有屏蔽这个信号"决定了信号是
/// 入队还是被丢弃（sigwake_probe 的 worker/workerign 两种模式实测分别得到"收到"和"入队即丢"）。
public func SelfTid(): Int64 {
    Int64(unsafe { gettid() })
}

/// 当前调用是否发生在线程组组长上（早于任何让位点调用它才能可靠地拿到 true）。
public func IsLeaderThread(): Bool {
    SelfTid() == SelfPid()
}

/// 当前 OS 线程身份（pthread_self，仅作相等性比较用；不解释其数值）。
public func CurrentThread(): UInt64 {
    unsafe { pthread_self() }
}

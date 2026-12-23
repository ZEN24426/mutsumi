package ohos_embed_tests

// mutsumi v1.0.0-rc2 嵌入式口子验证（对照 CLASHIC/docs/mutsumi-ohos-gaps.md）。
// 用外部 pipe 模拟宿主 VPN fd：owns=false 的 Start→Stop 必须毫秒级唤醒退出，
// 且退出后外部 fd 仍有效（内核绝不 close 宿主交给它的 fd）。

import std.collection.ArrayList
import std.fs
import std.sync.AtomicInt64
import std.time.DateTime

import mortis_ctl.hub.entry.{EmbedController, EmbedState, Main}
import mortis_ctl.hub.executor
import mutsumi_contract.constant
import mutsumi_core.component.tun
import mutsumi_core.tunnel
import mutsumi_inbound.listener
import mutsumi_inbound.listener.config as LC

@C
foreign func pipe(fds: CPointer<UInt8>): Int32

@C
foreign func fcntl(fd: Int32, cmd: Int32): Int32

@C
foreign func write(fd: Int32, buf: CPointer<UInt8>, count: IntNative): IntNative

@C
foreign func close(fd: Int32): Int32

var failures = 0

func check(name: String, cond: Bool): Unit {
    if (cond) {
        println("PASS ${name}")
    } else {
        println("FAIL ${name}")
        failures = failures + 1
    }
}

// fdValid：F_GETFD(1) 探测 fd 是否仍被本进程持有（被误关则 -1/EBADF）。
func fdValid(fd: Int32): Bool {
    return unsafe { fcntl(fd, 1) } >= 0
}

func newPipeFds(): (Int32, Int32) {
    let b = Array<Byte>(8, repeat: 0)
    let h = unsafe { acquireArrayRawData(b) }
    let rc = unsafe { pipe(h.pointer) }
    unsafe { releaseArrayRawData(h) }
    if (rc != 0) {
        throw Exception("pipe failed: ${rc}")
    }
    var r: Int64 = 0
    var w: Int64 = 0
    for (i in 0..4) {
        r = r | (Int64(b[i]) << (8 * i))
        w = w | (Int64(b[4 + i]) << (8 * i))
    }
    (Int32(r), Int32(w))
}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func waitUntil(cond: () -> Bool, budgetMs: Int64): Bool {
    var waited: Int64 = 0
    while (!cond()) {
        if (waited >= budgetMs) {
            return false
        }
        sleep(Duration.millisecond * 5)
        waited = waited + 5
    }
    return true
}

// T1：FdTun(owns=false)。数据路径可用；Close 毫秒级唤醒阻塞读；外部 fd 不被关闭。
func testFdTunWake(): Unit {
    let (rfd, wfd) = newPipeFds()
    let io = tun.FdTun(rfd, owns: false)
    // 先灌 4 字节，同步 Read 应经 poll→read 正常取回（证明 poll 化没弄坏数据路径）
    let seed = Array<Byte>(4, repeat: 42)
    let sh = unsafe { acquireArrayRawData(seed) }
    let sn = unsafe { write(wfd, sh.pointer, 4) }
    unsafe { releaseArrayRawData(sh) }
    let buf = Array<Byte>(4096, repeat: 0)
    let (dn, derr) = io.Read(buf, 0, 4096)
    check("T1a 有数据时 Read 正常返回（写端=${sn}）", dn == 4 && derr.isNone() && buf[0] == 42)
    // 再挂一个空转读，Close 应毫秒级唤醒它
    let done = AtomicInt64(0)
    let elapsed = AtomicInt64(0)
    spawn {
        let t0 = nowMs()
        let (_, err) = io.Read(buf, 0, 4096)
        elapsed.store(nowMs() - t0)
        if (err.isSome()) {
            done.store(1)
        }
    }
    sleep(Duration.millisecond * 100) // 让纤程进 poll
    io.Close()
    let woke = waitUntil({ => done.load() == 1 }, 2000)
    check("T1b Close 唤醒阻塞读并返回错误", woke)
    check("T1c 唤醒延迟 ${elapsed.load()}ms < 1000ms", elapsed.load() < 1000)
    check("T1d 外部 fd 未被 Close 关闭（owns=false）", fdValid(rfd))
    let (n2, e2) = io.Read(buf, 0, 4096)
    check("T1e Close 后再 Read 立即 EOF", n2 == 0 && e2.isSome())
    let (n3, e3) = io.Write(seed, 0, 4)
    check("T1f Close 后 Write 明确报错不悬住", n3 == 0 && e3.isSome())
    unsafe {
        close(rfd)
        close(wfd)
    }
}

// T2：TunEngine + owns=false 外部 fd：Stop 后读循环必须证明退出（Exited）。
func testEngineStopWake(): Unit {
    let (rfd, wfd) = newPipeFds()
    let io = tun.FdTun(rfd, owns: false)
    let eng = tun.TunEngine(io, { u: tun.UdpDatagram =>
        let _ = u
        None
    })
    eng.Start()
    sleep(Duration.millisecond * 100)
    check("T2a Stop 之前读循环未退出", !eng.Exited())
    let t0 = nowMs()
    eng.Stop()
    let exited = waitUntil({ => eng.Exited() }, 2000)
    check("T2b Stop 后读循环 ${nowMs() - t0}ms 内退出", exited)
    check("T2c 外部 fd 仍有效", fdValid(rfd))
    unsafe {
        close(rfd)
        close(wfd)
    }
}

// T3：listener.StartTunWithFd → StopTun/StopTunAndWait（G-1/G-3 收口）。
func testListenerStopTun(): Unit {
    let (rfd, wfd) = newPipeFds()
    let err = listener.StartTunWithFd(rfd, tunnel.Tunnel)
    check("T3a StartTunWithFd 成功", err.isNone())
    check("T3b TunActive=true", listener.TunActive())
    check("T3c 注入 fd 已登记（G-2）", listener.InjectedTunFd() == rfd)
    let t0 = nowMs()
    let clean = listener.StopTunAndWait(2000)
    check("T3d StopTunAndWait 证明纤程退出（${nowMs() - t0}ms）", clean)
    check("T3e TunActive=false", !listener.TunActive())
    check("T3f 停止后外部 fd 仍有效未被关闭", fdValid(rfd))
    check("T3g 停止后注入记账清零", listener.InjectedTunFd() == 0)
    // VPN 扩展重连：换 fd 再启再停，旧 fd 全程无损
    let (rfd2, wfd2) = newPipeFds()
    let err2 = listener.StartTunWithFd(rfd2, tunnel.Tunnel)
    check("T3h 换代注入新 fd 成功", err2.isNone() && listener.InjectedTunFd() == rfd2)
    check("T3i 换代后旧 fd 依然有效", fdValid(rfd))
    check("T3j 第二次停止同样验证退出", listener.StopTunAndWait(2000) && fdValid(rfd2))
    unsafe {
        close(rfd)
        close(wfd)
        close(rfd2)
        close(wfd2)
    }
}

// T4：G-2 双路径冲突裁决——注入 fd 优先于 tun.file-descriptor；无注入时配置路径不变。
func testInjectPrecedence(): Unit {
    let (a_r, a_w) = newPipeFds()
    let (b_r, b_w) = newPipeFds()
    let err = listener.StartTunWithFd(a_r, tunnel.Tunnel)
    check("T4a 注入 fdA 成功", err.isNone() && listener.InjectedTunFd() == a_r)
    let conf = LC.Tun()
    conf.Enable = true
    conf.FileDescriptor = Int64(b_r)
    listener.ReCreateTun(conf, tunnel.Tunnel)
    check("T4b reload 后仍以注入 fdA 为准（G-2）", listener.InjectedTunFd() == a_r && listener.TunActive())
    check("T4c G-2 重建后停止验证退出", listener.StopTunAndWait(2000))
    check("T4d 两个外部 fd 均有效", fdValid(a_r) && fdValid(b_r))
    // 注入被 StopTun 清零后，配置 file-descriptor 路径保持既有行为（向后兼容）
    listener.ReCreateTun(conf, tunnel.Tunnel)
    check("T4e 无注入时配置 fd 路径照常工作", listener.TunActive() && listener.InjectedTunFd() == 0)
    check("T4f 配置 fd 路径停止干净（fdB 未被关闭）", listener.StopTunAndWait(2000) && fdValid(b_r))
    unsafe {
        close(a_r)
        close(a_w)
        close(b_r)
        close(b_w)
    }
}

func stName(s: EmbedState): String {
    return match (s) {
        case EmbedState.Idle => "idle"
        case EmbedState.Starting => "starting"
        case EmbedState.Running => "running"
        case EmbedState.Failed => "failed"
        case EmbedState.Stopping => "stopping"
        case EmbedState.Stopped => "stopped"
    }
}

// T5–T9：嵌入式非阻塞生命周期（gaps B-1/B-2/B-3/B-5/B-6/B-8）。
func testEmbedLifecycle(): Unit {
    // 隔离 HOME：B-7 口径（fakeip 缓存等写盘都落在沙箱目录）
    let home = "/tmp/mutsumi-embed-test-home"
    try {
        fs.Directory.create(home, recursive: true)
    } catch (e: Exception) {
        println("note: create home: ${e.message}")
    }
    constant.Path.SetHomeDir(home)

    let cfg1 = "mixed-port: 0\nlog-level: silent\n".toArray()
    let ctl = EmbedController()
    check("T5a 初始态 idle", stName(ctl.State()) == "idle")
    let t0 = nowMs()
    let serr = ctl.Start(configBytes: cfg1)
    let dt = nowMs() - t0
    check("T5b Start 立即返回（${dt}ms，非阻塞、不 ArmSignals）", serr.isNone() && dt < 50)
    check("T5c Start 在途态 starting", stName(ctl.State()) == "starting" || stName(ctl.State()) == "running")
    let ready = ctl.WaitReady(8000)
    check("T5d WaitReady 装配落地", ready)
    if (let Some(e) <- ctl.LastError()) {
        println("note: start lastError=${e}")
    }
    check("T5e 状态 running", stName(ctl.State()) == "running")
    // 重复 Start 必须被拒（B-3 单实例语义）
    let dup = ctl.Start(configBytes: cfg1)
    check("T5f Running 态重复 Start 被拒", dup.isSome())
    // Reload：非阻塞提交
    let cfg2 = "mixed-port: 0\nlog-level: silent\nprofile:\n  store-selected: false\n".toArray()
    let rerr = ctl.Reload(cfg2)
    check("T6a Reload 立即返回", rerr.isNone())
    let ready2 = ctl.WaitReady(8000)
    check("T6b Reload 完成且仍 running", ready2 && stName(ctl.State()) == "running")
    let lerr = ctl.LastError()
    if (let Some(e) <- lerr) {
        println("note: reload lastError=${e}")
    }
    check("T6c Reload 无错误", lerr.isNone())
    // Stop：收尾清单 + 可证项（B-6）
    let stopRcpt = ctl.Stop()
    if (let Some(e) <- stopRcpt) {
        println("note: stop rcpt=${e.message}")
    }
    check("T7a Stop 收据干净（可证项全证毕）", stopRcpt.isNone())
    check("T7b 状态 stopped", stName(ctl.State()) == "stopped")
    check("T7c Stop 幂等（二次调用直接成功）", ctl.Stop().isNone())
    check("T7d tun 已停", !listener.TunActive())
    // Reload 在 stopped 态必须被拒
    check("T8a Stopped 态 Reload 被拒", ctl.Reload(cfg1).isSome())
    // B-3：同进程第二实例必须 throw
    let second = try {
        let _ = EmbedController()
        false
    } catch (e: Exception) {
        true
    }
    check("T8b 第二实例被拒（B-3 单实例）", second)

    // T11：B-5 端到端——"tun 启用 + iptables 启用"冲突组合在嵌入式下
    // 必须只记错误、绝不杀死宿主进程（旧行为：env.exit(2) 直接带走宿主）。
    let badCfg = "mixed-port: 0\nlog-level: silent\ntun:\n  enable: true\n  auto-route: false\niptables:\n  enable: true\n".toArray()
    let serr2 = ctl.Start(configBytes: badCfg)
    check("T11a Stopped 态再 Start（冷启口径）立即返回", serr2.isNone())
    let ready3 = ctl.WaitReady(8000)
    check("T11b 冲突配置未杀死进程（嵌入式无 env.exit(2)）", ready3)
    if (let Some(e) <- executor.LastIptablesFailure()) {
        println("note: iptables failure recorded: ${e}")
    }
    check("T11c iptablesFailed 只记错误（LastIptablesFailure 有值）", executor.LastIptablesFailure().isSome())
    check("T11d 之后仍可干净停止", ctl.Stop().isNone() && stName(ctl.State()) == "stopped")
}

// T9：iptables P1 缝——注入 runner 后零真实进程执行；总闸关闭安全降级。
var iptLog = ArrayList<String>()

func fakeNetCmd(args: Array<String>): (Bool, String) {
    var s = ""
    for (a in args) {
        s = s + " " + a
    }
    iptLog.add(s)
    return (true, "")
}

func testIptablesSeam(): Unit {
    executor.SetNetCmdRunner(fakeNetCmd)
    executor.SetNetfilterAllowed(true)
    iptLog = ArrayList<String>()
    let err = executor.setTProxyIPTables("lo", [], 7893, true, 15353)
    check("T9a 注入 runner 下装规则成功（返回 None）", err.isNone())
    check("T9b 命令全部走注入缝（${iptLog.size} 条）", iptLog.size > 20)
    check("T9c 探测 `iptables -V` 也走缝", iptLog.size > 0 && iptLog[0].contains("iptables -V"))
    var hasTproxy = false
    for (c in iptLog) {
        if (c.contains("TPROXY")) {
            hasTproxy = true
        }
    }
    check("T9d TPROXY 规则已记录", hasTproxy)
    let before = iptLog.size
    executor.cleanupTProxyIPTables()
    check("T9e 清理同样走缝", iptLog.size > before)
    executor.SetNetfilterAllowed(false)
    let after = iptLog.size
    let err2 = executor.setTProxyIPTables("lo", [], 7893, false, 0)
    check("T9f 总闸关闭 ⇒ 明确报错不执行", err2.isSome() && iptLog.size == after)
    executor.cleanupTProxyIPTables()
    check("T9g 总闸关闭 ⇒ 清理零外发", iptLog.size == after)
    executor.ResetNetCmdRunner()
    executor.SetNetfilterAllowed(true)
}

// T10：tun auto-route P1 缝——注入 runner 后无真实 shell；总闸关闭 ⇒ 零发令。
var tunLog = ArrayList<String>()

func fakeTunCmd(cmd: String): Int32 {
    tunLog.add(cmd)
    return 0
}

func testTunCmdSeam(): Unit {
    listener.SetTunCmdRunner(fakeTunCmd)
    listener.SetTunAutoSetup(true)
    tunLog = ArrayList<String>()
    let conf = LC.Tun()
    conf.Enable = true
    conf.AutoRoute = true
    conf.Device = "tun-embed-t10"
    listener.ReCreateTun(conf, tunnel.Tunnel)
    let opened = listener.TunActive()
    if (opened) {
        check("T10a auto-route 命令全部走注入缝（${tunLog.size} 条）", tunLog.size > 0)
        var hasRule = false
        for (c in tunLog) {
            if (c.contains("ip rule") || c.contains("ip -6 rule")) {
                hasRule = true
            }
        }
        check("T10b 策略路由命令被记录（未真跑）", hasRule)
    } else {
        check("T10a 无权限开 /dev/net/tun ⇒ 安全降级不崩且零发令", tunLog.size == 0)
    }
    let clean = listener.StopTunAndWait(2000)
    check("T10c 停止验证退出", clean)
    if (opened) {
        var hasDel = false
        for (c in tunLog) {
            if (c.contains(" del ")) {
                hasDel = true
            }
        }
        check("T10d teardown 也走缝", hasDel)
    }
    tunLog = ArrayList<String>()
    listener.SetTunAutoSetup(false)
    listener.ReCreateTun(conf, tunnel.Tunnel)
    check("T10e auto-route 总闸关闭 ⇒ 零外发命令", tunLog.size == 0)
    let clean2 = listener.StopTunAndWait(2000)
    check("T10f 关闭态停止依旧干净", clean2)
    listener.ResetTunCmdRunner()
    listener.SetTunAutoSetup(true)
}

// T12：红线 3 冒烟——独立 CLI 入口 Main(argv) 公开面与默认行为不受嵌入改动影响。
func testCliCompat(): Unit {
    let rc = Main(["mortis-cli", "-v"], block: false)
    check("T12 Main(-v) 返回 0（CLI 模板路径不变）", rc == 0)
}

main(): Int64 {
    testFdTunWake()
    testEngineStopWake()
    testListenerStopTun()
    testInjectPrecedence()
    testIptablesSeam()
    testTunCmdSeam()
    testEmbedLifecycle()
    testCliCompat()
    if (failures > 0) {
        println("OHOS_EMBED_TESTS: FAILED ${failures}")
        return 1
    }
    println("OHOS_EMBED_TESTS: ALL PASS")
    return 0
}

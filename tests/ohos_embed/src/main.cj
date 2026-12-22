package ohos_embed_tests

// mutsumi v1.0.0-rc2 嵌入式口子验证（对照 CLASHIC/docs/mutsumi-ohos-gaps.md）。
// 用外部 pipe 模拟宿主 VPN fd：owns=false 的 Start→Stop 必须毫秒级唤醒退出，
// 且退出后外部 fd 仍有效（内核绝不 close 宿主交给它的 fd）。

import std.sync.AtomicInt64
import std.time.DateTime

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

main(): Int64 {
    testFdTunWake()
    testEngineStopWake()
    testListenerStopTun()
    testInjectPrecedence()
    if (failures > 0) {
        println("OHOS_EMBED_TESTS: FAILED ${failures}")
        return 1
    }
    println("OHOS_EMBED_TESTS: ALL PASS")
    return 0
}

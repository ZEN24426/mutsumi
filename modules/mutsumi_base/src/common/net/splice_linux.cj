package mutsumi_base.common.net

// Linux splice(2) 零拷贝搬运的 FFI 与管道资源治理。
//
// 平台隔离：与 native_tcp.cj 同一口径——本文件只用 Linux 稳定的 splice/pipe2/
// fcntl 接口，常量取 asm-generic 值（x86_64 与 aarch64-linux/aarch64-linux-ohos
// 同值，交叉编译到 OHOS 不需要改这里）。1.2.1 没有可用的跨平台条件编译语法
// （#if / @CO[feature] / @if 实测全部被拒），所以隔离手段是"独立成文件"：
// 真要移植到非 Linux 目标时，剔除本文件并把 SpliceOn() 改成恒 false 即可，
// splice 的调用点只有 native_tcp.cj 的 SpliceInto 一处。
//
// 为什么必须治理管道：一根管道占 2 个 fd。256 并发 x 2 方向 = 512 根 = 1024 个
// fd，正好压在 zen 默认 nofile=1024 的软限制上，超了就是 EMFILE 起不来。
// 所以池有硬上限，取不到就回退堆外 slab 路径（慢一点但绝不出错）。
// 归还规则见 SplicePipePool.Put：只有 inPipe==0 且本次借用没出过 I/O 错的管道
// 才允许回池，其余一律当场 close 两根 fd——带着残留字节回池等于下一条连接串话。

import std.collection.ArrayList
import std.env
import std.sync.{AtomicInt64, Mutex}

@C
foreign func pipe2(fds: CPointer<Int32>, flags: Int32): Int32

@C
foreign func splice(fd_in: Int32, off_in: CPointer<Int64>, fd_out: Int32,
    off_out: CPointer<Int64>, len: UIntNative, flags: UInt32): IntNative

@C
foreign func fcntl(fd: Int32, cmd: Int32, arg: Int32): Int32

@C
foreign func sigaction(sig: Int32, act: CPointer<UInt64>, oldAct: CPointer<UInt64>): Int32

@C
foreign func malloc(size: UIntNative): CPointer<UInt8>

@C
foreign func free(ptr: CPointer<UInt8>): Unit

// O_* / F_SETPIPE_SZ（asm-generic；aarch64 与 x86_64 同值）
let spONonblock: Int32 = 2048 // 04000
let spOCloexec: Int32 = 524288 // 02000000
let spFSetpipeSz: Int32 = 1031

// SPLICE_F_*
let spFlagMove: UInt32 = 0x01
let spFlagNonblock: UInt32 = 0x02

// 单次 splice 的搬运量：64KiB = 16 页，等于管道默认容量，是堆外块（32KiB）的两倍。
let spChunk: Int64 = 512 * 1024

// 池上限（根数）。128 根 = 256 个 fd，叠加 256 并发 x 2 socket 仍在 nofile=1024 内。
let spPipeCap: Int64 = 128

// 尝试把单根管道扩到 512KiB；失败（EPERM/EINVAL 或超过 /proc/sys/fs/pipe-max-size）
// 就沿用内核默认 64KiB——只影响 syscall 次数，不影响正确性。
let spPipeBytes: Int32 = 512 * 1024

public class SplicePipe {
    public let r: Int32
    public let w: Int32
    // 管内已入未出的字节数。回池的唯一前提就是它归零。
    public var inPipe: Int64 = 0
    // 本次借用期间出过 I/O 错 ⇒ 内核侧状态不可信，绝不回池。
    public var dirty: Bool = false

    init(r: Int32, w: Int32) {
        this.r = r
        this.w = w
    }
}

// 进程级管道池：锁内只动表，pipe2/fcntl/close 全在锁外。
public class SplicePipePool {
    private let mu: Mutex = Mutex()
    private let idle: ArrayList<SplicePipe> = ArrayList<SplicePipe>()
    private var live: Int64 = 0
    public var rejected: Int64 = 0

    public init() {
    }

    // 取一根可用管道；池满或内核拒绝 ⇒ None（调用方回退堆外 slab 路径）。
    public func Take(): Option<SplicePipe> {
        mu.lock()
        if (idle.size > 0) {
            let p = idle.remove(at: idle.size - 1)
            mu.unlock()
            p.inPipe = 0
            p.dirty = false
            return Some(p)
        }
        let mayCreate = live < spPipeCap
        if (mayCreate) {
            live += 1
        } else {
            rejected += 1
        }
        mu.unlock()
        if (!mayCreate) {
            return None
        }
        let p = newSplicePipe()
        if (p.isNone()) {
            mu.lock()
            live -= 1
            mu.unlock()
        }
        return p
    }

    // 归还：干净且排空才进池，否则当场关闭。
    public func Put(p: SplicePipe): Unit {
        if (p.inPipe != 0 || p.dirty) {
            Discard(p)
            return
        }
        mu.lock()
        idle.add(p)
        mu.unlock()
    }

    // 弃用：关掉两根 fd 并扣掉在册数。任何异常退出路径都必须走这里，
    // 否则就是永久 fd 泄漏。
    public func Discard(p: SplicePipe): Unit {
        let _ = unsafe { close(p.r) }
        let _ = unsafe { close(p.w) }
        mu.lock()
        if (live > 0) {
            live -= 1
        }
        mu.unlock()
    }

    // 在册管道数（泄漏断言用：稳态应为 0）。
    public func Live(): Int64 {
        mu.lock()
        let n = live
        mu.unlock()
        return n
    }

    public func Cached(): Int64 {
        mu.lock()
        let n = Int64(idle.size)
        mu.unlock()
        return n
    }
}

public let SplicePipes: SplicePipePool = SplicePipePool()

// 同一根二进制做 A/B 的开关：设 MM_NO_SPLICE=1/true 即退回堆外 slab 路径。
// 只读一次环境变量，结果缓存在原子量里（0=未定 1=启用 2=关闭）。
let spSwitch: AtomicInt64 = AtomicInt64(0)

public func SpliceOn(): Bool {
    let cached = spSwitch.load()
    if (cached == 1) {
        return true
    }
    if (cached == 2) {
        return false
    }
    let v = match (env.getVariable("MM_NO_SPLICE")) {
        case Some(x) => x
        case None => ""
    }
    let off = v == "1" || v == "true" || v == "TRUE" || v == "True"
    spSwitch.store(if (off) { Int64(2) } else { Int64(1) })
    return !off
}

func newSplicePipe(): Option<SplicePipe> {
    // pipe2 需要一个能写 2 个 Int32 的地址。托管数组取不到地址（那是
    // acquireArrayRawData 的老路，本分支明令禁用），所以用 8 字节堆外临时块。
    let mem = unsafe { malloc(UIntNative(2 * 4)) }
    if (mem.isNull()) {
        return None
    }
    let fds = unsafe { CPointer<Int32>(mem) }
    let rc = unsafe { pipe2(fds, spONonblock | spOCloexec) }
    if (rc != 0) {
        unsafe { free(mem) }
        return None
    }
    let r = unsafe { fds.read() }
    let w = unsafe { (fds + 1).read() }
    unsafe { free(mem) }
    let _ = unsafe { fcntl(w, spFSetpipeSz, spPipeBytes) }
    return Some(SplicePipe(r, w))
}

// splice 往对端 socket 灌数据时，若对端已关，内核投递 SIGPIPE——splice(2) 没有
// MSG_NOSIGNAL 可用。实测本进程 SigIgn=0x4、SigCgt=0x10002，SIGPIPE(13) 两头都不占
// ⇒ 默认动作是**终止整个进程**。所以启用 splice 的前提是先把 SIGPIPE 置为忽略，
// 让它退化成正常的 EPIPE 返回。
//
// sigaction 是进程级 disposition，且本身幂等：每次建立 splice 方向前调一次
// （一个 syscall，相对 64KiB 的搬运量可忽略），换来的是"任何 splice 站点都必然
// 在 SIGPIPE 已忽略之后"，不依赖任何初始化顺序。
public func SpliceIgnoreSigpipe(): Bool {
    // glibc struct sigaction 152 字节、bionic 32 字节，首字都是 sa_handler；
    // 按 192 字节零值准备，只把首字写成 SIG_IGN(1)。堆外块，用完即还。
    let mem = unsafe { malloc(UIntNative(24 * 8)) }
    if (mem.isNull()) {
        return false
    }
    let words = unsafe { CPointer<UInt64>(mem) }
    var i: Int64 = 0
    while (i < 24) {
        unsafe { (words + i).write(UInt64(0)) }
        i += 1
    }
    unsafe { words.write(UInt64(1)) }
    let rc = unsafe { sigaction(13, words, CPointer<UInt64>()) }
    unsafe { free(mem) }
    return rc == 0
}

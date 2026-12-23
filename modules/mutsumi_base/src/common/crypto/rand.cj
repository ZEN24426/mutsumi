package mutsumi_base.common.crypto

import std.fs.{File, OpenMode}
import std.sync.{AtomicBool, AtomicOptionReference, Mutex}

/// 密码学随机字节：读 /dev/urandom（std.random 仅 Mersenne Twister 非密码学安全，不用于 IV/nonce）。
/// 对齐 Go crypto/rand.Read 语义。
///
/// 进程内延迟初始化、长期复用同一个只读句柄：旧写法每次调用都 open+read+close
/// /dev/urandom（实测 ~5.3µs/次），缓存 fd 后降到 ~0.5µs/次（Shadowsocks UDP 每包
/// 都要取 salt，是那条热路径最大的固定开销）。
/// 锁只保护「延迟打开 fd」这一次性动作；POSIX 保证 /dev/urandom 的并发 read 线程安全
/// 且无共享偏移状态，因此拿到句柄后直接在锁外读内核，不再让 8/16 并发在全局锁上串行。
/// 缓存句柄读失败/短读时不关闭它（可能仍有其他线程在使用），只回退到每调用 open 的旧路径。
/// 打开失败（受限环境）则置标志改走旧的每调用 open/read/close 路径，语义与改造前一致。
private let urandomLock = Mutex()
private let urandomFile = AtomicOptionReference<File>()
private let urandomDisabled = AtomicBool(false)

/// 把 out 读满并返回实际读到的字节数：循环补短读；read 抛错（EINTR 一类瞬时可重试
/// 错误）最多重试 8 次，仍不成功就返回短计数，由调用方回退/报错。
private func urandomFill(f: File, out: Array<Byte>): Int64 {
    let want = Int64(out.size)
    var got: Int64 = 0
    var retries: Int64 = 0
    while (got < want) {
        try {
            let n = f.read(out[got..want])
            if (n <= 0) {
                break
            }
            got = got + n
        } catch (e: Exception) {
            retries = retries + 1
            if (retries > 8) {
                break
            }
        }
    }
    got
}

// 取进程级只读句柄：无锁快路径命中，未初始化时加锁只打开一次。
private func acquireUrandom(): Option<File> {
    match (urandomFile.load()) {
        case Some(f) =>
            return Some(f)
        case None => ()
    }
    if (urandomDisabled.load()) {
        return None
    }
    urandomLock.lock()
    try {
        match (urandomFile.load()) {
            case Some(f) =>
                return Some(f)
            case None => ()
        }
        if (urandomDisabled.load()) {
            return None
        }
        try {
            let f = File("/dev/urandom", OpenMode.Read)
            urandomFile.store(Some(f))
            return Some(f)
        } catch (e: Exception) {
            urandomDisabled.store(true)
            return None
        }
    } finally {
        urandomLock.unlock()
    }
}

public func cryptoRand(n: Int64): Array<Byte> {
    if (n < 0) {
        throw IllegalArgumentException("cryptoRand: negative n")
    }
    if (n == 0) {
        return Array<Byte>(0, repeat: 0)
    }
    let out = Array<Byte>(n, repeat: 0)
    match (acquireUrandom()) {
        case Some(f) =>
            if (urandomFill(f, out) == n) {
                return out
            }
        case None => ()
    }
    var got: Int64 = 0
    let fb = File("/dev/urandom", OpenMode.Read)
    try {
        got = fb.read(out)
    } finally {
        fb.close()
    }
    if (got != n) {
        throw Exception("cryptoRand: urandom short read ${got}/${n}")
    }
    return out
}

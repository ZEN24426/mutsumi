package mutsumi_base.common.crypto

import std.fs.{File, OpenMode}
import std.sync.Mutex

/// 密码学随机字节：读 /dev/urandom（std.random 仅 Mersenne Twister 非密码学安全，不用于 IV/nonce）。
/// 对齐 Go crypto/rand.Read 语义。
///
/// 进程内延迟初始化、长期复用同一个只读句柄：旧写法每次调用都 open+read+close
/// /dev/urandom（实测 ~5.3µs/次），缓存 fd 后降到 ~0.5µs/次（Shadowsocks UDP 每包
/// 都要取 salt，是那条热路径最大的固定开销）。
/// 锁保护两件事：①延迟初始化的并发安全；②std.fs.File 本身不保证并发读安全。
/// 单次 read 极短（/dev/urandom 不阻塞），锁竞争可忽略。
/// 打开失败（受限环境）则置标志改走旧的每调用 open/read/close 路径，语义与改造前一致。
private let urandomLock = Mutex()
private var urandomFile: Option<File> = None
private var urandomDisabled = false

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

public func cryptoRand(n: Int64): Array<Byte> {
    if (n < 0) {
        throw IllegalArgumentException("cryptoRand: negative n")
    }
    if (n == 0) {
        return Array<Byte>(0, repeat: 0)
    }
    let out = Array<Byte>(n, repeat: 0)
    var ok = false
    urandomLock.lock()
    try {
        if (!urandomDisabled) {
            if (urandomFile.isNone()) {
                try {
                    urandomFile = Some(File("/dev/urandom", OpenMode.Read))
                } catch (e: Exception) {
                    urandomDisabled = true
                }
            }
            match (urandomFile) {
                case Some(f) =>
                    if (urandomFill(f, out) == n) {
                        ok = true
                    } else {
                        // 缓存句柄读失败/短读：丢弃并回退到每调用 open 的旧路径
                        try {
                            f.close()
                        } catch (e: Exception) {
                            ()
                        }
                        urandomFile = None
                    }
                case None => ()
            }
        }
    } finally {
        urandomLock.unlock()
    }
    if (ok) {
        return out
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

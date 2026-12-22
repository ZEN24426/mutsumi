package mutsumi_base.common.net

// std.net UnixSocket/UnixServerSocket → mihomo.net.Conn/Listener 适配。
// 用途：external-controller-unix 等（此前 route 以 [-] 报错）。

import std.net.{UnixServerSocket, UnixSocket, UnixSocketAddress}
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.io

// UnixAddr：Unix socket 路径地址。
public class UnixAddr <: Addr {
    public let Path: String

    public init(path: String) {
        this.Path = path
    }

    public func Network(): String {
        return "unix"
    }

    public func toString(): String {
        return Path
    }
}

// UnixConn：UnixSocket → net.Conn（read/write 切片语义 + deadline 近似）。
public class UnixConn <: Conn {
    private let sock: UnixSocket
    private let addr: Addr
    private let writeMux: Mutex

    public init(sock: UnixSocket, path: String) {
        this.sock = sock
        this.addr = UnixAddr(path)
        this.writeMux = Mutex()
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        let tmp = Array<Byte>(length, repeat: 0)
        try {
            let n = sock.read(tmp)
            if (n <= 0) {
                return (0, Some(io.EOFException()))
            }
            b[offset..(offset + n)] = tmp[0..n]
            return (n, None)
        } catch (e: Exception) {
            return (0, Some(e))
        }
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        writeMux.lock()
        try {
            if (offset == 0 && length == b.size) {
                sock.write(b)
            } else {
                let tmp = Array<Byte>(length, repeat: 0)
                tmp[0..length] = b[offset..(offset + length)]
                sock.write(tmp)
            }
            return (length, None)
        } catch (e: Exception) {
            return (0, Some(e))
        } finally {
            writeMux.unlock()
        }
    }

    public func Close(): Unit {
        try {
            sock.close()
        } catch (_: Exception) {
            ()
        }
    }

    public func LocalAddr(): Addr {
        return addr
    }

    public func RemoteAddr(): Addr {
        return addr
    }

    func setTimeout(t: Int64, write: Bool): Unit {
        let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
        let ms = if (t <= 0) { 0 } else if (t <= now) { 1 } else { t - now }
        let d = Duration.millisecond * ms
        try {
            if (write) {
                sock.writeTimeout = d
            } else {
                sock.readTimeout = d
            }
        } catch (_: Exception) {
            ()
        }
    }

    public func SetDeadline(t: Int64): Unit {
        setTimeout(t, false)
        setTimeout(t, true)
    }

    public func SetReadDeadline(t: Int64): Unit {
        setTimeout(t, false)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        setTimeout(t, true)
    }
}

// UnixListener：UnixServerSocket → net.Listener。
public class UnixListener <: Listener {
    private let srv: UnixServerSocket
    private let path: String

    public init(srv: UnixServerSocket, path: String) {
        this.srv = srv
        this.path = path
    }

    public func Accept(): Conn {
        let s = srv.accept()
        return UnixConn(s, path)
    }

    public func Addr(): AddrT {
        return UnixAddr(path)
    }

    public func Close(): Unit {
        try {
            srv.close()
        } catch (_: Exception) {
            ()
        }
    }
}

// ListenUnix：绑定并监听 Unix socket（调用方负责清理已存在的旧路径）。
public func ListenUnix(path: String): Listener {
    let srv = UnixServerSocket(bindAt: UnixSocketAddress(path))
    srv.bind()
    return UnixListener(srv, path)
}
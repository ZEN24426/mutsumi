package mutsumi_base.common.net

// std.net（Cangjie SDK 原生 socket）适配层：将 TcpSocket/UdpSocket/TcpServerSocket
// 包装为项目 net 包的 Conn/PacketConn/Listener 契约。
//
// std.net 关键语义（netprobe 实测，见记忆 cangjie-stdnet-api-semantics）：
//   - TcpServerSocket(bindAt:)/UdpSocket(bindAt:) 仅记录地址，须手动 bind() 才真绑定；
//     port 0 在 bind() 后自动分配，实际端口从 localAddress 读取。
//   - UdpSocket.receiveFrom(buf): (SocketAddress, Int64)——先 from 后 n。
//   - TcpSocket/UdpSocket 读写超时 prop：readTimeout/receiveTimeout 等 Option<Duration>。
//   - TcpSocket.bindToDevice（UdpSocket 无此成员）；SO_MARK 等经 setSocketOptionIntNative。

import std.net.{TcpSocket, TcpServerSocket, UdpSocket, SocketAddress, IPSocketAddress, IPAddress, SocketTimeoutException}
import std.sync.Mutex
import std.time.DateTime
import mutsumi_base.common.netip

// ---------------------------------------------------------------------------
// 地址转换
// ---------------------------------------------------------------------------

private func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// std.net 异常映射（netprobe 实测 2026-12-01）：
//   - TcpSocket.read 对端关闭返回 n==0 不抛异常 → 映射 (0, Some(EOFException))
//   - 读/写/连接/accept 超时抛 SocketTimeoutException → 映射 NetTimeoutException
//   - 其余异常原样透传

// 项目 UDPAddr → std.net IPSocketAddress
public func SysAddrFromUDPAddr(a: UDPAddr): IPSocketAddress {
    return IPSocketAddress(IPAddress.parse(a.IP.toString()), a.Port)
}

// std.net SocketAddress（remote/localAddress 可能为 None）→ 项目 UDPAddr；
// 非 IPSocketAddress（如 Unix）或 None 回退 0.0.0.0:0
public func UDPAddrFromSys(sa: Option<SocketAddress>): UDPAddr {
    match (sa) {
        case Some(sa) =>
            match (sa as IPSocketAddress) {
                case Some(ipsa) =>
                    return UDPAddr(netip.MustParseAddr(ipsa.address.toString()), ipsa.port)
                case None =>
                    return UDPAddr(netip.MustParseAddr("0.0.0.0"), 0)
            }
        case None =>
            return UDPAddr(netip.MustParseAddr("0.0.0.0"), 0)
    }
}

// Deadline（Unix 毫秒，0 清除）→ std.net Option<Duration> 超时
func sysDeadlineToTimeout(t: Int64): Option<Duration> {
    if (t == 0) {
        return None
    }
    let remain = t - nowMs()
    if (remain <= 0) {
        return Some(Duration.millisecond)
    }
    return Some(Duration.millisecond * remain)
}

// ---------------------------------------------------------------------------
// TCP 流连接（TcpSocket → Conn）
// ---------------------------------------------------------------------------

public class SysTCPConn <: Conn {
    public let sock: TcpSocket

    public init(sock: TcpSocket) {
        this.sock = sock
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        try {
            var n: Int64 = 0
            // std.net read 无 offset/length；快路径直读，慢路径精确分配
            if (offset == 0 && length == buffer.size) {
                n = sock.read(buffer)
            } else {
                let tmp = Array<Byte>(length, repeat: 0)
                n = sock.read(tmp)
                for (i in 0..n) {
                    buffer[offset + i] = tmp[i]
                }
            }
            if (n == 0) {
                // 对端关闭（netprobe 实测：std.net read EOF 返回 0 不抛）
                return (0, Some(EOFException()))
            }
            return (n, None)
        } catch (e: SocketTimeoutException) {
            return (0, Some(NetTimeoutException(e.message)))
        } catch (e: Exception) {
            return (0, Some(e))
        }
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        try {
            if (offset == 0 && length == buffer.size) {
                sock.write(buffer)
            } else {
                // 区间下标是零拷贝视图（实测写穿透），std.net 按视图长度整块写出，无需 toArray
                sock.write(buffer[offset..offset + length])
            }
            return (length, None)
        } catch (e: SocketTimeoutException) {
            return (0, Some(NetTimeoutException(e.message)))
        } catch (e: Exception) {
            return (0, Some(e))
        }
    }

    public func Close(): Unit {
        sock.close()
    }

    public func LocalAddr(): Addr {
        return UDPAddrFromSys(sock.localAddress)
    }

    public func RemoteAddr(): Addr {
        return UDPAddrFromSys(sock.remoteAddress)
    }

    public func SetDeadline(t: Int64): Unit {
        SetReadDeadline(t)
        SetWriteDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        sock.readTimeout = sysDeadlineToTimeout(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        sock.writeTimeout = sysDeadlineToTimeout(t)
    }
}

// ---------------------------------------------------------------------------
// 已连接 UDP（UdpSocket + connect → Conn）
// ---------------------------------------------------------------------------

public class SysUDPConn <: Conn {
    public let sock: UdpSocket

    public init(sock: UdpSocket) {
        this.sock = sock
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            return (0, None)
        }
        try {
            var n: Int64 = 0
            if (offset == 0 && length == buffer.size) {
                n = sock.receive(buffer)
            } else {
                let tmp = Array<Byte>(length, repeat: 0)
                n = sock.receive(tmp)
                for (i in 0..n) {
                    buffer[offset + i] = tmp[i]
                }
            }
            // UDP n==0 是合法的空数据报，不映射 EOF
            return (n, None)
        } catch (e: SocketTimeoutException) {
            return (0, Some(NetTimeoutException(e.message)))
        } catch (e: Exception) {
            return (0, Some(e))
        }
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        try {
            if (offset == 0 && length == buffer.size) {
                sock.send(buffer)
            } else {
                sock.send(buffer[offset..offset + length])
            }
            return (length, None)
        } catch (e: SocketTimeoutException) {
            return (0, Some(NetTimeoutException(e.message)))
        } catch (e: Exception) {
            return (0, Some(e))
        }
    }

    public func Close(): Unit {
        sock.close()
    }

    public func LocalAddr(): Addr {
        return UDPAddrFromSys(sock.localAddress)
    }

    public func RemoteAddr(): Addr {
        return UDPAddrFromSys(sock.remoteAddress)
    }

    public func SetDeadline(t: Int64): Unit {
        SetReadDeadline(t)
        SetWriteDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        sock.receiveTimeout = sysDeadlineToTimeout(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        sock.sendTimeout = sysDeadlineToTimeout(t)
    }
}

// ---------------------------------------------------------------------------
// UDP 数据报（UdpSocket → PacketConn）
// ---------------------------------------------------------------------------

public class SysPacketConn <: PacketConn {
    public let sock: UdpSocket
    // 并发 sendTo 防护：std.net UdpSocket 共享内部状态，多线程同时发送
    // 会偶发丢包（高并发 UDP 回包实测 ~25% 丢失）。
    private let writeMu = Mutex()

    public init(sock: UdpSocket) {
        this.sock = sock
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Addr, Option<Exception>) {
        if (length == 0) {
            return (0, UDPAddr(netip.MustParseAddr("0.0.0.0"), 0), None)
        }
        try {
            // 区间下标是零拷贝视图，std.net 收进视图起点并按视图长度截断
            // （实测：视图前后零污染、300B 数据报收进 100B 视图返回 100），
            // 省掉每包一块临时数组与逐字节回拷。
            let (from, n) = sock.receiveFrom(buffer[offset..offset + length])
            return (n, UDPAddrFromSys(from), None)
        } catch (e: SocketTimeoutException) {
            return (0, UDPAddr(netip.MustParseAddr("0.0.0.0"), 0), Some(NetTimeoutException(e.message)))
        } catch (e: Exception) {
            return (0, UDPAddr(netip.MustParseAddr("0.0.0.0"), 0), Some(e))
        }
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: Addr): (Int64, Option<Exception>) {
        match (addr) {
            case ua: UDPAddr =>
                try {
                    let sa = SysAddrFromUDPAddr(ua)
                    let payload = buffer[offset..offset + length]
                    this.writeMu.lock()
                    try {
                        sock.sendTo(sa, payload)
                    } finally {
                        this.writeMu.unlock()
                    }
                    return (length, None)
                } catch (e: Exception) {
                    return (0, Some(e))
                }
            case _ =>
                return (0, Some(UnsupportedException("net: unsupported address type ${addr.toString()}")))
        }
    }

    public func Close(): Unit {
        sock.close()
    }

    public func LocalAddr(): Addr {
        return UDPAddrFromSys(sock.localAddress)
    }

    public func SetDeadline(t: Int64): Unit {
        SetReadDeadline(t)
        SetWriteDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        sock.receiveTimeout = sysDeadlineToTimeout(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        sock.sendTimeout = sysDeadlineToTimeout(t)
    }
}

// ---------------------------------------------------------------------------
// TCP 监听（TcpServerSocket → Listener）
// ---------------------------------------------------------------------------

public class SysListener <: Listener {
    public let svr: TcpServerSocket

    public init(svr: TcpServerSocket) {
        this.svr = svr
    }

    public func Accept(): Conn {
        return SysTCPConn(svr.accept())
    }

    public func Addr(): AddrT {
        return UDPAddrFromSys(svr.localAddress)
    }

    public func Close(): Unit {
        svr.close()
    }
}

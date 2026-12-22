package mutsumi_base.common.net

import mutsumi_base.common.io
import mutsumi_base.common.netip

public type EOFException = io.EOFException
public type Reader = io.Reader
public type Writer = io.Writer
public type Closer = io.Closer

public class NetTimeoutException <: Exception {
    public init(msg: String) {
        super(msg)
    }
}

public class ErrClosedException <: Exception {
    public init() {
        super("use of closed network connection")
    }
}

public interface Addr <: ToString {
    func Network(): String
}

// ProxyAddr：代理出站自定义地址（hysteria2 / tuic 等）的标记接口。
// 隧道 UDP 回包热路径据此识别"协议层的正常地址"，不再逐包告警；
// 地址本身仍按 oAddrPort 兜底替换，NAT 还原语义不变。
public interface ProxyAddr <: Addr {
    func ProxyKind(): String
}

public class UDPAddr <: Addr {
    public let IP: netip.Addr
    public let Port: UInt16

    public init(ip: netip.Addr, port: UInt16) {
        this.IP = ip
        this.Port = port
    }

    public func Network(): String {
        return "udp"
    }

    public func toString(): String {
        return netip.AddrPortFrom(IP, Port).toString()
    }
}

public func UDPAddrFromAddrPort(ap: netip.AddrPort): UDPAddr {
    return UDPAddr(ap.addr, ap.Port())
}

public type AddrT = Addr

// Conn <: ReadWriter：Cangjie 接口间无结构化子类型，Conn 值要能传入
// io.ReadWriter 参数（如 socks 握手），必须显式声明 ReadWriter 为父接口
// （Go net.Conn implements io.ReadWriter 的等价表达）。
public interface Conn <: io.ReadWriter & Closer {
    func LocalAddr(): Addr
    func RemoteAddr(): Addr
    func SetDeadline(t: Int64): Unit
    func SetReadDeadline(t: Int64): Unit
    func SetWriteDeadline(t: Int64): Unit
}

// PacketConn 读超时/关闭等错误经元组 err 通道返回（对齐 io.Reader 契约）；
// t 参数为 Unix 毫秒时间戳，0 表示清除 deadline。
public interface PacketConn <: Closer {
    func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Addr, Option<Exception>)
    func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64, addr: Addr): (Int64, Option<Exception>)
    func LocalAddr(): Addr
    func SetDeadline(t: Int64): Unit
    func SetReadDeadline(t: Int64): Unit
    func SetWriteDeadline(t: Int64): Unit
}

public interface Listener <: Closer {
    func Accept(): Conn
    func Addr(): AddrT
}

// WaitReadFrom：阻塞读取一个数据报；Data 为读到的数据（底层缓冲的独立拷贝），
// Put 为数据缓冲用尽后的回收闭包（无池化时为空操作），Err 携带读错误。
// 对照 mihomo common/net/packet.WaitReadFrom。
public struct WaitReadFromResult {
    public let Data: Array<Byte>
    public let Put: () -> Unit
    public let Addr: AddrT
    public let Err: Option<Exception>

    public init(data: Array<Byte>, put: () -> Unit, addr: AddrT, err: Option<Exception>) {
        this.Data = data
        this.Put = put
        this.Addr = addr
        this.Err = err
    }
}

// PacketWaitReader：可阻塞等待读取一个数据报的抽象。
// 注：Go/mihomo 里接口名与方法名同为 WaitReadFrom，Cangjie 中同名会
// 在类型位置产生解析冲突（"'WaitReadFrom' is not a type"），故接口
// 改名 PacketWaitReader，方法名保留 WaitReadFrom 以对齐调用侧语义。
public interface PacketWaitReader {
    func WaitReadFrom(): WaitReadFromResult
}

// EnhancePacketConn：支持 WaitReadFrom 的 PacketConn。
// 对齐 Go net.PacketConn 的 UDP 特化（syscall 直读零拷贝）此处不区分，
// 由 packet.cj 的 NewEnhancePacketConn 统一包装。
public interface EnhancePacketConn <: PacketConn & PacketWaitReader {
}

public struct HostPort {
    public let Host: String
    public let Port: String

    public init(host: String, port: String) {
        this.Host = host
        this.Port = port
    }
}

public func SplitHostPort(s: String): HostPort {
    let bytes = s.toArray()
    if (bytes.size == 0) {
        throw IllegalArgumentException("missing port in ${s}")
    }
    // 端口从最后一个冒号开始（对齐 Go net.SplitHostPort）
    var colon = -1
    for (i in 0..bytes.size) {
        if (bytes[i] == 58) {
            colon = i
        }
    }
    if (colon == -1) {
        throw IllegalArgumentException("missing port in ${s}")
    }
    var host = ""
    var port = ""
    if (bytes[0] == 91) { // '['
        // 期望第一个 ']' 恰在最后一个 ':' 之前
        var end = -1
        for (i in 0..bytes.size) {
            if (bytes[i] == 93) { // ']'
                end = i
                break
            }
        }
        if (end == -1) {
            throw IllegalArgumentException("missing ']' in ${s}")
        }
        if (end + 1 == bytes.size) {
            // ']' 之后不可能再跟 ':'
            throw IllegalArgumentException("missing port in ${s}")
        }
        if (end + 1 != colon) {
            // ']' 不在最后一个 ':' 前（后随非冒号或非最后冒号），均非法
            throw IllegalArgumentException("too many colons in ${s}")
        }
        host = String.fromUtf8(bytes[1..end])
        port = String.fromUtf8(bytes[(colon + 1)..bytes.size])
    } else {
        host = String.fromUtf8(bytes[0..colon])
        // 未加方括号的主机不允许包含 ':'
        for (i in 0..colon) {
            if (bytes[i] == 58) {
                throw IllegalArgumentException("too many colons in ${s}")
            }
        }
        port = String.fromUtf8(bytes[(colon + 1)..bytes.size])
    }
    if (port.size == 0) {
        throw IllegalArgumentException("missing port in ${s}")
    }
    return HostPort(host, port)
}

public func JoinHostPort(host: String, port: String): String {
    let bytes = host.toArray()
    var hasColon = false
    for (b in bytes) {
        if (b == 58) {
            hasColon = true
        }
    }
    if (hasColon) {
        return "[${host}]:${port}"
    }
    return "${host}:${port}"
}

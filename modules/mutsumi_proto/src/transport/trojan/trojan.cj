package mutsumi_proto.transport.trojan

// 对照 mihomo transport/trojan/trojan.go（批 30）。
// 差异：
//   - pool 缓冲省略：帧用 ArrayList<Byte> 直拼（与 vmess/ss/vless 一致策略）；
//   - Go ReadPacket 把 payload 兼作地址/CRLF/长度解析的复用缓冲
//     （socks5.ReadAddr(r, payload)）——本移植 socks5.ReadAddr(r) 内部分配，
//     r 上的帧字节消耗语义一致，payload 仅承载最终 packet 数据；
//   - ReadPacket 增加 offset 参数（内部 readPacket 带偏移）：Go 的
//     PacketConn.ReadFrom 直接以 b 作 ReadPacket 缓冲（无偏移概念），
//     本移植 net.PacketConn.ReadFrom 带 offset/length，需要写入指定位置；
//   - Go PacketConn 以 sync.Mutex 保护 ReadFrom/WaitReadFrom 的
//     remain/rAddr 帧状态 → std.sync.Mutex；
//   - WaitReadFrom 对齐 common/net.WaitReadFromResult（Data/Put/Addr/Err），
//     Put 为空操作（无池化）；PacketConn 实现 EnhancePacketConn；
//   - Key 返回 Array<Byte>（Go [KeyLength]byte）；
//   - Go net.Conn 嵌入（PacketConn 兼具流读写）省略：MiaoMeng 侧
//     net.PacketConn 接口不含流读写，UDP 场景不直接用流语义。

import std.collection.ArrayList
import std.sync.Mutex

import mutsumi_base.common.crypto.SHA224
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.utils.HexEncode
import mutsumi_proto.transport.socks5

// max packet length
let maxLength: Int64 = 8192

public let DefaultALPN: Array<String> = ["h2", "http/1.1"]
public let DefaultWebsocketALPN: Array<String> = ["http/1.1"]

let crlf: Array<Byte> = [UInt8(13), UInt8(10)] // \r\n

public let CommandTCP: Byte = 1
public let CommandUDP: Byte = 3
public let CommandMux: Byte = 0x7f

public let KeyLength: Int64 = 56

// Key：SHA224(password) 摘要的 hex 编码（56 字节，对照 Go Key）。
// trojan 协议以该 hex 串作为线上密码字段。
public func Key(password: String): Array<Byte> {
    let h = SHA224()
    h.write(password.toArray())
    return HexEncode(h.finish()).toArray()
}

// WriteHeader：hexPassword + CRLF + command + socks5Addr + CRLF。
public func WriteHeader(w: io.Writer, hexPassword: Array<Byte>, command: Byte,
    socks5Addr: Array<Byte>): Option<Exception> {
    let buf = ArrayList<Byte>()
    for (b in hexPassword) {
        buf.add(b)
    }
    buf.add(crlf[0])
    buf.add(crlf[1])
    buf.add(command)
    for (b in socks5Addr) {
        buf.add(b)
    }
    buf.add(crlf[0])
    buf.add(crlf[1])
    let arr = buf.toArray()
    let (_, err) = w.Write(arr, 0, arr.size)
    return err
}

// writePacket：socks5Addr + BE16(len(payload)) + CRLF + payload。
func writePacket(w: io.Writer, socks5Addr: Array<Byte>, payload: Array<Byte>): (Int64, Option<Exception>) {
    let buf = ArrayList<Byte>()
    for (b in socks5Addr) {
        buf.add(b)
    }
    buf.add(UInt8((UInt32(payload.size) >> 8) & 0xff))
    buf.add(UInt8(UInt32(payload.size) & 0xff))
    buf.add(crlf[0])
    buf.add(crlf[1])
    for (b in payload) {
        buf.add(b)
    }
    let arr = buf.toArray()
    let (_, err) = w.Write(arr, 0, arr.size)
    if (err.isSome()) {
        return (0, err)
    }
    return (Int64(payload.size), None)
}

// WritePacket：>maxLength 时按 maxLength 分片发送
// （每片独立 socks5Addr + BE16 + CRLF 帧）。
public func WritePacket(w: io.Writer, socks5Addr: Array<Byte>,
    payload: Array<Byte>): (Int64, Option<Exception>) {
    if (payload.size <= maxLength) {
        return writePacket(w, socks5Addr, payload)
    }

    var offset: Int64 = 0
    let total = payload.size
    while (true) {
        var cursor = offset + maxLength
        if (cursor > total) {
            cursor = total
        }
        let (n, err) = writePacket(w, socks5Addr, payload[offset..cursor].toArray())
        if (err.isSome()) {
            return (offset + n, err)
        }
        offset = cursor
        if (offset == total) {
            break
        }
    }
    return (total, None)
}

// readPacket：ReadPacket 的带偏移版本。
// 读 socks5 地址 + BE16 长度 + CRLF + min(total, len(payload)-offset) 数据，
// 数据写入 payload[offset..]。返回 (UDP 地址, n, remain, err)：
//   n = 写入 payload 的字节数；remain = total - n（超出缓冲的残留，
//   由调用方继续从 r 读取）。
func readPacket(r: io.Reader, payload: Array<Byte>, offset: Int64): (Option<net.UDPAddr>, Int64, Int64, Option<Exception>) {
    let (addrOpt, aerr) = socks5.ReadAddr(r)
    if (aerr.isSome()) {
        return (None, 0, 0, Some(Exception("read addr error")))
    }
    let uAddrOpt = addrOpt.getOrThrow().UDPAddr()
    if (uAddrOpt.isNone()) {
        return (None, 0, 0, Some(Exception("parse addr error")))
    }
    let uAddr = uAddrOpt.getOrThrow()

    let lenBuf = Array<Byte>(2, repeat: 0)
    let (_, lerr) = io.ReadFull(r, lenBuf, 0, 2)
    if (lerr.isSome()) {
        return (None, 0, 0, Some(Exception("read length error")))
    }
    let total = (Int64(lenBuf[0]) << 8) | Int64(lenBuf[1])
    if (total > maxLength) {
        return (None, 0, 0, Some(Exception("packet invalid")))
    }

    // read crlf
    let (_, cerr) = io.ReadFull(r, Array<Byte>(2, repeat: 0), 0, 2)
    if (cerr.isSome()) {
        return (None, 0, 0, Some(Exception("read crlf error")))
    }

    var length = payload.size - offset
    if (total < length) {
        length = total
    }
    let (_, perr) = io.ReadFull(r, payload, offset, length)
    if (perr.isSome()) {
        return (None, 0, 0, Some(Exception("read packet error")))
    }

    return (Some(uAddr), length, total - length, None)
}

// ReadPacket：从 r 读一个 trojan UDP 帧（对照 Go ReadPacket，offset=0）。
public func ReadPacket(r: io.Reader, payload: Array<Byte>): (Option<net.UDPAddr>, Int64, Int64, Option<Exception>) {
    return readPacket(r, payload, 0)
}

// PacketConn：trojan UDP over TCP（每帧自带目标地址）。
// 对照 Go trojan.PacketConn（N.EnhancePacketConn）。
public class PacketConn <: net.EnhancePacketConn {
    private let conn: net.Conn
    private var remain: Int64 = 0
    private var rAddr: Option<net.Addr> = None
    private let mux: Mutex

    public init(conn: net.Conn) {
        this.conn = conn
        this.mux = Mutex()
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        let addrOpt = socks5.ParseAddrToSocksAddr(addr)
        if (addrOpt.isNone()) {
            return (0, Some(Exception("invalid addr")))
        }
        return WritePacket(conn, addrOpt.getOrThrow().B, buffer[offset..(offset + length)].toArray())
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        mux.lock()
        try {
            if (remain != 0) {
                var l = length
                if (remain < l) {
                    l = remain
                }
                let (n, err) = conn.Read(buffer, offset, l)
                if (err.isSome()) {
                    return (0, addrOrZero(), err)
                }
                remain -= n
                let addr = addrOrZero()
                if (remain == 0) {
                    rAddr = None
                }
                return (n, addr, None)
            }

            let (uAddrOpt, n, r, err) = readPacket(conn, buffer, offset)
            if (err.isSome()) {
                return (0, addrOrZero(), err)
            }
            let uAddr = uAddrOpt.getOrThrow()

            if (r != 0) {
                remain = r
                rAddr = Some(uAddr)
            }
            return (n, uAddr, None)
        } finally {
            mux.unlock()
        }
    }

    // WaitReadFrom：阻塞读取一个完整数据报（帧数据独立缓冲返回）。
    public func WaitReadFrom(): net.WaitReadFromResult {
        mux.lock()
        try {
            let (addrOpt, aerr) = socks5.ReadAddr(conn)
            if (aerr.isSome()) {
                return net.WaitReadFromResult(Array<Byte>(0, repeat: 0), { =>
                    ()
                }, zeroAddr(), aerr)
            }
            let uAddrOpt = addrOpt.getOrThrow().UDPAddr()
            if (uAddrOpt.isNone()) {
                return net.WaitReadFromResult(Array<Byte>(0, repeat: 0), { =>
                    ()
                }, zeroAddr(), Some(Exception("parse addr error")))
            }
            let uAddr = uAddrOpt.getOrThrow()

            let headBuf = Array<Byte>(4, repeat: 0)
            let (_, herr) = io.ReadFull(conn, headBuf, 0, 4) // u16be length + CR LF
            if (herr.isSome()) {
                return net.WaitReadFromResult(Array<Byte>(0, repeat: 0), { =>
                    ()
                }, zeroAddr(), herr)
            }
            let length = (Int64(headBuf[0]) << 8) | Int64(headBuf[1])
            if (length > maxLength) {
                return net.WaitReadFromResult(Array<Byte>(0, repeat: 0), { =>
                    ()
                }, zeroAddr(), Some(Exception("packet invalid")))
            }

            if (length > 0) {
                let data = Array<Byte>(length, repeat: 0)
                let (_, derr) = io.ReadFull(conn, data, 0, length)
                if (derr.isSome()) {
                    return net.WaitReadFromResult(Array<Byte>(0, repeat: 0), { =>
                        ()
                    }, zeroAddr(), derr)
                }
                return net.WaitReadFromResult(data, { =>
                    ()
                }, uAddr, None)
            }
            return net.WaitReadFromResult(Array<Byte>(0, repeat: 0), { =>
                ()
            }, uAddr, None)
        } finally {
            mux.unlock()
        }
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }

    public func Close(): Unit {
        conn.Close()
    }

    // addrOrZero：remain 残留路径的返回地址（rAddr 或零地址占位）。
    private func addrOrZero(): net.Addr {
        if (rAddr.isSome()) {
            return rAddr.getOrThrow()
        }
        return zeroAddr()
    }
}

// zeroAddr：0.0.0.0:0 占位地址（错误路径的返回占位；调用方以 err 为准）。
func zeroAddr(): net.Addr {
    return net.UDPAddr(netip.AddrFrom4([0, 0, 0, 0]), 0)
}

// NewPacketConn：构造 trojan PacketConn。
public func NewPacketConn(conn: net.Conn): PacketConn {
    return PacketConn(conn)
}

package mutsumi_proto.transport.vless

// 对照 metacubex/sing-vmess v0.2.5 xudp.go（mihomo vless UDP 默认路径）。
// XUDP：UDP over vless 的帧协议（vless 请求走 CommandMux，XUDP 会话帧承载 UDP）。
// 帧格式：
//   首帧（new）：[BE16 5+addrLen+gidLen][00 00 01 01 02][addrport][globalID?][BE16 dataLen][data]
//   续帧（keep）：[BE16 5+addrLen][00 00 02 01 02][addrport][BE16 dataLen][data]
//   keep（目标不变）：[BE16 4][00 00 02 01][BE16 dataLen][data]
//   end：frame type 3（读侧 → EOF）；keepalive：frame type 4（无数据跳过）
// addrport 用 vmess serializer：端口先行 [BE16 port][atyp 1=IPv4/2=Fqdn/3=IPv6][addr]
// option 位（帧头第 4 字节）：&1 数据位（1=后跟 dataLen+data，0=无数据）、
//   &2 错误位（1=远端关闭）。
// 差异：
//   - GlobalID 用 cryptoRand 8B（Go utils.GlobalID maphash 随机种子语义等价）；
//   - [-] 读侧 FQDN keep 帧（上游 Socksaddr 支持 Fqdn；MiaoMeng net.Addr 只有
//     IP 型 UDPAddr，XUDP 服务端回帧实际恒 IP，FQDN 报错）。

import std.collection.ArrayList

import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip

// XUDP 帧状态常量（对照 sing-vmess protocol.go）
public const XUDP_STATUS_NEW: Byte = 1
public const XUDP_STATUS_KEEP: Byte = 2
public const XUDP_STATUS_END: Byte = 3
public const XUDP_STATUS_KEEP_ALIVE: Byte = 4
public const XUDP_NETWORK_UDP: Byte = 2

// NewGlobalID：8 字节会话标识（Go utils.GlobalID——maphash 随机；
// 全零表示无 globalID，首帧省略）。
public func NewGlobalID(): Array<Byte> {
    return cryptoRand(8)
}

// XUDPDstAddr 目标序列化辅助：端口先行 [BE16 port][atyp][addr]（vmess 值域）。
// sing 严格 Is4 家族选择：4-in-6 走 IPv6 家族（atyp 3 + As16，不 unmap）。
func xudpAddrBytes(addr: net.UDPAddr): (Byte, Array<Byte>) {
    let ip = addr.IP
    if (ip.Is4()) {
        return (ATYP_IPV4, ip.AsSlice())
    }
    return (ATYP_IPV6, ip.As16())
}

func xudpAddrPortLen(addr: net.UDPAddr): Int64 {
    let (_, addrBytes) = xudpAddrBytes(addr)
    return 2 + 1 + addrBytes.size
}

func xudpWriteAddrPort(out: ArrayList<Byte>, addr: net.UDPAddr): Unit {
    let port = addr.Port
    out.add(UInt8((UInt32(port) >> 8) & 0xff))
    out.add(UInt8(UInt32(port) & 0xff))
    let (atyp, addrBytes) = xudpAddrBytes(addr)
    out.add(atyp)
    for (b in addrBytes) {
        out.add(b)
    }
}

// xudpAddrPortArray：[BE16 port][atyp][addr] 数组（帧批量组装用）。
func xudpAddrPortArray(addr: net.UDPAddr): Array<Byte> {
    let (atyp, addrBytes) = xudpAddrBytes(addr)
    let out = Array<Byte>(3 + addrBytes.size, repeat: 0)
    out[0] = UInt8((UInt32(addr.Port) >> 8) & 0xff)
    out[1] = UInt8(UInt32(addr.Port) & 0xff)
    out[2] = atyp
    out[3..(3 + addrBytes.size)] = addrBytes[0..addrBytes.size]
    return out
}

// XUDPConn：UDP over vless（XUDP 帧协议）的 net.PacketConn。
public class XUDPConn <: net.PacketConn {
    private let conn: net.Conn
    private let destination: net.UDPAddr // 固定目标（vless 请求头承载）
    private var requestWritten: Bool
    private let globalID: Array<Byte> // 8B；全零 = 无

    public init(conn: net.Conn, globalID: Array<Byte>, destination: net.UDPAddr) {
        this.conn = conn
        this.destination = destination
        this.requestWritten = false
        this.globalID = globalID
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        // 上游 WriteTo(p, addr) → WritePacket(buffer, SocksaddrFromNet(addr))：
        // addrport 取 addr 参数（mihomo 会话场景下与构造 destination 一致）
        var dstAddr = destination
        if (let Some(ua) <- (addr as net.UDPAddr)) {
            dstAddr = ua
        }
        let dataLen = length
        let addrPort = xudpAddrPortArray(dstAddr)
        let addrLen = addrPort.size
        let hasGid = !isZero8(globalID)
        let gidLen = if (hasGid && !requestWritten) { 8 } else { 0 }
        let frameLen = 5 + addrLen + gidLen
        // [BE16 frameLen][00 00 status option network][addrport][gid?][BE16 dataLen][data]
        let total = 2 + 5 + addrLen + gidLen + 2 + length
        let out = Array<Byte>(total, repeat: 0)
        out[0] = UInt8((frameLen >> 8) & 0xff)
        out[1] = UInt8(frameLen & 0xff)
        out[2] = 0
        out[3] = 0
        out[4] = if (requestWritten) { XUDP_STATUS_KEEP } else { XUDP_STATUS_NEW }
        out[5] = 1 // option data
        out[6] = XUDP_NETWORK_UDP
        out[7..(7 + addrLen)] = addrPort[0..addrLen]
        var off = 7 + addrLen
        if (gidLen > 0) {
            out[off..(off + 8)] = globalID[0..8]
            off += 8
        }
        out[off] = UInt8((dataLen >> 8) & 0xff)
        out[off + 1] = UInt8(dataLen & 0xff)
        off += 2
        out[off..(off + length)] = buffer[offset..(offset + length)]
        requestWritten = true
        let err = writeAll(conn, out)
        if (err.isSome()) {
            return (0, err)
        }
        return (length, None)
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64,
        length: Int64): (Int64, net.Addr, Option<Exception>) {
        // 帧循环：keepalive/无数据帧跳过，数据帧读出
        while (true) {
            let head = Array<Byte>(6, repeat: 0)
            let (_, err) = io.ReadFull(conn, head, 0, 6)
            if (err.isSome()) {
                return (0, destination, err)
            }
            let frameLen = Int64(head[0]) << 8 | Int64(head[1])
            let frameType = head[4]
            let option = head[5]
            var hh = ""
            for (i in 0..head.size) {
                hh += "${UInt32(head[i])} "
            }
            var dest: net.UDPAddr = destination
            // 注意：XUDP_STATUS_* 是顶层 const——match case 裸标识符是绑定模式
            // 恒匹配（陷阱 165），必须 if-else 显式比较
            if (frameType == XUDP_STATUS_NEW) {
                return (0, destination, Some(Exception("unexpected frame new")))
            } else if (frameType == XUDP_STATUS_KEEP) {
                if (frameLen != 4) {
                    if (frameLen < 4) {
                        return (0, destination, Some(Exception("unexpected frame length")))
                    }
                    // frameLen 计数 [00 00][type][option][network][addrport]；
                    // 头已读 6B，余 network+addrport = frameLen-4 字节
                    // （dataLen BE16 不入计数，由数据分支读）
                    let sect = Array<Byte>(frameLen - 4, repeat: 0)
                    let (_, serr) = io.ReadFull(conn, sect, 0, frameLen - 4)
                    if (serr.isSome()) {
                        return (0, destination, serr)
                    }
                    // sect[0] = network（跳过）；[BE16 port][atyp][addr]
                    let pport = UInt16(Int64(sect[1]) << 8 | Int64(sect[2]))
                    let atyp = sect[3]
                    let (derr, d) = xudpParseAddrPort(sect, 4, pport, atyp)
                    if (derr.isSome()) {
                        return (0, destination, derr)
                    }
                    dest = d
                } else {
                    // keep 目标不变：[BE16 4][00 00 02 01] 后直接 [BE16 dataLen][data]
                    dest = destination
                }
            } else if (frameType == XUDP_STATUS_END) {
                return (0, destination, Some(Exception("EOF")))
            } else if (frameType == XUDP_STATUS_KEEP_ALIVE) {
                dest = destination
            } else {
                return (0, destination, Some(Exception("unexpected frame: ${frameType}")))
            }
            // option error
            if ((option & 2) == 2) {
                return (0, destination, Some(Exception("remote closed")))
            }
            // option data
            if ((option & 1) != 1) {
                continue // 无数据帧（keepalive/纯 keep），继续读下一帧
            }
            // 数据帧：[BE16 dataLen][data]
            let lenBuf = Array<Byte>(2, repeat: 0)
            let (_, lerr) = io.ReadFull(conn, lenBuf, 0, 2)
            if (lerr.isSome()) {
                return (0, dest, lerr)
            }
            let dataLen = Int64(lenBuf[0]) << 8 | Int64(lenBuf[1])
            if (length < dataLen) {
                return (0, dest, Some(Exception("short buffer")))
            }
            let (n, derr) = io.ReadFull(conn, buffer, offset, dataLen)
            if (derr.isSome()) {
                return (n, dest, derr)
            }
            return (n, dest, None)
        }
        throw IllegalStateException("unreachable")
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
}

// xudpParseAddrPort：sect 从 off 起是地址字节（atyp 已读出）。
// atyp 1=IPv4(4B)/3=IPv6(16B)/2=FQDN([-] 报错)。
func xudpParseAddrPort(sect: Array<Byte>, off: Int64, port: UInt16,
    atyp: Byte): (Option<Exception>, net.UDPAddr) {
    if (atyp == ATYP_IPV4) {
        if (off + 4 > sect.size) {
            return (Some(Exception("EOF")), net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)), port))
        }
        let ip = netip.AddrFrom4(Array<Byte>(4, { i => sect[off + i] }))
        return (None, net.UDPAddr(ip, port))
    }
    if (atyp == ATYP_IPV6) {
        if (off + 16 > sect.size) {
            return (Some(Exception("EOF")), net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)), port))
        }
        // Unwrap：4-in-6 解包为 v4（对照上游 destination.Unwrap()）
        let ip = netip.AddrFrom16(Array<Byte>(16, { i => sect[off + i] })).Unmap()
        return (None, net.UDPAddr(ip, port))
    }
    // [-] FQDN：XUDP 服务端回帧实际恒 IP 型
    return (Some(Exception("xudp: fqdn destination is not supported [-]")),
        net.UDPAddr(netip.AddrFrom4(Array<Byte>(4, repeat: 0)), port))
}

func isZero8(b: Array<Byte>): Bool {
    for (x in b) {
        if (x != 0) {
            return false
        }
    }
    return true
}

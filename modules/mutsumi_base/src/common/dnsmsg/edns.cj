// EDNS0（OPT RR 与各选项类），对应 miekg/dns v1.1.63 的 edns.go 全部 +
// msg_helpers.go 的 unpackDataOpt/packDataOpt + zmsg.go/ztypes.go 的 OPT
// pack/unpack/copy/len。
//
// 与 Go 版的关键差异（消费面已核实：mihomo dns/edns0_subnet.go、
// dns/service.go、component/resolver/relay.go）：
//   * EDNS0.pack()/unpack() 以 DnsException 异常代替 (bytes, error)。
//   * OPT 的字段名 Option 遮蔽泛型类型 Option<T>（与 Msg.Question 遮蔽
//     同理），len 签名中的 Option<HashSet<String>> 经类体外类型别名
//     OptCompression 书写。
//   * SetDo 的 Go 变参形式拆为 SetDo()（置位）与 SetDoWith(v)。
//   * makeDataOpt 的 match 用字面量分支（Cangjie 标识符模式是绑定语义，
//     不能直接写常量名）。
//   * 含任意字节的 String 字段（EDE.ExtraText/ESU.Uri）经 bytesToString：
//     合法 UTF-8 直接转换，否则 \DDD 转义（Cangjie String 必须是合法
//     UTF-8；Go string 可承载任意字节）。
//   * OPT.toString 的 NSID 分支中单字节非法 UTF-8 时跳过该字节（Go
//     string(c) 可承载）。
//   * SUBNET.copy 的 Address 深拷贝（Go 共享底层切片）。

package mutsumi_base.common.dnsmsg

import std.collection.{ArrayList, HashMap, HashSet}
import mutsumi_base.common.utils.{HexEncode, HexDecode}

// ---------------------------------------------------------------------------
// EDNS0 选项码
// ---------------------------------------------------------------------------

// EDNS0 选项码。
public const EDNS0LLQ: UInt16 = 0x1 // long lived queries: draft-sekar-dns-llq-01
public const EDNS0UL: UInt16 = 0x2 // update lease draft: files.dns-sd.org/draft-sekar-dns-ul.txt
public const EDNS0NSID: UInt16 = 0x3 // nsid (RFC 5001)
public const EDNS0ESU: UInt16 = 0x4 // ENUM Source-URI draft: draft-kaplan-enum-source-uri-00
public const EDNS0DAU: UInt16 = 0x5 // DNSSEC Algorithm Understood
public const EDNS0DHU: UInt16 = 0x6 // DS Hash Understood
public const EDNS0N3U: UInt16 = 0x7 // NSEC3 Hash Understood
public const EDNS0SUBNET: UInt16 = 0x8 // client-subnet (RFC 7871)
public const EDNS0EXPIRE: UInt16 = 0x9 // EDNS0 expire
public const EDNS0COOKIE: UInt16 = 0xa // EDNS0 Cookie
public const EDNS0TCPKEEPALIVE: UInt16 = 0xb // EDNS0 tcp keep alive (RFC 7828)
public const EDNS0PADDING: UInt16 = 0xc // EDNS0 padding (RFC 7830)
public const EDNS0EDE: UInt16 = 0xf // EDNS0 extended DNS errors (RFC 8914)
public const EDNS0LOCALSTART: UInt16 = 0xFDE9 // 本地/实验用区间起点 (RFC 6891)
public const EDNS0LOCALEND: UInt16 = 0xFFFE // 本地/实验用区间终点 (RFC 6891)
const _DO: UInt32 = 0x8000 // DNSSEC OK（Go _DO = 1 << 15）

// OptCompression 为类体外类型别名：OPT 的字段名 Option 遮蔽泛型类型
// Option<T>，类体内无法书写 Option<HashSet<String>>（Msg.Question 遮蔽同理）。
type OptCompression = Option<HashSet<String>>

// ---------------------------------------------------------------------------
// EDNS0 接口
// ---------------------------------------------------------------------------

// EDNS0 定义一个 EDNS0 选项。OPT RR 可附加多个选项。
public interface EDNS0 <: ToString {
    // Option 返回选项码。
    func Option(): UInt16
    // pack 返回选项数据的字节；非法输入抛 DnsException。
    func pack(): Array<UInt8>
    // unpack 从缓冲设置数据；非法输入抛 DnsException。
    func unpack(b: Array<UInt8>): Unit
    // copy 返回选项的深拷贝。
    func copy(): EDNS0
    func toString(): String
}

// ---------------------------------------------------------------------------
// 工具：IP 掩码 / 任意字节转 String / %04x
// ---------------------------------------------------------------------------

// to16Bytes 对应 Go net.IP.To16()：4 字节扩成 v4-mapped 16 字节；
// 16 字节原样返回。
func to16Bytes(ip: Array<UInt8>): Array<UInt8> {
    if (ip.size == 16) {
        return ip
    }
    if (ip.size == 4) {
        return Array<UInt8>(16, { i =>
            if (i < 10) {
                0
            } else if (i == 10 || i == 11) {
                0xff
            } else {
                ip[i - 12]
            }
        })
    }
    return ip
}

// maskIP 保留 ip 前 ones 位，其余清零
// （对应 Go ip.Mask(net.CIDRMask(ones, 8*len(ip)))；ones<=0 全零副本）。
func maskIP(ip: Array<UInt8>, ones: Int64): Array<UInt8> {
    let out = cloneBytes(ip)
    var remaining = ones
    for (i in 0..out.size) {
        if (remaining >= 8) {
            remaining -= 8
            continue
        }
        if (remaining <= 0) {
            out[i] = 0
        } else {
            let mask = 0xFF << (8 - remaining)
            out[i] = UInt8(Int64(out[i]) & mask)
            remaining = 0
        }
    }
    return out
}

// bytesToString 把任意字节转成 String：合法 UTF-8 直接转换，否则 \DDD
// 转义（Go string(b) 可承载任意字节，Cangjie String 必须是合法 UTF-8）。
func bytesToString(b: Array<UInt8>): String {
    try {
        return String.fromUtf8(b)
    } catch (e: IllegalArgumentException) {
        var s = ""
        for (c in b) {
            if (c >= 0x20 && c <= 0x7E) {
                s += String.fromUtf8(Array<UInt8>(1, repeat: c))
            } else {
                let v = Int64(c)
                s += "\\${v / 100 % 10}${v / 10 % 10}${v % 10}"
            }
        }
        return s
    }
}

// hex4 输出 4 位小写十六进制（对应 Go fmt %04x）。
func hex4(v: UInt32): String {
    return HexEncode(Array<UInt8>(2, { i =>
        if (i == 0) {
            UInt8((v >> 8) & 0xFF)
        } else {
            UInt8(v & 0xFF)
        }
    }))
}

// ---------------------------------------------------------------------------
// 各 EDNS0 选项类
// ---------------------------------------------------------------------------

// EDNS0_NSID 用于取回 nameserver 标识符（RFC 5001）。
// 发请求时 Nsid 须为空串；标识符是不透明字符串，以 hex 编码。
public class EDNS0_NSID <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0NSID
    public var Nsid: String = "" // 须为 hex 编码

    public init() {}

    public func Option(): UInt16 {
        return EDNS0NSID
    }

    public func pack(): Array<UInt8> {
        try {
            return HexDecode(Nsid)
        } catch (e: IllegalArgumentException) {
            throw DnsException("bad nsid")
        }
    }

    public func unpack(b: Array<UInt8>): Unit {
        Nsid = HexEncode(b)
    }

    public func toString(): String {
        return Nsid
    }

    public func copy(): EDNS0 {
        let e = EDNS0_NSID()
        e.Code = Code
        e.Nsid = Nsid
        return e
    }
}

// EDNS0_SUBNET 用于告知远端 nameserver 客户端所在子网（RFC 7871）。
// unpack 时解析 optlen 内全部可用位；pack 时应用 SourceNetmask。
public class EDNS0_SUBNET <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0SUBNET
    public var Family: UInt16 = 0 // 1=IPv4，2=IPv6
    public var SourceNetmask: UInt8 = 0
    public var SourceScope: UInt8 = 0
    public var Address: Array<UInt8> = Array<UInt8>(0, repeat: 0) // 对应 Go net.IP

    public init() {}

    public func Option(): UInt16 {
        return EDNS0SUBNET
    }

    public func pack(): Array<UInt8> {
        let b = ArrayList<UInt8>()
        b.add(UInt8((Family >> 8) & 0xFF))
        b.add(UInt8(Family & 0xFF))
        b.add(SourceNetmask)
        b.add(SourceScope)
        if (Family == 0) {
            // dig 在 SourceNetmask 也为 0 时把 Family 置 0；照单全收
            if (SourceNetmask != 0) {
                throw DnsException("bad address family")
            }
        } else if (Family == 1) {
            if (SourceNetmask > 32) {
                throw DnsException("bad netmask")
            }
            let v4 = to4Bytes(Address)
            if (v4.size != 4) {
                throw DnsException("bad address")
            }
            let ip = maskIP(v4, Int64(SourceNetmask))
            let needLength = (Int64(SourceNetmask) + 8 - 1) / 8 // 除法向上取整
            for (i in 0..needLength) {
                b.add(ip[i])
            }
        } else if (Family == 2) {
            if (SourceNetmask > 128) {
                throw DnsException("bad netmask")
            }
            if (Address.size != 16) {
                throw DnsException("bad address")
            }
            let ip = maskIP(Address, Int64(SourceNetmask))
            let needLength = (Int64(SourceNetmask) + 8 - 1) / 8
            for (i in 0..needLength) {
                b.add(ip[i])
            }
        } else {
            throw DnsException("bad address family")
        }
        return b.toArray()
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size < 4) {
            throw ErrBuf()
        }
        Family = UInt16((Int64(b[0]) << 8) | Int64(b[1]))
        SourceNetmask = b[2]
        SourceScope = b[3]
        if (Family == 0) {
            // dig 在 SourceNetmask 也为 0 时把 Family 置 0；可接受
            if (SourceNetmask != 0) {
                throw DnsException("bad address family")
            }
            Address = Array<UInt8>(4, repeat: 0) // net.IPv4(0,0,0,0)
        } else if (Family == 1) {
            if (SourceNetmask > 32 || SourceScope > 32) {
                throw DnsException("bad netmask")
            }
            let addr = Array<UInt8>(4, { i =>
                if (4 + i < b.size) {
                    b[4 + i]
                } else {
                    0
                }
            })
            Address = to16Bytes(addr)
        } else if (Family == 2) {
            if (SourceNetmask > 128 || SourceScope > 128) {
                throw DnsException("bad netmask")
            }
            Address = Array<UInt8>(16, { i =>
                if (4 + i < b.size) {
                    b[4 + i]
                } else {
                    0
                }
            })
        } else {
            throw DnsException("bad address family")
        }
    }

    public func toString(): String {
        var s: String
        if (Address.size == 0) {
            s = "<nil>"
        } else if (to4Bytes(Address).size == 4) {
            s = IPString(Address)
        } else {
            s = "[" + IPString(Address) + "]"
        }
        s += "/" + SourceNetmask.toString() + "/" + SourceScope.toString()
        return s
    }

    public func copy(): EDNS0 {
        let e = EDNS0_SUBNET()
        e.Code = Code
        e.Family = Family
        e.SourceNetmask = SourceNetmask
        e.SourceScope = SourceScope
        e.Address = cloneBytes(Address)
        return e
    }
}

// EDNS0_COOKIE 用于向消息添加 DNS Cookie（RFC 7873）。
// Cookie 字段以 hex 编码：客户端 cookie 恒 8 字节，后可跟 8–32 字节的
// 服务端 cookie。不保证 Cookie 字符串长度固定。
public class EDNS0_COOKIE <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0COOKIE
    public var Cookie: String = "" // hex 编码

    public init() {}

    public func Option(): UInt16 {
        return EDNS0COOKIE
    }

    public func pack(): Array<UInt8> {
        try {
            return HexDecode(Cookie)
        } catch (e: IllegalArgumentException) {
            throw DnsException("bad cookie")
        }
    }

    public func unpack(b: Array<UInt8>): Unit {
        Cookie = HexEncode(b)
    }

    public func toString(): String {
        return Cookie
    }

    public func copy(): EDNS0 {
        let e = EDNS0_COOKIE()
        e.Code = Code
        e.Cookie = Cookie
        return e
    }
}

// EDNS0_UL（Update Lease，draft RFC）用于让服务器对更新 RR 设置过期。
// 对无法自行清理的客户端有用。见 draft-sekar-dns-ul-02。
public class EDNS0_UL <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0UL
    public var Lease: UInt32 = 0
    public var KeyLease: UInt32 = 0

    public init() {}

    public func Option(): UInt16 {
        return EDNS0UL
    }

    public func toString(): String {
        return "${Lease} ${KeyLease}"
    }

    public func copy(): EDNS0 {
        let e = EDNS0_UL()
        e.Code = Code
        e.Lease = Lease
        e.KeyLease = KeyLease
        return e
    }

    public func pack(): Array<UInt8> {
        var b: Array<UInt8>
        if (KeyLease == 0) {
            b = Array<UInt8>(4, repeat: 0)
        } else {
            b = Array<UInt8>(8, repeat: 0)
            b[4] = UInt8((KeyLease >> 24) & 0xFF)
            b[5] = UInt8((KeyLease >> 16) & 0xFF)
            b[6] = UInt8((KeyLease >> 8) & 0xFF)
            b[7] = UInt8(KeyLease & 0xFF)
        }
        b[0] = UInt8((Lease >> 24) & 0xFF)
        b[1] = UInt8((Lease >> 16) & 0xFF)
        b[2] = UInt8((Lease >> 8) & 0xFF)
        b[3] = UInt8(Lease & 0xFF)
        return b
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size == 4) {
            KeyLease = 0
        } else if (b.size == 8) {
            KeyLease = (UInt32(b[4]) << 24) | (UInt32(b[5]) << 16) | (UInt32(b[6]) << 8) | UInt32(b[7])
        } else {
            throw ErrBuf()
        }
        Lease = (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
    }
}

// EDNS0_LLQ：Long Lived Queries（draft-sekar-dns-llq-01）。
// 因类型码已分配而补全实现。
public class EDNS0_LLQ <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0LLQ
    public var Version: UInt16 = 0
    public var Opcode: UInt16 = 0
    public var Error: UInt16 = 0
    public var Id: UInt64 = 0
    public var LeaseLife: UInt32 = 0

    public init() {}

    public func Option(): UInt16 {
        return EDNS0LLQ
    }

    public func pack(): Array<UInt8> {
        let b = Array<UInt8>(18, repeat: 0)
        b[0] = UInt8((Version >> 8) & 0xFF)
        b[1] = UInt8(Version & 0xFF)
        b[2] = UInt8((Opcode >> 8) & 0xFF)
        b[3] = UInt8(Opcode & 0xFF)
        b[4] = UInt8((Error >> 8) & 0xFF)
        b[5] = UInt8(Error & 0xFF)
        b[6] = UInt8((Id >> 56) & 0xFF)
        b[7] = UInt8((Id >> 48) & 0xFF)
        b[8] = UInt8((Id >> 40) & 0xFF)
        b[9] = UInt8((Id >> 32) & 0xFF)
        b[10] = UInt8((Id >> 24) & 0xFF)
        b[11] = UInt8((Id >> 16) & 0xFF)
        b[12] = UInt8((Id >> 8) & 0xFF)
        b[13] = UInt8(Id & 0xFF)
        b[14] = UInt8((LeaseLife >> 24) & 0xFF)
        b[15] = UInt8((LeaseLife >> 16) & 0xFF)
        b[16] = UInt8((LeaseLife >> 8) & 0xFF)
        b[17] = UInt8(LeaseLife & 0xFF)
        return b
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size < 18) {
            throw ErrBuf()
        }
        Version = UInt16((Int64(b[0]) << 8) | Int64(b[1]))
        Opcode = UInt16((Int64(b[2]) << 8) | Int64(b[3]))
        Error = UInt16((Int64(b[4]) << 8) | Int64(b[5]))
        Id = (UInt64(b[6]) << 56) | (UInt64(b[7]) << 48) | (UInt64(b[8]) << 40) | (UInt64(b[9]) << 32) |
            (UInt64(b[10]) << 24) | (UInt64(b[11]) << 16) | (UInt64(b[12]) << 8) | UInt64(b[13])
        LeaseLife = (UInt32(b[14]) << 24) | (UInt32(b[15]) << 16) | (UInt32(b[16]) << 8) | UInt32(b[17])
    }

    public func toString(): String {
        return "${Version} ${Opcode} ${Error} ${Id} ${LeaseLife}"
    }

    public func copy(): EDNS0 {
        let e = EDNS0_LLQ()
        e.Code = Code
        e.Version = Version
        e.Opcode = Opcode
        e.Error = Error
        e.Id = Id
        e.LeaseLife = LeaseLife
        return e
    }
}

// EDNS0_DAU 实现 EDNS0 "DNSSEC Algorithm Understood" 选项（RFC 6975）。
public class EDNS0_DAU <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0DAU
    public var AlgCode: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Option(): UInt16 {
        return EDNS0DAU
    }

    public func pack(): Array<UInt8> {
        return cloneBytes(AlgCode)
    }

    public func unpack(b: Array<UInt8>): Unit {
        AlgCode = cloneBytes(b)
    }

    public func toString(): String {
        var s = ""
        for (alg in AlgCode) {
            if (let Some(a) <- AlgorithmToString.get(alg)) {
                s += " " + a
            } else {
                s += " " + alg.toString()
            }
        }
        return s
    }

    public func copy(): EDNS0 {
        let e = EDNS0_DAU()
        e.Code = Code
        e.AlgCode = cloneBytes(AlgCode)
        return e
    }
}

// EDNS0_DHU 实现 EDNS0 "DS Hash Understood" 选项（RFC 6975）。
public class EDNS0_DHU <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0DHU
    public var AlgCode: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Option(): UInt16 {
        return EDNS0DHU
    }

    public func pack(): Array<UInt8> {
        return cloneBytes(AlgCode)
    }

    public func unpack(b: Array<UInt8>): Unit {
        AlgCode = cloneBytes(b)
    }

    public func toString(): String {
        var s = ""
        for (alg in AlgCode) {
            if (let Some(a) <- HashToString.get(alg)) {
                s += " " + a
            } else {
                s += " " + alg.toString()
            }
        }
        return s
    }

    public func copy(): EDNS0 {
        let e = EDNS0_DHU()
        e.Code = Code
        e.AlgCode = cloneBytes(AlgCode)
        return e
    }
}

// EDNS0_N3U 实现 EDNS0 "NSEC3 Hash Understood" 选项（RFC 6975）。
public class EDNS0_N3U <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0N3U
    public var AlgCode: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Option(): UInt16 {
        return EDNS0N3U
    }

    public func pack(): Array<UInt8> {
        return cloneBytes(AlgCode)
    }

    public func unpack(b: Array<UInt8>): Unit {
        AlgCode = cloneBytes(b)
    }

    public func toString(): String {
        // 复用哈希映射表
        var s = ""
        for (alg in AlgCode) {
            if (let Some(a) <- HashToString.get(alg)) {
                s += " " + a
            } else {
                s += " " + alg.toString()
            }
        }
        return s
    }

    public func copy(): EDNS0 {
        let e = EDNS0_N3U()
        e.Code = Code
        e.AlgCode = cloneBytes(AlgCode)
        return e
    }
}

// EDNS0_EXPIRE 实现 RFC 7314 的 EDNS0 expire 选项。
public class EDNS0_EXPIRE <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0EXPIRE
    public var Expire: UInt32 = 0
    // Empty 以向后兼容的方式表示空的 Expire 选项，不上 wire。
    public var Empty: Bool = false

    public init() {}

    public func Option(): UInt16 {
        return EDNS0EXPIRE
    }

    public func copy(): EDNS0 {
        let e = EDNS0_EXPIRE()
        e.Code = Code
        e.Expire = Expire
        e.Empty = Empty
        return e
    }

    public func pack(): Array<UInt8> {
        if (Empty) {
            return Array<UInt8>(0, repeat: 0)
        }
        let b = Array<UInt8>(4, repeat: 0)
        b[0] = UInt8((Expire >> 24) & 0xFF)
        b[1] = UInt8((Expire >> 16) & 0xFF)
        b[2] = UInt8((Expire >> 8) & 0xFF)
        b[3] = UInt8(Expire & 0xFF)
        return b
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size == 0) {
            // 零长度 EXPIRE 查询，见 RFC 7314 第 2 节
            Empty = true
            return
        }
        if (b.size < 4) {
            throw ErrBuf()
        }
        Expire = (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
        Empty = false
    }

    public func toString(): String {
        if (Empty) {
            return ""
        }
        return Expire.toString()
    }
}

// EDNS0_LOCAL 用于本地/实验目的（RFC 6891）。
// 选项码建议落在 [EDNS0LOCALSTART, EDNS0LOCALEND]，实际上任意未分配码
// 皆可用。选项内容原样放在 Data 中。
public class EDNS0_LOCAL <: EDNS0 {
    public var Code: UInt16 = 0
    public var Data: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Option(): UInt16 {
        return Code
    }

    public func toString(): String {
        return Code.toString() + ":0x" + HexEncode(Data)
    }

    public func copy(): EDNS0 {
        let e = EDNS0_LOCAL()
        e.Code = Code
        e.Data = cloneBytes(Data)
        return e
    }

    public func pack(): Array<UInt8> {
        return cloneBytes(Data)
    }

    public func unpack(b: Array<UInt8>): Unit {
        Data = cloneBytes(b)
    }
}

// EDNS0_TCP_KEEPALIVE 指示服务器保持 TCP 连接（RFC 7828）。
public class EDNS0_TCP_KEEPALIVE <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0TCPKEEPALIVE

    // Timeout 是 TCP 连接的空闲超时，单位 100 毫秒，网络字节序。
    // 为 0 时 pack 返回空。
    public var Timeout: UInt16 = 0

    // Length 是选项长度。已废弃，恒为 0。
    public var Length: UInt16 = 0

    public init() {}

    public func Option(): UInt16 {
        return EDNS0TCPKEEPALIVE
    }

    public func pack(): Array<UInt8> {
        if (Timeout > 0) {
            let b = Array<UInt8>(2, repeat: 0)
            b[0] = UInt8((Timeout >> 8) & 0xFF)
            b[1] = UInt8(Timeout & 0xFF)
            return b
        }
        return Array<UInt8>(0, repeat: 0)
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size == 0) {
            return
        }
        if (b.size == 2) {
            Timeout = UInt16((Int64(b[0]) << 8) | Int64(b[1]))
            return
        }
        throw DnsException("length mismatch, want 0/2 but got ${b.size}")
    }

    public func toString(): String {
        var s = "use tcp keep-alive"
        if (Timeout == 0) {
            s += ", timeout omitted"
        } else {
            s += ", timeout ${Int64(Timeout) * 100}ms"
        }
        return s
    }

    public func copy(): EDNS0 {
        let e = EDNS0_TCP_KEEPALIVE()
        e.Code = Code
        e.Timeout = Timeout
        e.Length = Length
        return e
    }
}

// EDNS0_PADDING 用于向请求/响应添加填充（RFC 7830）。
// 填充默认 SHOULD 为 0x0，但也 MAY 用其他值。
public class EDNS0_PADDING <: EDNS0 {
    public var Padding: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Option(): UInt16 {
        return EDNS0PADDING
    }

    public func pack(): Array<UInt8> {
        return cloneBytes(Padding)
    }

    public func unpack(b: Array<UInt8>): Unit {
        Padding = cloneBytes(b)
    }

    public func toString(): String {
        // Go fmt %0X（大写无分隔 hex）
        return asciiToUpper(HexEncode(Padding))
    }

    public func copy(): EDNS0 {
        let e = EDNS0_PADDING()
        e.Padding = cloneBytes(Padding)
        return e
    }
}

// ---------------------------------------------------------------------------
// 扩展 DNS 错误码（RFC 8914）
// ---------------------------------------------------------------------------

public const ExtendedErrorCodeOther: UInt16 = 0
public const ExtendedErrorCodeUnsupportedDNSKEYAlgorithm: UInt16 = 1
public const ExtendedErrorCodeUnsupportedDSDigestType: UInt16 = 2
public const ExtendedErrorCodeStaleAnswer: UInt16 = 3
public const ExtendedErrorCodeForgedAnswer: UInt16 = 4
public const ExtendedErrorCodeDNSSECIndeterminate: UInt16 = 5
public const ExtendedErrorCodeDNSBogus: UInt16 = 6
public const ExtendedErrorCodeSignatureExpired: UInt16 = 7
public const ExtendedErrorCodeSignatureNotYetValid: UInt16 = 8
public const ExtendedErrorCodeDNSKEYMissing: UInt16 = 9
public const ExtendedErrorCodeRRSIGsMissing: UInt16 = 10
public const ExtendedErrorCodeNoZoneKeyBitSet: UInt16 = 11
public const ExtendedErrorCodeNSECMissing: UInt16 = 12
public const ExtendedErrorCodeCachedError: UInt16 = 13
public const ExtendedErrorCodeNotReady: UInt16 = 14
public const ExtendedErrorCodeBlocked: UInt16 = 15
public const ExtendedErrorCodeCensored: UInt16 = 16
public const ExtendedErrorCodeFiltered: UInt16 = 17
public const ExtendedErrorCodeProhibited: UInt16 = 18
public const ExtendedErrorCodeStaleNXDOMAINAnswer: UInt16 = 19
public const ExtendedErrorCodeNotAuthoritative: UInt16 = 20
public const ExtendedErrorCodeNotSupported: UInt16 = 21
public const ExtendedErrorCodeNoReachableAuthority: UInt16 = 22
public const ExtendedErrorCodeNetworkError: UInt16 = 23
public const ExtendedErrorCodeInvalidData: UInt16 = 24
public const ExtendedErrorCodeSignatureExpiredBeforeValid: UInt16 = 25
public const ExtendedErrorCodeTooEarly: UInt16 = 26
public const ExtendedErrorCodeUnsupportedNSEC3IterValue: UInt16 = 27
public const ExtendedErrorCodeUnableToConformToPolicy: UInt16 = 28
public const ExtendedErrorCodeSynthesized: UInt16 = 29
public const ExtendedErrorCodeInvalidQueryType: UInt16 = 30

func buildExtendedErrorCodeToString(): HashMap<UInt16, String> {
    let m = HashMap<UInt16, String>()
    m.add(ExtendedErrorCodeOther, "Other")
    m.add(ExtendedErrorCodeUnsupportedDNSKEYAlgorithm, "Unsupported DNSKEY Algorithm")
    m.add(ExtendedErrorCodeUnsupportedDSDigestType, "Unsupported DS Digest Type")
    m.add(ExtendedErrorCodeStaleAnswer, "Stale Answer")
    m.add(ExtendedErrorCodeForgedAnswer, "Forged Answer")
    m.add(ExtendedErrorCodeDNSSECIndeterminate, "DNSSEC Indeterminate")
    m.add(ExtendedErrorCodeDNSBogus, "DNSSEC Bogus")
    m.add(ExtendedErrorCodeSignatureExpired, "Signature Expired")
    m.add(ExtendedErrorCodeSignatureNotYetValid, "Signature Not Yet Valid")
    m.add(ExtendedErrorCodeDNSKEYMissing, "DNSKEY Missing")
    m.add(ExtendedErrorCodeRRSIGsMissing, "RRSIGs Missing")
    m.add(ExtendedErrorCodeNoZoneKeyBitSet, "No Zone Key Bit Set")
    m.add(ExtendedErrorCodeNSECMissing, "NSEC Missing")
    m.add(ExtendedErrorCodeCachedError, "Cached Error")
    m.add(ExtendedErrorCodeNotReady, "Not Ready")
    m.add(ExtendedErrorCodeBlocked, "Blocked")
    m.add(ExtendedErrorCodeCensored, "Censored")
    m.add(ExtendedErrorCodeFiltered, "Filtered")
    m.add(ExtendedErrorCodeProhibited, "Prohibited")
    m.add(ExtendedErrorCodeStaleNXDOMAINAnswer, "Stale NXDOMAIN Answer")
    m.add(ExtendedErrorCodeNotAuthoritative, "Not Authoritative")
    m.add(ExtendedErrorCodeNotSupported, "Not Supported")
    m.add(ExtendedErrorCodeNoReachableAuthority, "No Reachable Authority")
    m.add(ExtendedErrorCodeNetworkError, "Network Error")
    m.add(ExtendedErrorCodeInvalidData, "Invalid Data")
    m.add(ExtendedErrorCodeSignatureExpiredBeforeValid, "Signature Expired Before Valid")
    m.add(ExtendedErrorCodeTooEarly, "Too Early")
    m.add(ExtendedErrorCodeUnsupportedNSEC3IterValue, "Unsupported NSEC3 Iterations Value")
    m.add(ExtendedErrorCodeUnableToConformToPolicy, "Unable To Conform To Policy")
    m.add(ExtendedErrorCodeSynthesized, "Synthesized")
    m.add(ExtendedErrorCodeInvalidQueryType, "Invalid Query Type")
    return m
}

// ExtendedErrorCodeToString 是扩展错误信息码到可读描述的映射表。
public let ExtendedErrorCodeToString: HashMap<UInt16, String> = buildExtendedErrorCodeToString()

// StringToExtendedErrorCode 是可读描述到扩展错误信息码的映射表
// （Go reverseInt16(ExtendedErrorCodeToString)）。
public let StringToExtendedErrorCode: HashMap<String, UInt16> = buildStringToExtendedErrorCode()

func buildStringToExtendedErrorCode(): HashMap<String, UInt16> {
    let m = HashMap<String, UInt16>()
    for ((code, desc) in ExtendedErrorCodeToString) {
        m.add(desc, code)
    }
    return m
}

// EDNS0_EDE 选项用于返回 DNS 错误起因的附加信息（RFC 8914）。
public class EDNS0_EDE <: EDNS0 {
    public var InfoCode: UInt16 = 0
    public var ExtraText: String = ""

    public init() {}

    public func Option(): UInt16 {
        return EDNS0EDE
    }

    public func copy(): EDNS0 {
        let e = EDNS0_EDE()
        e.InfoCode = InfoCode
        e.ExtraText = ExtraText
        return e
    }

    public func toString(): String {
        var info = InfoCode.toString()
        if (let Some(s) <- ExtendedErrorCodeToString.get(InfoCode)) {
            info += " (${s})"
        }
        return "${info}: (${ExtraText})"
    }

    public func pack(): Array<UInt8> {
        let t = ExtraText.toArray()
        return Array<UInt8>(2 + t.size, { i =>
            if (i == 0) {
                UInt8((InfoCode >> 8) & 0xFF)
            } else if (i == 1) {
                UInt8(InfoCode & 0xFF)
            } else {
                t[i - 2]
            }
        })
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size < 2) {
            throw ErrBuf()
        }
        InfoCode = UInt16((Int64(b[0]) << 8) | Int64(b[1]))
        if (b.size > 2) {
            ExtraText = bytesToString(b[2..b.size])
        } else {
            ExtraText = ""
        }
    }
}

// EDNS0_ESU：ENUM Source-URI Extension 选项。
public class EDNS0_ESU <: EDNS0 {
    public var Code: UInt16 = 0 // 恒为 EDNS0ESU
    public var Uri: String = ""

    public init() {}

    public func Option(): UInt16 {
        return EDNS0ESU
    }

    public func toString(): String {
        return Uri
    }

    public func copy(): EDNS0 {
        let e = EDNS0_ESU()
        e.Code = Code
        e.Uri = Uri
        return e
    }

    public func pack(): Array<UInt8> {
        return Uri.toArray()
    }

    public func unpack(b: Array<UInt8>): Unit {
        Uri = bytesToString(b)
    }
}

// ---------------------------------------------------------------------------
// makeDataOpt / packDataOpt / unpackDataOpt
// ---------------------------------------------------------------------------

// makeDataOpt 按选项码构造 EDNS0 选项（未知码回退 EDNS0_LOCAL）。
// Cangjie match 的标识符模式是绑定语义，不能直接写常量名，故用字面量分支
// （与上方 EDNS0* 常量一一对应）。
func makeDataOpt(code: UInt16): EDNS0 {
    match (code) {
        case 0x1 => return EDNS0_LLQ() // EDNS0LLQ
        case 0x2 => return EDNS0_UL() // EDNS0UL
        case 0x3 => return EDNS0_NSID() // EDNS0NSID
        case 0x4 => return EDNS0_ESU() // EDNS0ESU
        case 0x5 => return EDNS0_DAU() // EDNS0DAU
        case 0x6 => return EDNS0_DHU() // EDNS0DHU
        case 0x7 => return EDNS0_N3U() // EDNS0N3U
        case 0x8 => return EDNS0_SUBNET() // EDNS0SUBNET
        case 0x9 => return EDNS0_EXPIRE() // EDNS0EXPIRE
        case 0xa => return EDNS0_COOKIE() // EDNS0COOKIE
        case 0xb => return EDNS0_TCP_KEEPALIVE() // EDNS0TCPKEEPALIVE
        case 0xc => return EDNS0_PADDING() // EDNS0PADDING
        case 0xf => return EDNS0_EDE() // EDNS0EDE
        case _ =>
            let e = EDNS0_LOCAL()
            e.Code = code
            return e
    }
}

// unpackDataOpt 从 msg[off:] 解包 EDNS0 选项列表
// （对应 Go msg_helpers.go unpackDataOpt）。
func unpackDataOpt(msg: Array<UInt8>, off: Int64): (ArrayList<EDNS0>, Int64) {
    let edns = ArrayList<EDNS0>()
    var o = off
    while (o < msg.size) {
        if (o + 4 > msg.size) {
            throw DnsException("overflow unpacking opt")
        }
        let code = UInt16((Int64(msg[o]) << 8) | Int64(msg[o + 1]))
        o += 2
        let optlen = UInt16((Int64(msg[o]) << 8) | Int64(msg[o + 1]))
        o += 2
        if (o + Int64(optlen) > msg.size) {
            throw DnsException("overflow unpacking opt")
        }
        let opt = makeDataOpt(code)
        opt.unpack(msg[o..o + Int64(optlen)])
        edns.add(opt)
        o += Int64(optlen)
    }
    return (edns, o)
}

// packDataOpt 把 EDNS0 选项列表打包进 msg[off:]
// （对应 Go msg_helpers.go packDataOpt）。
func packDataOpt(options: ArrayList<EDNS0>, msg: Array<UInt8>, off: Int64): Int64 {
    var o = off
    for (el in options) {
        let b = el.pack() // 出错抛 DnsException（Go 返回 err）
        if (o + 4 > msg.size) {
            throw DnsException("overflow packing opt")
        }
        msg[o] = UInt8((Int64(el.Option()) >> 8) & 0xFF) // 选项码
        msg[o + 1] = UInt8(el.Option() & 0xFF)
        msg[o + 2] = UInt8((Int64(b.size) >> 8) & 0xFF) // 长度
        msg[o + 3] = UInt8(Int64(b.size) & 0xFF)
        o += 4
        if (o + b.size > msg.size) {
            throw DnsException("overflow packing opt")
        }
        // 实际数据
        for (i in 0..b.size) {
            msg[o + i] = b[i]
        }
        o += b.size
    }
    return o
}

// ---------------------------------------------------------------------------
// OPT RR
// ---------------------------------------------------------------------------

// OPT 是追加到消息以传递附加（元）信息的 EDNS0 RR（RFC 6891）。
// 字段名 Option 遮蔽泛型类型 Option<T>，len 签名经别名 OptCompression 书写。
public class OPT <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Option: ArrayList<EDNS0> = ArrayList<EDNS0>()

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let opts = ArrayList<EDNS0>()
        for (e in Option) {
            opts.add(e.copy())
        }
        let r = OPT()
        r.Hdr = Hdr.copyHeader()
        r.Option = opts
        return r
    }

    public func len(off: Int64, compression: OptCompression): Int64 {
        var l = Hdr.len(off, compression)
        for (o in Option) {
            l += 4 // 选项码 2 字节 + 选项长度 2 字节
            try {
                let lo = o.pack()
                l += lo.size
            } catch (e: DnsException) {
                // Go 忽略 pack 错误（lo 为 nil 时长度按 0 计）
            }
        }
        return l
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packDataOpt(Option, msg, off)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (opts, o) = unpackDataOpt(msg, off)
        Option = opts
        return o
    }

    // Version 返回所用 EDNS 版本。只有 0 有定义。
    public func Version(): UInt8 {
        return UInt8((Hdr.Ttl & 0x00FF0000) >> 16)
    }

    // SetVersion 设置 EDNS 版本，通常为 0。
    public func SetVersion(v: UInt8): Unit {
        Hdr.Ttl = (Hdr.Ttl & 0xFF00FFFF) | (UInt32(v) << 16)
    }

    // ExtendedRcode 返回 EDNS 扩展 RCODE 字段（TTL 高 8 位移到 12-15 位）。
    public func ExtendedRcode(): Int64 {
        return Int64((Hdr.Ttl & 0xFF000000) >> 24) << 4
    }

    // SetExtendedRcode 设置 EDNS 扩展 RCODE 字段。
    // 非 extended RCODE 时会把扩展 RCODE 字段清 0。
    public func SetExtendedRcode(v: UInt16): Unit {
        Hdr.Ttl = (Hdr.Ttl & 0x00FFFFFF) | (UInt32(v >> 4) << 24)
    }

    // UDPSize 返回 UDP 缓冲区大小。
    public func UDPSize(): UInt16 {
        return Hdr.Class
    }

    // SetUDPSize 设置 UDP 缓冲区大小。
    public func SetUDPSize(size: UInt16): Unit {
        Hdr.Class = size
    }

    // Do 返回 DO（DNSSEC OK）位的值。
    public func Do(): Bool {
        return (Hdr.Ttl & _DO) == _DO
    }

    // SetDo 设置 DO（DNSSEC OK）位（Go 无参形式）。
    public func SetDo(): Unit {
        Hdr.Ttl |= _DO
    }

    // SetDoWith 按 v 设置 DO（DNSSEC OK）位（Go 变参形式 SetDo(do)）。
    public func SetDoWith(v: Bool): Unit {
        if (v) {
            Hdr.Ttl |= _DO
        } else {
            Hdr.Ttl &= 0xFFFF7FFF // &^= _DO
        }
    }

    // Z 以 UInt16 返回 OPT RR 的 Z 部分（仅低 15 位有效）。
    public func Z(): UInt16 {
        return UInt16(Hdr.Ttl & 0x7FFF)
    }

    // SetZ 设置 Z 部分，仅 z 的低 15 位有效。
    public func SetZ(z: UInt16): Unit {
        Hdr.Ttl = (Hdr.Ttl & 0xFFFF8000) | UInt32(z & 0x7FFF)
    }

    public func toString(): String {
        var s = "\n;; OPT PSEUDOSECTION:\n; EDNS: version " + Version().toString() + "; "
        if (Do()) {
            s += "flags: do; "
        } else {
            s += "flags:; "
        }
        if ((Hdr.Ttl & 0x7FFF) != 0) {
            s += "MBZ: 0x" + hex4(Hdr.Ttl & 0x7FFF) + ", "
        }
        s += "udp: " + UDPSize().toString()

        for (o in Option) {
            match (o) {
                case _: EDNS0_NSID =>
                    s += "\n; NSID: " + o.toString()
                    try {
                        let h = o.pack()
                        var r = ""
                        for (c in h) {
                            try {
                                r += "(" + String.fromUtf8(Array<UInt8>(1, repeat: c)) + ")"
                            } catch (e: IllegalArgumentException) {
                                // 单字节非法 UTF-8（Go string(c) 可承载），跳过
                            }
                        }
                        s += "  " + r
                    } catch (e: DnsException) {
                        // Go：pack 出错时不追加
                    }
                case _: EDNS0_SUBNET => s += "\n; SUBNET: " + o.toString()
                case _: EDNS0_COOKIE => s += "\n; COOKIE: " + o.toString()
                case _: EDNS0_EXPIRE => s += "\n; EXPIRE: " + o.toString()
                case _: EDNS0_TCP_KEEPALIVE => s += "\n; KEEPALIVE: " + o.toString()
                case _: EDNS0_UL => s += "\n; UPDATE LEASE: " + o.toString()
                case _: EDNS0_LLQ => s += "\n; LONG LIVED QUERIES: " + o.toString()
                case _: EDNS0_DAU => s += "\n; DNSSEC ALGORITHM UNDERSTOOD: " + o.toString()
                case _: EDNS0_DHU => s += "\n; DS HASH UNDERSTOOD: " + o.toString()
                case _: EDNS0_N3U => s += "\n; NSEC3 HASH UNDERSTOOD: " + o.toString()
                case _: EDNS0_LOCAL => s += "\n; LOCAL OPT: " + o.toString()
                case _: EDNS0_PADDING => s += "\n; PADDING: " + o.toString()
                case _: EDNS0_EDE => s += "\n; EDE: " + o.toString()
                case _: EDNS0_ESU => s += "\n; ESU: " + o.toString()
                case _ => ""
            }
        }
        return s
    }
}

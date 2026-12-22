// DNS 报文类型层：wire 常量、异常、RR 接口、RR_Header、Question、Wire 头、
// 类型/类/Opcode/Rcode/算法/哈希映射表，以及全部 RR 记录类。
// 移植自 miekg/dns v1.1.63 的 dns.go/types.go/ztypes.go/zmsg.go/
// reverse.go/defaults.go/dnssec.go(常量与表部分)。
//
// 设计要点：
// - RR 为接口（<: ToString），每个 RR 类实现 Header/copy/len/pack/unpack/toString。
// - pack/unpack 以异常（DnsException 族）代替 Go 的 (off, err) 双返回值；
//   Go 代码中 `if err != nil { return off, err }` 的逐层传播由异常栈自动完成。
// - A/AAAA 的 IP 以 Array<UInt8> 存储（对应 Go net.IP）；IPString 对应
//   net.IP.String()（v4-mapped 16 字节输出无前缀 dotted quad）。
// - 字节保真：Cangjie String 仅能承载合法 UTF-8（String.fromUtf8 对非法序列抛
//   IllegalArgumentException），因此 txt/octet/any 类原始字节字段统一以
//   “转义呈现格式”存储：unpack 时原始字节转义为 \DDD 形式的 ASCII 文本，
//   pack 时反转义回原始字节；存储形式本身即 miekg 的展示格式，String() 直接
//   使用存储形式。用户直接设置纯 ASCII 字段时行为与 miekg 完全一致。
// - 整数转 UInt8/UInt16 前必须 & 0xFF / & 0xFFFF 掩码（Cangjie checked cast
//   溢出会抛 OverflowException）。
// - OPT/SVCB/HTTPS 类分别在 edns.cj / svcb.cj 中定义；TypeToRR 注册表在
//   msg.cj 中定义（依赖全部 RR 类）。

package mutsumi_base.common.dnsmsg

import std.collection.{ArrayList, HashMap, HashSet}
import mutsumi_base.common.netip

// ---------------------------------------------------------------------------
// 常量：RR 类型（valid RR_Header.Rrtype and Question.Qtype）
// ---------------------------------------------------------------------------

public const TypeNone: UInt16 = 0
public const TypeA: UInt16 = 1
public const TypeNS: UInt16 = 2
public const TypeMD: UInt16 = 3
public const TypeMF: UInt16 = 4
public const TypeCNAME: UInt16 = 5
public const TypeSOA: UInt16 = 6
public const TypeMB: UInt16 = 7
public const TypeMG: UInt16 = 8
public const TypeMR: UInt16 = 9
public const TypeNULL: UInt16 = 10
public const TypePTR: UInt16 = 12
public const TypeHINFO: UInt16 = 13
public const TypeMINFO: UInt16 = 14
public const TypeMX: UInt16 = 15
public const TypeTXT: UInt16 = 16
public const TypeRP: UInt16 = 17
public const TypeAFSDB: UInt16 = 18
public const TypeX25: UInt16 = 19
public const TypeISDN: UInt16 = 20
public const TypeRT: UInt16 = 21
public const TypeNSAPPTR: UInt16 = 23
public const TypeSIG: UInt16 = 24
public const TypeKEY: UInt16 = 25
public const TypePX: UInt16 = 26
public const TypeGPOS: UInt16 = 27
public const TypeAAAA: UInt16 = 28
public const TypeLOC: UInt16 = 29
public const TypeNXT: UInt16 = 30
public const TypeEID: UInt16 = 31
public const TypeNIMLOC: UInt16 = 32
public const TypeSRV: UInt16 = 33
public const TypeATMA: UInt16 = 34
public const TypeNAPTR: UInt16 = 35
public const TypeKX: UInt16 = 36
public const TypeCERT: UInt16 = 37
public const TypeDNAME: UInt16 = 39
public const TypeOPT: UInt16 = 41 // EDNS
public const TypeAPL: UInt16 = 42
public const TypeDS: UInt16 = 43
public const TypeSSHFP: UInt16 = 44
public const TypeIPSECKEY: UInt16 = 45
public const TypeRRSIG: UInt16 = 46
public const TypeNSEC: UInt16 = 47
public const TypeDNSKEY: UInt16 = 48
public const TypeDHCID: UInt16 = 49
public const TypeNSEC3: UInt16 = 50
public const TypeNSEC3PARAM: UInt16 = 51
public const TypeTLSA: UInt16 = 52
public const TypeSMIMEA: UInt16 = 53
public const TypeHIP: UInt16 = 55
public const TypeNINFO: UInt16 = 56
public const TypeRKEY: UInt16 = 57
public const TypeTALINK: UInt16 = 58
public const TypeCDS: UInt16 = 59
public const TypeCDNSKEY: UInt16 = 60
public const TypeOPENPGPKEY: UInt16 = 61
public const TypeCSYNC: UInt16 = 62
public const TypeZONEMD: UInt16 = 63
public const TypeSVCB: UInt16 = 64
public const TypeHTTPS: UInt16 = 65
public const TypeSPF: UInt16 = 99
public const TypeUINFO: UInt16 = 100
public const TypeUID: UInt16 = 101
public const TypeGID: UInt16 = 102
public const TypeUNSPEC: UInt16 = 103
public const TypeNID: UInt16 = 104
public const TypeL32: UInt16 = 105
public const TypeL64: UInt16 = 106
public const TypeLP: UInt16 = 107
public const TypeEUI48: UInt16 = 108
public const TypeEUI64: UInt16 = 109
public const TypeNXNAME: UInt16 = 128
public const TypeURI: UInt16 = 256
public const TypeCAA: UInt16 = 257
public const TypeAVC: UInt16 = 258
public const TypeAMTRELAY: UInt16 = 260

public const TypeTKEY: UInt16 = 249
public const TypeTSIG: UInt16 = 250

// valid Question.Qtype only
public const TypeIXFR: UInt16 = 251
public const TypeAXFR: UInt16 = 252
public const TypeMAILB: UInt16 = 253
public const TypeMAILA: UInt16 = 254
public const TypeANY: UInt16 = 255

public const TypeTA: UInt16 = 32768
public const TypeDLV: UInt16 = 32769
public const TypeReserved: UInt16 = 65535

// ---------------------------------------------------------------------------
// 常量：Class（valid Question.Qclass）
// ---------------------------------------------------------------------------

public const ClassINET: UInt16 = 1
public const ClassCSNET: UInt16 = 2
public const ClassCHAOS: UInt16 = 3
public const ClassHESIOD: UInt16 = 4
public const ClassNONE: UInt16 = 254
public const ClassANY: UInt16 = 255

// ---------------------------------------------------------------------------
// 常量：Rcode（Message Response Codes）
// ---------------------------------------------------------------------------

public const RcodeSuccess: Int64 = 0 // NOERROR
public const RcodeFormatError: Int64 = 1 // FORMERR
public const RcodeServerFailure: Int64 = 2 // SERVFAIL
public const RcodeNameError: Int64 = 3 // NXDOMAIN
public const RcodeNotImplemented: Int64 = 4 // NOTIMP
public const RcodeRefused: Int64 = 5 // REFUSED
public const RcodeYXDomain: Int64 = 6 // YXDOMAIN
public const RcodeYXRrset: Int64 = 7 // YXRRSET
public const RcodeNXRrset: Int64 = 8 // NXRRSET
public const RcodeNotAuth: Int64 = 9 // NOTAUTH
public const RcodeNotZone: Int64 = 10 // NOTZONE
public const RcodeBadSig: Int64 = 16 // BADSIG（TSIG）
public const RcodeBadVers: Int64 = 16 // BADVERS（EDNS0）
public const RcodeBadKey: Int64 = 17 // BADKEY
public const RcodeBadTime: Int64 = 18 // BADTIME
public const RcodeBadMode: Int64 = 19 // BADMODE
public const RcodeBadName: Int64 = 20 // BADNAME
public const RcodeBadAlg: Int64 = 21 // BADALG
public const RcodeBadTrunc: Int64 = 22 // BADTRUNC
public const RcodeBadCookie: Int64 = 23 // BADCOOKIE

// ---------------------------------------------------------------------------
// 常量：Opcode（Message Opcodes. There is no 3.）
// ---------------------------------------------------------------------------

public const OpcodeQuery: Int64 = 0
public const OpcodeIQuery: Int64 = 1
public const OpcodeStatus: Int64 = 2
public const OpcodeNotify: Int64 = 4
public const OpcodeUpdate: Int64 = 5

// ---------------------------------------------------------------------------
// 常量：消息尺寸
// ---------------------------------------------------------------------------

// DefaultMsgSize 是大于 512 字节消息的标准默认尺寸。
public const DefaultMsgSize: Int64 = 4096
// MinMsgSize 是 DNS 报文的最小尺寸。
public const MinMsgSize: Int64 = 512
// MaxMsgSize 是 DNS 报文的最大尺寸。
public const MaxMsgSize: Int64 = 65535

// ---------------------------------------------------------------------------
// 常量：头部 wire 布局（包内私有）
// ---------------------------------------------------------------------------

const headerSize: Int64 = 12

// Header.Bits
const qrBit: UInt16 = 0x8000 // query/response (response=1)
const aaBit: UInt16 = 0x0400 // authoritative
const tcBit: UInt16 = 0x0200 // truncated
const rdBit: UInt16 = 0x0100 // recursion desired
const raBit: UInt16 = 0x0080 // recursion available
const zBit: UInt16 = 0x0040 // Z
const adBit: UInt16 = 0x0020 // authenticated data
const cdBit: UInt16 = 0x0010 // checking disabled

// 压缩与域名限制（包内私有）
const maxCompressionOffset: Int64 = 0x4000 // 14 位压缩指针上限
const maxDomainNameWireOctets: Int64 = 255 // RFC 1035 2.3.4
const maxCompressionPointers: Int64 = 126 // 语义合法报文的最大压缩指针数
const maxDomainNamePresentationLength: Int64 = 1004 // 展示格式域名最大长度

// IPv4 编码为 IPv6 地址时的前缀
const ipv4InIPv6Prefix: String = "::ffff:"

// ---------------------------------------------------------------------------
// 常量：Certificate Types（RFC 4398）
// ---------------------------------------------------------------------------

public const CertPKIX: UInt16 = 1
public const CertSPKI: UInt16 = 2
public const CertPGP: UInt16 = 3
public const CertIPIX: UInt16 = 4
public const CertISPKI: UInt16 = 5
public const CertIPGP: UInt16 = 6
public const CertACPKIX: UInt16 = 7
public const CertIACPKIX: UInt16 = 8
public const CertURI: UInt16 = 253
public const CertOID: UInt16 = 254

// ---------------------------------------------------------------------------
// 常量：DNSSEC 算法（RFC 4034 等）
// ---------------------------------------------------------------------------

public const RSAMD5: UInt8 = 1
public const DH: UInt8 = 2
public const DSA: UInt8 = 3
public const RSASHA1: UInt8 = 5
public const DSANSEC3SHA1: UInt8 = 6
public const RSASHA1NSEC3SHA1: UInt8 = 7
public const RSASHA256: UInt8 = 8
public const RSASHA512: UInt8 = 10
public const ECCGOST: UInt8 = 12
public const ECDSAP256SHA256: UInt8 = 13
public const ECDSAP384SHA384: UInt8 = 14
public const ED25519: UInt8 = 15
public const ED448: UInt8 = 16
public const INDIRECT: UInt8 = 252
public const PRIVATEDNS: UInt8 = 253 // 私有（实验性）密钥
public const PRIVATEOID: UInt8 = 254

// DNSSEC 哈希算法代码
public const SHA1: UInt8 = 1 // RFC 4034
public const SHA256: UInt8 = 2 // RFC 4509
public const GOST94: UInt8 = 3 // RFC 5933
public const SHA384: UInt8 = 4 // 实验性
public const SHA512: UInt8 = 5 // 实验性

// DNSKEY 标志位
public const SEP: UInt16 = 0x0001
public const REVOKE: UInt16 = 0x0080
public const ZONE: UInt16 = 0x0100

// ---------------------------------------------------------------------------
// 异常：DnsException 族（对应 Go 的 *Error 与预定义 Err* 变量）
// ---------------------------------------------------------------------------

// DnsException 表示 DNS 错误，消息统一带 "dns: " 前缀。
public open class DnsException <: Exception {
    public init(err: String) {
        super("dns: " + err)
    }
}

// ErrBuf 表示缓冲区对消息而言太小。
public class ErrBuf <: DnsException {
    public init() {
        super("buffer size too small")
    }
}

// ErrExtendedRcode 表示坏的扩展 rcode。
public class ErrExtendedRcode <: DnsException {
    public init() {
        super("bad extended rcode")
    }
}

// ErrFqdn 表示域名缺少结尾点。
public class ErrFqdn <: DnsException {
    public init() {
        super("domain must be fully qualified")
    }
}

// ErrId 表示消息 ID 不匹配。
public class ErrId <: DnsException {
    public init() {
        super("id mismatch")
    }
}

// ErrLongDomain 表示域名超过 255 wire 字节。
public class ErrLongDomain <: DnsException {
    public init() {
        super("domain name exceeded 255 wire-format octets")
    }
}

// ErrRcode 表示坏的 rcode。
public class ErrRcode <: DnsException {
    public init() {
        super("bad rcode")
    }
}

// ErrRdata 表示坏的 rdata。
public class ErrRdata <: DnsException {
    public init() {
        super("bad rdata")
    }
}

// ---------------------------------------------------------------------------
// IP 工具（对应 Go net.IP 的相关语义）
// ---------------------------------------------------------------------------

// isV4Mapped 判断 16 字节地址是否为 IPv4-mapped（::ffff:a.b.c.d）。
func isV4Mapped(ip: Array<UInt8>): Bool {
    if (ip.size != 16) {
        return false
    }
    var i = 0
    while (i < 10) {
        if (ip[i] != 0) {
            return false
        }
        i += 1
    }
    return ip[10] == 0xFF && ip[11] == 0xFF
}

// to4Bytes 对应 Go net.IP.To4()：4 字节原样拷贝；v4-mapped 16 字节取末 4 字节；
// 其余返回空数组（对应 Go 的 nil）。
public func to4Bytes(ip: Array<UInt8>): Array<UInt8> {
    if (ip.size == 4) {
        return cloneBytes(ip)
    }
    if (ip.size == 16 && isV4Mapped(ip)) {
        let out = Array<UInt8>(4, repeat: 0)
        out[0] = ip[12]
        out[1] = ip[13]
        out[2] = ip[14]
        out[3] = ip[15]
        return out
    }
    return Array<UInt8>(0, repeat: 0)
}

// dottedQuad 输出点分十进制（b.size == 4）。
func dottedQuad(b: Array<UInt8>): String {
    return "${b[0]}.${b[1]}.${b[2]}.${b[3]}"
}

// IPString 对应 Go net.IP.String()：
// 4 字节 -> 点分十进制；16 字节 v4-mapped -> 无前缀点分十进制；
// 16 字节其它 -> netip.Addr 字符串；其它 -> "<nil>"。
public func IPString(ip: Array<UInt8>): String {
    if (ip.size == 4) {
        return dottedQuad(ip)
    }
    if (ip.size == 16) {
        let v4 = to4Bytes(ip)
        if (v4.size == 4) {
            return dottedQuad(v4)
        }
        return netip.AddrFrom16(ip).toString()
    }
    return "<nil>"
}

// ---------------------------------------------------------------------------
// CompressionMap：域名压缩偏移表（对应 Go compressionMap）
// ---------------------------------------------------------------------------

// CompressionMap 用于在不改变公共 API 签名的前提下，让内部 packDomainName
// 调用使用更高效的压缩表。ext 为外部调用方（map[string]int，公共
// PackDomainName 入口），intMap 为内部调用方（map[string]uint16，Msg.Pack）。
public class CompressionMap {
    var ext: Option<HashMap<String, Int64>> = None
    var intMap: Option<HashMap<String, UInt16>> = None

    public init() {}

    // extMap 形式：外部压缩表。
    public init(extMap: HashMap<String, Int64>) {
        ext = Some(extMap)
    }

    // intMap 形式：内部压缩表。
    public init(intMap: HashMap<String, UInt16>) {
        this.intMap = Some(intMap)
    }

    func valid(): Bool {
        return intMap.isSome() || ext.isSome()
    }

    func insert(s: String, pos: Int64): Unit {
        if (let Some(e) <- ext) {
            e[s] = pos
        } else if (let Some(i) <- intMap) {
            i[s] = UInt16(pos & 0xFFFF)
        }
    }

    func find(s: String): Option<Int64> {
        if (let Some(e) <- ext) {
            return e.get(s)
        }
        if (let Some(i) <- intMap) {
            let v = i.get(s)
            if (v.isSome()) {
                return Some(Int64(v.getOrThrow()))
            }
        }
        return None
    }
}

// ---------------------------------------------------------------------------
// RR 接口与 RR_Header
// ---------------------------------------------------------------------------

// RR 表示一条资源记录。
public interface RR <: ToString {
    // Header 返回资源记录的头部（rdata 之前的全部内容）。
    func Header(): RR_Header
    // copy 返回 RR 的副本。
    func copy(): RR
    // len 返回 wire 格式下 RR 压缩（compression 非空时）或非压缩的长度（字节）。
    func len(off: Int64, compression: Option<HashSet<String>>): Int64
    // pack 把 RDATA 打包进 wire 格式（头部已打包进 msg）。
    func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64
    // unpack 从 wire 格式解包 RDATA（仅在头部已填充的新 RR 上调用）。
    func unpack(msg: Array<UInt8>, off: Int64): Int64
}

// RR_Header 是所有 DNS 资源记录共享的头部。
public class RR_Header {
    public var Name: String = ""
    public var Rrtype: UInt16 = 0
    public var Class: UInt16 = 0
    public var Ttl: UInt32 = 0
    public var Rdlength: UInt16 = 0 // 头部之后数据的长度

    public init() {}

    public init(name: String, rrtype: UInt16, cls: UInt16, ttl: UInt32) {
        Name = name
        Rrtype = rrtype
        Class = cls
        Ttl = ttl
    }

    public func Header(): RR_Header {
        return this
    }

    // copyHeader 提供头部副本（对应 Go 中 RR_Header 值拷贝语义）。
    public func copyHeader(): RR_Header {
        return RR_Header(Name, Rrtype, Class, Ttl)
    }

    public func toString(): String {
        var s = ""
        if (Rrtype == TypeOPT) {
            s = ";"
            // and maybe other things
        }
        s += sprintName(Name) + "\t"
        s += Ttl.toString() + "\t"
        s += classToString(Class) + "\t"
        s += typeToString(Rrtype) + "\t"
        return s
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        return domainNameLen(Name, off, compression, true) + 10 // rrtype(2)+class(2)+ttl(4)+rdlength(2)
    }
}

// ---------------------------------------------------------------------------
// Question 与 wire 头部
// ---------------------------------------------------------------------------

// Question 表示一个 DNS 问题。通常只有一条。
public struct Question <: ToString {
    public var Name: String // "cdomain-name"：可压缩编码
    public var Qtype: UInt16
    public var Qclass: UInt16

    public init(name: String, qtype: UInt16, qclass: UInt16) {
        Name = name
        Qtype = qtype
        Qclass = qclass
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        return domainNameLen(Name, off, compression, true) + 2 + 2
    }

    public func toString(): String {
        // 前缀 ; （如 dig），注意保留 miekg 中类型前的多余空格
        var s = ";" + sprintName(Name) + "\t"
        s += classToString(Qclass) + "\t"
        s += " " + typeToString(Qtype)
        return s
    }
}

// WireHeader 是 DNS 报文头部的 wire 格式（对应 Go 的 Header）。
public struct WireHeader {
    public var Id: UInt16 = 0
    public var Bits: UInt16 = 0
    public var Qdcount: UInt16 = 0
    public var Ancount: UInt16 = 0
    public var Nscount: UInt16 = 0
    public var Arcount: UInt16 = 0

    public init() {}

    public init(id: UInt16, bits: UInt16, qdcount: UInt16, ancount: UInt16, nscount: UInt16, arcount: UInt16) {
        Id = id
        Bits = bits
        Qdcount = qdcount
        Ancount = ancount
        Nscount = nscount
        Arcount = arcount
    }
}

// ---------------------------------------------------------------------------
// 映射表与查询函数
// ---------------------------------------------------------------------------

func buildTypeToString(): HashMap<UInt16, String> {
    let m = HashMap<UInt16, String>()
    m[TypeA] = "A"
    m[TypeAAAA] = "AAAA"
    m[TypeAFSDB] = "AFSDB"
    m[TypeAMTRELAY] = "AMTRELAY"
    m[TypeANY] = "ANY"
    m[TypeAPL] = "APL"
    m[TypeATMA] = "ATMA"
    m[TypeAVC] = "AVC"
    m[TypeAXFR] = "AXFR"
    m[TypeCAA] = "CAA"
    m[TypeCDNSKEY] = "CDNSKEY"
    m[TypeCDS] = "CDS"
    m[TypeCERT] = "CERT"
    m[TypeCNAME] = "CNAME"
    m[TypeCSYNC] = "CSYNC"
    m[TypeDHCID] = "DHCID"
    m[TypeDLV] = "DLV"
    m[TypeDNAME] = "DNAME"
    m[TypeDNSKEY] = "DNSKEY"
    m[TypeDS] = "DS"
    m[TypeEID] = "EID"
    m[TypeEUI48] = "EUI48"
    m[TypeEUI64] = "EUI64"
    m[TypeGID] = "GID"
    m[TypeGPOS] = "GPOS"
    m[TypeHINFO] = "HINFO"
    m[TypeHIP] = "HIP"
    m[TypeHTTPS] = "HTTPS"
    m[TypeIPSECKEY] = "IPSECKEY"
    m[TypeISDN] = "ISDN"
    m[TypeIXFR] = "IXFR"
    m[TypeKEY] = "KEY"
    m[TypeKX] = "KX"
    m[TypeL32] = "L32"
    m[TypeL64] = "L64"
    m[TypeLOC] = "LOC"
    m[TypeLP] = "LP"
    m[TypeMAILA] = "MAILA"
    m[TypeMAILB] = "MAILB"
    m[TypeMB] = "MB"
    m[TypeMD] = "MD"
    m[TypeMF] = "MF"
    m[TypeMG] = "MG"
    m[TypeMINFO] = "MINFO"
    m[TypeMR] = "MR"
    m[TypeMX] = "MX"
    m[TypeNAPTR] = "NAPTR"
    m[TypeNID] = "NID"
    m[TypeNIMLOC] = "NIMLOC"
    m[TypeNINFO] = "NINFO"
    m[TypeNS] = "NS"
    m[TypeNSEC] = "NSEC"
    m[TypeNSEC3] = "NSEC3"
    m[TypeNSEC3PARAM] = "NSEC3PARAM"
    m[TypeNULL] = "NULL"
    m[TypeNXNAME] = "NXNAME"
    m[TypeNXT] = "NXT"
    m[TypeNone] = "None"
    m[TypeOPENPGPKEY] = "OPENPGPKEY"
    m[TypeOPT] = "OPT"
    m[TypePTR] = "PTR"
    m[TypePX] = "PX"
    m[TypeRKEY] = "RKEY"
    m[TypeRP] = "RP"
    m[TypeRRSIG] = "RRSIG"
    m[TypeRT] = "RT"
    m[TypeReserved] = "Reserved"
    m[TypeSIG] = "SIG"
    m[TypeSMIMEA] = "SMIMEA"
    m[TypeSOA] = "SOA"
    m[TypeSPF] = "SPF"
    m[TypeSRV] = "SRV"
    m[TypeSSHFP] = "SSHFP"
    m[TypeSVCB] = "SVCB"
    m[TypeTA] = "TA"
    m[TypeTALINK] = "TALINK"
    m[TypeTKEY] = "TKEY"
    m[TypeTLSA] = "TLSA"
    m[TypeTSIG] = "TSIG"
    m[TypeTXT] = "TXT"
    m[TypeUID] = "UID"
    m[TypeUINFO] = "UINFO"
    m[TypeUNSPEC] = "UNSPEC"
    m[TypeURI] = "URI"
    m[TypeX25] = "X25"
    m[TypeZONEMD] = "ZONEMD"
    m[TypeNSAPPTR] = "NSAP-PTR"
    return m
}

// TypeToString 是各 RR 类型到字符串的映射表。
public let TypeToString: HashMap<UInt16, String> = buildTypeToString()

func buildClassToString(): HashMap<UInt16, String> {
    let m = HashMap<UInt16, String>()
    m[ClassINET] = "IN"
    m[ClassCSNET] = "CS"
    m[ClassCHAOS] = "CH"
    m[ClassHESIOD] = "HS"
    m[ClassNONE] = "NONE"
    m[ClassANY] = "ANY"
    return m
}

// ClassToString 是各 CLASS wire 类型到字符串的映射表。
public let ClassToString: HashMap<UInt16, String> = buildClassToString()

func buildOpcodeToString(): HashMap<Int64, String> {
    let m = HashMap<Int64, String>()
    m[OpcodeQuery] = "QUERY"
    m[OpcodeIQuery] = "IQUERY"
    m[OpcodeStatus] = "STATUS"
    m[OpcodeNotify] = "NOTIFY"
    m[OpcodeUpdate] = "UPDATE"
    return m
}

// OpcodeToString 是各 Opcode 到字符串的映射表。
public let OpcodeToString: HashMap<Int64, String> = buildOpcodeToString()

func buildRcodeToString(): HashMap<Int64, String> {
    let m = HashMap<Int64, String>()
    m[RcodeSuccess] = "NOERROR"
    m[RcodeFormatError] = "FORMERR"
    m[RcodeServerFailure] = "SERVFAIL"
    m[RcodeNameError] = "NXDOMAIN"
    m[RcodeNotImplemented] = "NOTIMP"
    m[RcodeRefused] = "REFUSED"
    m[RcodeYXDomain] = "YXDOMAIN" // RFC 2136
    m[RcodeYXRrset] = "YXRRSET"
    m[RcodeNXRrset] = "NXRRSET"
    m[RcodeNotAuth] = "NOTAUTH"
    m[RcodeNotZone] = "NOTZONE"
    m[RcodeBadSig] = "BADSIG" // 亦称 RcodeBadVers，见 RFC 6891
    m[RcodeBadKey] = "BADKEY"
    m[RcodeBadTime] = "BADTIME"
    m[RcodeBadMode] = "BADMODE"
    m[RcodeBadName] = "BADNAME"
    m[RcodeBadAlg] = "BADALG"
    m[RcodeBadTrunc] = "BADTRUNC"
    m[RcodeBadCookie] = "BADCOOKIE"
    return m
}

// RcodeToString 是各 Rcode 到字符串的映射表。
public let RcodeToString: HashMap<Int64, String> = buildRcodeToString()

func buildCertTypeToString(): HashMap<UInt16, String> {
    let m = HashMap<UInt16, String>()
    m[CertPKIX] = "PKIX"
    m[CertSPKI] = "SPKI"
    m[CertPGP] = "PGP"
    m[CertIPIX] = "IPIX"
    m[CertISPKI] = "ISPKI"
    m[CertIPGP] = "IPGP"
    m[CertACPKIX] = "ACPKIX"
    m[CertIACPKIX] = "IACPKIX"
    m[CertURI] = "URI"
    m[CertOID] = "OID"
    return m
}

// CertTypeToString 是证书类型到字符串的映射表（RFC 4398 / RFC 6944）。
public let CertTypeToString: HashMap<UInt16, String> = buildCertTypeToString()

func buildAlgorithmToString(): HashMap<UInt8, String> {
    let m = HashMap<UInt8, String>()
    m[RSAMD5] = "RSAMD5"
    m[DH] = "DH"
    m[DSA] = "DSA"
    m[RSASHA1] = "RSASHA1"
    m[DSANSEC3SHA1] = "DSA-NSEC3-SHA1"
    m[RSASHA1NSEC3SHA1] = "RSASHA1-NSEC3-SHA1"
    m[RSASHA256] = "RSASHA256"
    m[RSASHA512] = "RSASHA512"
    m[ECCGOST] = "ECC-GOST"
    m[ECDSAP256SHA256] = "ECDSAP256SHA256"
    m[ECDSAP384SHA384] = "ECDSAP384SHA384"
    m[ED25519] = "ED25519"
    m[ED448] = "ED448"
    m[INDIRECT] = "INDIRECT"
    m[PRIVATEDNS] = "PRIVATEDNS"
    m[PRIVATEOID] = "PRIVATEOID"
    return m
}

// AlgorithmToString 是算法 ID 到算法名的映射表。
public let AlgorithmToString: HashMap<UInt8, String> = buildAlgorithmToString()

func buildHashToString(): HashMap<UInt8, String> {
    let m = HashMap<UInt8, String>()
    m[SHA1] = "SHA1"
    m[SHA256] = "SHA256"
    m[GOST94] = "GOST94"
    m[SHA384] = "SHA384"
    m[SHA512] = "SHA512"
    return m
}

// HashToString 是哈希 ID 到名称的映射表。
public let HashToString: HashMap<UInt8, String> = buildHashToString()

// 反转辅助（对应 Go reverse.go）

func reverseInt8(m: HashMap<UInt8, String>): HashMap<String, UInt8> {
    let n = HashMap<String, UInt8>()
    for ((u, s) in m) {
        n[s] = u
    }
    return n
}

func reverseInt16(m: HashMap<UInt16, String>): HashMap<String, UInt16> {
    let n = HashMap<String, UInt16>()
    for ((u, s) in m) {
        n[s] = u
    }
    return n
}

func reverseInt(m: HashMap<Int64, String>): HashMap<String, Int64> {
    let n = HashMap<String, Int64>()
    for ((u, s) in m) {
        n[s] = u
    }
    return n
}

func buildStringToRcode(): HashMap<String, Int64> {
    let n = reverseInt(RcodeToString)
    // 保留旧的 NOTIMP 拼写，见 github.com/miekg/dns/issues/733
    n["NOTIMPL"] = RcodeNotImplemented
    return n
}

// StringToType 是 TypeToString 的反转，用于字符串解析。
public let StringToType: HashMap<String, UInt16> = reverseInt16(TypeToString)

// StringToClass 是 ClassToString 的反转，用于字符串解析。
public let StringToClass: HashMap<String, UInt16> = reverseInt16(ClassToString)

// StringToOpcode 是字符串到 Opcode 的映射。
public let StringToOpcode: HashMap<String, Int64> = reverseInt(OpcodeToString)

// StringToRcode 是字符串到 Rcode 的映射。
public let StringToRcode: HashMap<String, Int64> = buildStringToRcode()

// StringToCertType 是 CertTypeToString 的反转。
public let StringToCertType: HashMap<String, UInt16> = reverseInt16(CertTypeToString)

// StringToAlgorithm 是 AlgorithmToString 的反转。
public let StringToAlgorithm: HashMap<String, UInt8> = reverseInt8(AlgorithmToString)

// StringToHash 是名称到哈希 ID 的映射。
public let StringToHash: HashMap<String, UInt8> = reverseInt8(HashToString)

// typeToString 返回类型 t 的字符串表示（未知类型回退 TYPE%d）。
public func typeToString(t: UInt16): String {
    if (let Some(s) <- TypeToString.get(t)) {
        return s
    }
    return "TYPE" + t.toString()
}

// classToString 返回类 c 的字符串表示。仅当助记符无歧义时输出
// （ANY 同时是类型），否则回退 CLASS%d。
public func classToString(c: UInt16): String {
    if (let Some(s) <- ClassToString.get(c)) {
        if (StringToType.get(s).isNone()) {
            return s
        }
    }
    return "CLASS" + c.toString()
}

// opcodeToString 返回 opcode o 的字符串表示（回退 OPCODE%d）。
public func opcodeToString(o: Int64): String {
    if (let Some(s) <- OpcodeToString.get(o)) {
        return s
    }
    return "OPCODE" + o.toString()
}

// rcodeToString 返回 rcode r 的字符串表示（回退 RCODE%d）。
public func rcodeToString(r: Int64): String {
    if (let Some(s) <- RcodeToString.get(r)) {
        return s
    }
    return "RCODE" + r.toString()
}

// ---------------------------------------------------------------------------
// RR 记录类（A–M 段）
// ---------------------------------------------------------------------------
// 各类实现 RR 接口，对应 miekg types.go 的字段与 String()、ztypes.go 的
// len()/copy()、zmsg.go 的 pack()/unpack()。copy() 中头部一律取
// Hdr.copyHeader() 副本（Go 中 RR_Header 为值语义嵌入）。
//
// 依赖 msg_helpers.cj 的 helper 契约（异常式，越界抛 ErrBuf；本段先写、
// helper 后补，存在预期内的前向引用编译错误）：
//   packUint8/16(i, msg, off): Int64                       打包定长整数
//   unpackUint8/16(msg, off): (UInt8/UInt16, Int64)        解包定长整数
//   packDataA/AAAA(ip, msg, off): Int64
//   unpackDataA/AAAA(msg, off): (Array<UInt8>, Int64)
//   packDomainName(s, msg, off, compression, compress): Int64
//   UnpackDomainName(msg, off): (String, Int64)
//   packString(s, msg, off): Int64                         长度前缀字符串
//   unpackString(msg, off): (String, Int64)
//   packStringOctet(s, msg, off): Int64                    无前缀 octet 串
//   unpackStringOctet(msg, off): (String, Int64)           读至 rdata 末尾
//   packStringHex/Base64(s, msg, off): Int64
//   unpackStringHex/Base64(msg, off, end): (String, Int64)
//   domainNameLen(s, off, compression, insert): Int64
//   unescapedByteLen(s): Int64                             \DDD/\X 计 1 字节
//   b64DecodedLen(n: Int64): Int64                         = n/4*3
// unpack 收到的 msg 已由 unpackHeader 截断到 rdStart+Rdlength，故
// 早退判断 `o == msg.size` 对应 Go 的 `off == len(msg)`。

// A RR. See RFC 1035.
public class A <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var A: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        return newARec(Hdr.copyHeader(), cloneBytes(A))
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        if (A.size != 0) {
            l += 4
        }
        return l
    }

    public func toString(): String {
        if (A.size == 0) {
            return Hdr.toString()
        }
        return Hdr.toString() + IPString(A)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packDataA(A, msg, off)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (a, o) = unpackDataA(msg, off)
        A = a
        return o
    }
}

// newARec/newAAAARec 为类体外工厂：字段名与类名相同时类体内无法调用
// 被遮蔽的构造器（探针实证）。
func newARec(h: RR_Header, a: Array<UInt8>): A {
    let r = A()
    r.Hdr = h
    r.A = a
    return r
}

// AAAA RR. See RFC 3596.
public class AAAA <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var AAAA: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        return newAAAARec(Hdr.copyHeader(), cloneBytes(AAAA))
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        if (AAAA.size != 0) {
            l += 16
        }
        return l
    }

    public func toString(): String {
        if (AAAA.size == 0) {
            return Hdr.toString()
        }
        if (to4Bytes(AAAA).size == 4) {
            return Hdr.toString() + ipv4InIPv6Prefix + IPString(AAAA)
        }
        return Hdr.toString() + IPString(AAAA)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packDataAAAA(AAAA, msg, off)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (a, o) = unpackDataAAAA(msg, off)
        AAAA = a
        return o
    }
}

func newAAAARec(h: RR_Header, aaaa: Array<UInt8>): AAAA {
    let r = AAAA()
    r.Hdr = h
    r.AAAA = aaaa
    return r
}

// AFSDB RR. See RFC 1183.
public class AFSDB <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Subtype: UInt16 = 0
    public var Hostname: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = AFSDB()
        r.Hdr = Hdr.copyHeader()
        r.Subtype = Subtype
        r.Hostname = Hostname
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Subtype
        l += domainNameLen(Hostname, off + l, compression, false)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Subtype.toString() + " " + sprintName(Hostname)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Subtype, msg, o)
        o = packDomainName(Hostname, msg, o, compression, false)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (v, o) = unpackUint16(msg, off)
        Subtype = v
        if (o == msg.size) {
            return o
        }
        let (h, o2) = UnpackDomainName(msg, o)
        Hostname = h
        return o2
    }
}

// CAA RR. See RFC 8659.
public class CAA <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Flag: UInt8 = 0
    public var Tag: String = ""
    public var Value: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = CAA()
        r.Hdr = Hdr.copyHeader()
        r.Flag = Flag
        r.Tag = Tag
        r.Value = Value
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 1 // Flag
        l += Tag.size + 1
        l += unescapedByteLen(Value)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Flag.toString() + " " + Tag + " " + sprintTxtOctet(Value)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint8(Flag, msg, o)
        o = packString(Tag, msg, o)
        o = packStringOctet(Value, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (f, o) = unpackUint8(msg, off)
        Flag = f
        if (o == msg.size) {
            return o
        }
        let (t, o2) = unpackString(msg, o)
        Tag = t
        if (o2 == msg.size) {
            return o2
        }
        let (v, o3) = unpackStringOctet(msg, o2)
        Value = v
        return o3
    }
}

// CERT RR. See RFC 4398.
public class CERT <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Type: UInt16 = 0
    public var KeyTag: UInt16 = 0
    public var Algorithm: UInt8 = 0
    public var Certificate: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = CERT()
        r.Hdr = Hdr.copyHeader()
        r.Type = Type
        r.KeyTag = KeyTag
        r.Algorithm = Algorithm
        r.Certificate = Certificate
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Type
        l += 2 // KeyTag
        l += 1 // Algorithm
        l += b64DecodedLen(Certificate.size)
        return l
    }

    public func toString(): String {
        var certtype = Type.toString()
        if (let Some(s) <- CertTypeToString.get(Type)) {
            certtype = s
        }
        var algorithm = Algorithm.toString()
        if (let Some(s) <- AlgorithmToString.get(Algorithm)) {
            algorithm = s
        }
        return Hdr.toString() + certtype + " " + KeyTag.toString() + " " + algorithm + " " + Certificate
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Type, msg, o)
        o = packUint16(KeyTag, msg, o)
        o = packUint8(Algorithm, msg, o)
        o = packStringBase64(Certificate, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (t, o) = unpackUint16(msg, off)
        Type = t
        if (o == msg.size) {
            return o
        }
        let (k, o2) = unpackUint16(msg, o)
        KeyTag = k
        if (o2 == msg.size) {
            return o2
        }
        let (a, o3) = unpackUint8(msg, o2)
        Algorithm = a
        if (o3 == msg.size) {
            return o3
        }
        let (c, o4) = unpackStringBase64(msg, o3, rdStart + Int64(Hdr.Rdlength))
        Certificate = c
        return o4
    }
}

// CNAME RR. See RFC 1035.
public class CNAME <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Target: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = CNAME()
        r.Hdr = Hdr.copyHeader()
        r.Target = Target
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += domainNameLen(Target, off + l, compression, true)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintName(Target)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packDomainName(Target, msg, off, compression, compress)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (t, o) = UnpackDomainName(msg, off)
        Target = t
        return o
    }
}

// DHCID RR. See RFC 4701.
public class DHCID <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Digest: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = DHCID()
        r.Hdr = Hdr.copyHeader()
        r.Digest = Digest
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += b64DecodedLen(Digest.size)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Digest
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packStringBase64(Digest, msg, off)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (d, o) = unpackStringBase64(msg, off, rdStart + Int64(Hdr.Rdlength))
        Digest = d
        return o
    }
}

// DNAME RR. See RFC 2672.
public class DNAME <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Target: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = DNAME()
        r.Hdr = Hdr.copyHeader()
        r.Target = Target
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += domainNameLen(Target, off + l, compression, false)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintName(Target)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packDomainName(Target, msg, off, compression, false)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (t, o) = UnpackDomainName(msg, off)
        Target = t
        return o
    }
}

// DS RR. See RFC 4034.
public class DS <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var KeyTag: UInt16 = 0
    public var Algorithm: UInt8 = 0
    public var DigestType: UInt8 = 0
    public var Digest: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = DS()
        r.Hdr = Hdr.copyHeader()
        r.KeyTag = KeyTag
        r.Algorithm = Algorithm
        r.DigestType = DigestType
        r.Digest = Digest
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // KeyTag
        l += 1 // Algorithm
        l += 1 // DigestType
        l += Digest.size / 2
        return l
    }

    public func toString(): String {
        return Hdr.toString() + KeyTag.toString() + " " + Algorithm.toString() + " " + DigestType.toString() + " " + asciiToUpper(Digest)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(KeyTag, msg, o)
        o = packUint8(Algorithm, msg, o)
        o = packUint8(DigestType, msg, o)
        o = packStringHex(Digest, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (k, o) = unpackUint16(msg, off)
        KeyTag = k
        if (o == msg.size) {
            return o
        }
        let (a, o2) = unpackUint8(msg, o)
        Algorithm = a
        if (o2 == msg.size) {
            return o2
        }
        let (d, o3) = unpackUint8(msg, o2)
        DigestType = d
        if (o3 == msg.size) {
            return o3
        }
        let (g, o4) = unpackStringHex(msg, o3, rdStart + Int64(Hdr.Rdlength))
        Digest = g
        return o4
    }
}

// HINFO RR. See RFC 1034.
public class HINFO <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Cpu: String = ""
    public var Os: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = HINFO()
        r.Hdr = Hdr.copyHeader()
        r.Cpu = Cpu
        r.Os = Os
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += Cpu.size + 1
        l += Os.size + 1
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintTxt([Cpu, Os])
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packString(Cpu, msg, o)
        o = packString(Os, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (c, o) = unpackString(msg, off)
        Cpu = c
        if (o == msg.size) {
            return o
        }
        let (s, o2) = unpackString(msg, o)
        Os = s
        return o2
    }
}

// ISDN RR. See RFC 1183, Section 3.2.
public class ISDN <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Address: String = ""
    public var SubAddress: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = ISDN()
        r.Hdr = Hdr.copyHeader()
        r.Address = Address
        r.SubAddress = SubAddress
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += Address.size + 1
        l += SubAddress.size + 1
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintTxt([Address, SubAddress])
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packString(Address, msg, o)
        o = packString(SubAddress, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (a, o) = unpackString(msg, off)
        Address = a
        if (o == msg.size) {
            return o
        }
        let (s, o2) = unpackString(msg, o)
        SubAddress = s
        return o2
    }
}

// KX RR. See RFC 2230.
public class KX <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Preference: UInt16 = 0
    public var Exchanger: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = KX()
        r.Hdr = Hdr.copyHeader()
        r.Preference = Preference
        r.Exchanger = Exchanger
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Preference
        l += domainNameLen(Exchanger, off + l, compression, false)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Preference.toString() + " " + sprintName(Exchanger)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Preference, msg, o)
        o = packDomainName(Exchanger, msg, o, compression, false)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = unpackUint16(msg, off)
        Preference = p
        if (o == msg.size) {
            return o
        }
        let (e, o2) = UnpackDomainName(msg, o)
        Exchanger = e
        return o2
    }
}

// MINFO RR. See RFC 1035.
public class MINFO <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Rmail: String = ""
    public var Email: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = MINFO()
        r.Hdr = Hdr.copyHeader()
        r.Rmail = Rmail
        r.Email = Email
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += domainNameLen(Rmail, off + l, compression, true)
        l += domainNameLen(Email, off + l, compression, true)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintName(Rmail) + " " + sprintName(Email)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packDomainName(Rmail, msg, o, compression, compress)
        o = packDomainName(Email, msg, o, compression, compress)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (r, o) = UnpackDomainName(msg, off)
        Rmail = r
        if (o == msg.size) {
            return o
        }
        let (e, o2) = UnpackDomainName(msg, o)
        Email = e
        return o2
    }
}

// MX RR. See RFC 1035.
public class MX <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Preference: UInt16 = 0
    public var Mx: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = MX()
        r.Hdr = Hdr.copyHeader()
        r.Preference = Preference
        r.Mx = Mx
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Preference
        l += domainNameLen(Mx, off + l, compression, true)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Preference.toString() + " " + sprintName(Mx)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Preference, msg, o)
        o = packDomainName(Mx, msg, o, compression, compress)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = unpackUint16(msg, off)
        Preference = p
        if (o == msg.size) {
            return o
        }
        let (m, o2) = UnpackDomainName(msg, o)
        Mx = m
        return o2
    }
}

// ---------------------------------------------------------------------------
// RR 记录类（N–R 段）
// ---------------------------------------------------------------------------
// 新增 helper 契约（msg_helpers.cj）：
//   packUint32(i, msg, off): Int64 / unpackUint32(msg, off): (UInt32, Int64)
//   packStringBase32(s, msg, off): Int64
//   unpackStringBase32(msg, off, end): (String, Int64)
//   packStringAny(s, msg, off): Int64 / unpackStringAny(msg, off, end): (String, Int64)
//   packDataNsec(bm: ArrayList<UInt16>, msg, off): Int64
//   unpackDataNsec(msg, off): (ArrayList<UInt16>, Int64)
//   typeBitMapLen(bm: ArrayList<UInt16>): Int64

// cloneU16List/cloneStrList 深拷贝列表（对应 Go cloneSlice）。
func cloneU16List(src: ArrayList<UInt16>): ArrayList<UInt16> {
    let dst = ArrayList<UInt16>()
    for (v in src) {
        dst.add(v)
    }
    return dst
}

func cloneStrList(src: ArrayList<String>): ArrayList<String> {
    let dst = ArrayList<String>()
    for (v in src) {
        dst.add(v)
    }
    return dst
}

// NAPTR RR. See RFC 2915.
public class NAPTR <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Order: UInt16 = 0
    public var Preference: UInt16 = 0
    public var Flags: String = ""
    public var Service: String = ""
    public var Regexp: String = ""
    public var Replacement: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = NAPTR()
        r.Hdr = Hdr.copyHeader()
        r.Order = Order
        r.Preference = Preference
        r.Flags = Flags
        r.Service = Service
        r.Regexp = Regexp
        r.Replacement = Replacement
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Order
        l += 2 // Preference
        l += Flags.size + 1
        l += Service.size + 1
        l += Regexp.size + 1
        l += domainNameLen(Replacement, off + l, compression, false)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Order.toString() + " " + Preference.toString() + " " + "\"" + Flags + "\" " + "\"" + Service + "\" " + "\"" + Regexp + "\" " + Replacement
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Order, msg, o)
        o = packUint16(Preference, msg, o)
        o = packString(Flags, msg, o)
        o = packString(Service, msg, o)
        o = packString(Regexp, msg, o)
        o = packDomainName(Replacement, msg, o, compression, false)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (ord, o) = unpackUint16(msg, off)
        Order = ord
        if (o == msg.size) {
            return o
        }
        let (p, o2) = unpackUint16(msg, o)
        Preference = p
        if (o2 == msg.size) {
            return o2
        }
        let (f, o3) = unpackString(msg, o2)
        Flags = f
        if (o3 == msg.size) {
            return o3
        }
        let (sv, o4) = unpackString(msg, o3)
        Service = sv
        if (o4 == msg.size) {
            return o4
        }
        let (re, o5) = unpackString(msg, o4)
        Regexp = re
        if (o5 == msg.size) {
            return o5
        }
        let (rp, o6) = UnpackDomainName(msg, o5)
        Replacement = rp
        return o6
    }
}

// NS RR. See RFC 1035.
public class NS <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Ns: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = NS()
        r.Hdr = Hdr.copyHeader()
        r.Ns = Ns
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += domainNameLen(Ns, off + l, compression, true)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintName(Ns)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packDomainName(Ns, msg, off, compression, compress)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (n, o) = UnpackDomainName(msg, off)
        Ns = n
        return o
    }
}

// NSEC RR. See RFC 4034 and RFC 3755.
public class NSEC <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var NextDomain: String = ""
    public var TypeBitMap: ArrayList<UInt16> = ArrayList<UInt16>()

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = NSEC()
        r.Hdr = Hdr.copyHeader()
        r.NextDomain = NextDomain
        r.TypeBitMap = cloneU16List(TypeBitMap)
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += domainNameLen(NextDomain, off + l, compression, false)
        l += typeBitMapLen(TypeBitMap)
        return l
    }

    public func toString(): String {
        var s = Hdr.toString() + sprintName(NextDomain)
        for (t in TypeBitMap) {
            s += " " + typeToString(t)
        }
        return s
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packDomainName(NextDomain, msg, o, compression, false)
        o = packDataNsec(TypeBitMap, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (nd, o) = UnpackDomainName(msg, off)
        NextDomain = nd
        if (o == msg.size) {
            return o
        }
        let (bm, o2) = unpackDataNsec(msg, o)
        TypeBitMap = bm
        return o2
    }
}

// NSEC3 RR. See RFC 5155.
public class NSEC3 <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Hash: UInt8 = 0
    public var Flags: UInt8 = 0
    public var Iterations: UInt16 = 0
    public var SaltLength: UInt8 = 0
    public var Salt: String = ""
    public var HashLength: UInt8 = 0
    public var NextDomain: String = ""
    public var TypeBitMap: ArrayList<UInt16> = ArrayList<UInt16>()

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = NSEC3()
        r.Hdr = Hdr.copyHeader()
        r.Hash = Hash
        r.Flags = Flags
        r.Iterations = Iterations
        r.SaltLength = SaltLength
        r.Salt = Salt
        r.HashLength = HashLength
        r.NextDomain = NextDomain
        r.TypeBitMap = cloneU16List(TypeBitMap)
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 6 + Salt.size / 2 + 1 + NextDomain.size + 1
        l += typeBitMapLen(TypeBitMap)
        return l
    }

    public func toString(): String {
        var s = Hdr.toString()
        s += Hash.toString() + " " + Flags.toString() + " " + Iterations.toString() + " " + saltToString(Salt) + " " + NextDomain
        for (t in TypeBitMap) {
            s += " " + typeToString(t)
        }
        return s
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint8(Hash, msg, o)
        o = packUint8(Flags, msg, o)
        o = packUint16(Iterations, msg, o)
        o = packUint8(SaltLength, msg, o)
        // Salt 为 "-"（空）时不写 hex 段（哨兵值判断）
        if (Salt != "-") {
            o = packStringHex(Salt, msg, o)
        }
        o = packUint8(HashLength, msg, o)
        o = packStringBase32(NextDomain, msg, o)
        o = packDataNsec(TypeBitMap, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (h, o) = unpackUint8(msg, off)
        Hash = h
        if (o == msg.size) {
            return o
        }
        let (f, o2) = unpackUint8(msg, o)
        Flags = f
        if (o2 == msg.size) {
            return o2
        }
        let (it, o3) = unpackUint16(msg, o2)
        Iterations = it
        if (o3 == msg.size) {
            return o3
        }
        let (sl, o4) = unpackUint8(msg, o3)
        SaltLength = sl
        if (o4 == msg.size) {
            return o4
        }
        let (s, o5) = unpackStringHex(msg, o4, o4 + Int64(SaltLength))
        Salt = s
        let (hl, o6) = unpackUint8(msg, o5)
        HashLength = hl
        if (o6 == msg.size) {
            return o6
        }
        let (nd, o7) = unpackStringBase32(msg, o6, o6 + Int64(HashLength))
        NextDomain = nd
        let (bm, o8) = unpackDataNsec(msg, o7)
        TypeBitMap = bm
        return o8
    }
}

// NSEC3PARAM RR. See RFC 5155.
public class NSEC3PARAM <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Hash: UInt8 = 0
    public var Flags: UInt8 = 0
    public var Iterations: UInt16 = 0
    public var SaltLength: UInt8 = 0
    public var Salt: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = NSEC3PARAM()
        r.Hdr = Hdr.copyHeader()
        r.Hash = Hash
        r.Flags = Flags
        r.Iterations = Iterations
        r.SaltLength = SaltLength
        r.Salt = Salt
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 1 // Hash
        l += 1 // Flags
        l += 2 // Iterations
        l += 1 // SaltLength
        l += Salt.size / 2
        return l
    }

    public func toString(): String {
        var s = Hdr.toString()
        s += Hash.toString() + " " + Flags.toString() + " " + Iterations.toString() + " " + saltToString(Salt)
        return s
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint8(Hash, msg, o)
        o = packUint8(Flags, msg, o)
        o = packUint16(Iterations, msg, o)
        o = packUint8(SaltLength, msg, o)
        if (Salt != "-") {
            o = packStringHex(Salt, msg, o)
        }
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (h, o) = unpackUint8(msg, off)
        Hash = h
        if (o == msg.size) {
            return o
        }
        let (f, o2) = unpackUint8(msg, o)
        Flags = f
        if (o2 == msg.size) {
            return o2
        }
        let (it, o3) = unpackUint16(msg, o2)
        Iterations = it
        if (o3 == msg.size) {
            return o3
        }
        let (sl, o4) = unpackUint8(msg, o3)
        SaltLength = sl
        if (o4 == msg.size) {
            return o4
        }
        let (s, o5) = unpackStringHex(msg, o4, o4 + Int64(SaltLength))
        Salt = s
        return o5
    }
}

// NULL RR. See RFC 1035.
public class NULL <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Data: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = NULL()
        r.Hdr = Hdr.copyHeader()
        r.Data = Data
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += unescapedByteLen(Data)
        return l
    }

    public func toString(): String {
        // 无展示格式；带注释前缀
        return ";" + Hdr.toString() + Data
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packStringAny(Data, msg, off)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (d, o) = unpackStringAny(msg, off, rdStart + Int64(Hdr.Rdlength))
        Data = d
        return o
    }
}

// OPENPGPKEY RR. See RFC 7929.
public class OPENPGPKEY <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var PublicKey: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = OPENPGPKEY()
        r.Hdr = Hdr.copyHeader()
        r.PublicKey = PublicKey
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += b64DecodedLen(PublicKey.size)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + PublicKey
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packStringBase64(PublicKey, msg, off)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (p, o) = unpackStringBase64(msg, off, rdStart + Int64(Hdr.Rdlength))
        PublicKey = p
        return o
    }
}

// PTR RR. See RFC 1035.
public class PTR <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Ptr: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = PTR()
        r.Hdr = Hdr.copyHeader()
        r.Ptr = Ptr
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += domainNameLen(Ptr, off + l, compression, true)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintName(Ptr)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packDomainName(Ptr, msg, off, compression, compress)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = UnpackDomainName(msg, off)
        Ptr = p
        return o
    }
}

// RFC3597 RR（未知类型的通用十六进制表示）。See RFC 3597.
public class RFC3597 <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Rdata: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = RFC3597()
        r.Hdr = Hdr.copyHeader()
        r.Rdata = Rdata
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += Rdata.size / 2
        return l
    }

    public func toString(): String {
        var s = rfc3597Header(Hdr)
        s += "\\# " + (Rdata.size / 2).toString() + " " + Rdata
        return s
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        return packStringHex(Rdata, msg, off)
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (r, o) = unpackStringHex(msg, off, rdStart + Int64(Hdr.Rdlength))
        Rdata = r
        return o
    }
}

// rfc3597Header 生成 RFC3597 头部（CLASS/TYPE 均为数字形式）。
func rfc3597Header(h: RR_Header): String {
    var s = ""
    s += sprintName(h.Name) + "\t"
    s += h.Ttl.toString() + "\t"
    s += "CLASS" + h.Class.toString() + "\t"
    s += "TYPE" + h.Rrtype.toString() + "\t"
    return s
}

// RP RR. See RFC 1138, Section 2.2.
public class RP <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Mbox: String = ""
    public var Txt: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = RP()
        r.Hdr = Hdr.copyHeader()
        r.Mbox = Mbox
        r.Txt = Txt
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += domainNameLen(Mbox, off + l, compression, false)
        l += domainNameLen(Txt, off + l, compression, false)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintName(Mbox) + " " + sprintName(Txt)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packDomainName(Mbox, msg, o, compression, false)
        o = packDomainName(Txt, msg, o, compression, false)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (m, o) = UnpackDomainName(msg, off)
        Mbox = m
        if (o == msg.size) {
            return o
        }
        let (t, o2) = UnpackDomainName(msg, o)
        Txt = t
        return o2
    }
}

// RRSIG RR. See RFC 4034.
public class RRSIG <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var TypeCovered: UInt16 = 0
    public var Algorithm: UInt8 = 0
    public var Labels: UInt8 = 0
    public var OrigTtl: UInt32 = 0
    public var Expiration: UInt32 = 0
    public var Inception: UInt32 = 0
    public var KeyTag: UInt16 = 0
    public var SignerName: String = ""
    public var Signature: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = RRSIG()
        r.Hdr = Hdr.copyHeader()
        r.TypeCovered = TypeCovered
        r.Algorithm = Algorithm
        r.Labels = Labels
        r.OrigTtl = OrigTtl
        r.Expiration = Expiration
        r.Inception = Inception
        r.KeyTag = KeyTag
        r.SignerName = SignerName
        r.Signature = Signature
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // TypeCovered
        l += 1 // Algorithm
        l += 1 // Labels
        l += 4 // OrigTtl
        l += 4 // Expiration
        l += 4 // Inception
        l += 2 // KeyTag
        l += domainNameLen(SignerName, off + l, compression, false)
        l += b64DecodedLen(Signature.size)
        return l
    }

    public func toString(): String {
        var s = Hdr.toString()
        s += typeToString(TypeCovered)
        s += " " + Algorithm.toString() + " " + Labels.toString() + " " + OrigTtl.toString() + " " + TimeToString(Expiration) + " " + TimeToString(Inception) + " " + KeyTag.toString() + " " + sprintName(SignerName) + " " + Signature
        return s
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(TypeCovered, msg, o)
        o = packUint8(Algorithm, msg, o)
        o = packUint8(Labels, msg, o)
        o = packUint32(OrigTtl, msg, o)
        o = packUint32(Expiration, msg, o)
        o = packUint32(Inception, msg, o)
        o = packUint16(KeyTag, msg, o)
        o = packDomainName(SignerName, msg, o, compression, false)
        o = packStringBase64(Signature, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (tc, o) = unpackUint16(msg, off)
        TypeCovered = tc
        if (o == msg.size) {
            return o
        }
        let (a, o2) = unpackUint8(msg, o)
        Algorithm = a
        if (o2 == msg.size) {
            return o2
        }
        let (lb, o3) = unpackUint8(msg, o2)
        Labels = lb
        if (o3 == msg.size) {
            return o3
        }
        let (ot, o4) = unpackUint32(msg, o3)
        OrigTtl = ot
        if (o4 == msg.size) {
            return o4
        }
        let (ex, o5) = unpackUint32(msg, o4)
        Expiration = ex
        if (o5 == msg.size) {
            return o5
        }
        let (ic, o6) = unpackUint32(msg, o5)
        Inception = ic
        if (o6 == msg.size) {
            return o6
        }
        let (kt, o7) = unpackUint16(msg, o6)
        KeyTag = kt
        if (o7 == msg.size) {
            return o7
        }
        let (sn, o8) = UnpackDomainName(msg, o7)
        SignerName = sn
        if (o8 == msg.size) {
            return o8
        }
        let (sg, o9) = unpackStringBase64(msg, o8, rdStart + Int64(Hdr.Rdlength))
        Signature = sg
        return o9
    }
}

// RT RR. See RFC 1183, Section 3.3.
public class RT <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Preference: UInt16 = 0
    public var Host: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = RT()
        r.Hdr = Hdr.copyHeader()
        r.Preference = Preference
        r.Host = Host
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Preference
        l += domainNameLen(Host, off + l, compression, false)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Preference.toString() + " " + sprintName(Host)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Preference, msg, o)
        o = packDomainName(Host, msg, o, compression, false)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = unpackUint16(msg, off)
        Preference = p
        if (o == msg.size) {
            return o
        }
        let (h, o2) = UnpackDomainName(msg, o)
        Host = h
        return o2
    }
}

// ---- 段 4：S–X 8 类（SMIMEA/SPF/SRV/SSHFP/TLSA/TXT/URI/X25）----
// 本段新增 helper 契约：
//   packStringTxt(txt: ArrayList<String>, msg, off): Int64
//   unpackStringTxt(msg, off): (ArrayList<String>, Int64)

// SMIMEA RR. See RFC 8162.
public class SMIMEA <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Usage: UInt8 = 0
    public var Selector: UInt8 = 0
    public var MatchingType: UInt8 = 0
    public var Certificate: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = SMIMEA()
        r.Hdr = Hdr.copyHeader()
        r.Usage = Usage
        r.Selector = Selector
        r.MatchingType = MatchingType
        r.Certificate = Certificate
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 1 // Usage
        l += 1 // Selector
        l += 1 // MatchingType
        l += Certificate.size / 2
        return l
    }

    public func toString(): String {
        var s = Hdr.toString() + Usage.toString() + " " + Selector.toString() + " " + MatchingType.toString()
        // 证书超长时按 1024 字符分段输出，避免解析端 maxTok(2048) 溢出（对齐 miekg）。
        let sx = splitN(Certificate, 1024)
        for (x in sx) {
            s += " " + x
        }
        return s
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint8(Usage, msg, o)
        o = packUint8(Selector, msg, o)
        o = packUint8(MatchingType, msg, o)
        o = packStringHex(Certificate, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (u, o) = unpackUint8(msg, off)
        Usage = u
        if (o == msg.size) {
            return o
        }
        let (sl, o2) = unpackUint8(msg, o)
        Selector = sl
        if (o2 == msg.size) {
            return o2
        }
        let (m, o3) = unpackUint8(msg, o2)
        MatchingType = m
        if (o3 == msg.size) {
            return o3
        }
        let (c, o4) = unpackStringHex(msg, o3, rdStart + Int64(Hdr.Rdlength))
        Certificate = c
        return o4
    }
}

// SPF RR. See RFC 7208.
public class SPF <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Txt: ArrayList<String> = ArrayList<String>()

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = SPF()
        r.Hdr = Hdr.copyHeader()
        r.Txt = cloneStrList(Txt)
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        for (x in Txt) {
            l += x.size + 1
        }
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintTxt(Txt)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packStringTxt(Txt, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (t, o) = unpackStringTxt(msg, off)
        Txt = t
        return o
    }
}

// SRV RR. See RFC 2782.
public class SRV <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Priority: UInt16 = 0
    public var Weight: UInt16 = 0
    public var Port: UInt16 = 0
    public var Target: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = SRV()
        r.Hdr = Hdr.copyHeader()
        r.Priority = Priority
        r.Weight = Weight
        r.Port = Port
        r.Target = Target
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Priority
        l += 2 // Weight
        l += 2 // Port
        l += domainNameLen(Target, off + l, compression, false)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Priority.toString() + " " + Weight.toString() + " " + Port.toString() + " " + sprintName(Target)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Priority, msg, o)
        o = packUint16(Weight, msg, o)
        o = packUint16(Port, msg, o)
        o = packDomainName(Target, msg, o, compression, false)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = unpackUint16(msg, off)
        Priority = p
        if (o == msg.size) {
            return o
        }
        let (w, o2) = unpackUint16(msg, o)
        Weight = w
        if (o2 == msg.size) {
            return o2
        }
        let (pt, o3) = unpackUint16(msg, o2)
        Port = pt
        if (o3 == msg.size) {
            return o3
        }
        let (t, o4) = UnpackDomainName(msg, o3)
        Target = t
        return o4
    }
}

// SSHFP RR. See RFC 4255.
public class SSHFP <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Algorithm: UInt8 = 0
    public var Type: UInt8 = 0
    public var FingerPrint: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = SSHFP()
        r.Hdr = Hdr.copyHeader()
        r.Algorithm = Algorithm
        r.Type = Type
        r.FingerPrint = FingerPrint
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 1 // Algorithm
        l += 1 // Type
        l += FingerPrint.size / 2
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Algorithm.toString() + " " + Type.toString() + " " + asciiToUpper(FingerPrint)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint8(Algorithm, msg, o)
        o = packUint8(Type, msg, o)
        o = packStringHex(FingerPrint, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (a, o) = unpackUint8(msg, off)
        Algorithm = a
        if (o == msg.size) {
            return o
        }
        let (t, o2) = unpackUint8(msg, o)
        Type = t
        if (o2 == msg.size) {
            return o2
        }
        let (f, o3) = unpackStringHex(msg, o2, rdStart + Int64(Hdr.Rdlength))
        FingerPrint = f
        return o3
    }
}

// TLSA RR. See RFC 6698.
public class TLSA <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Usage: UInt8 = 0
    public var Selector: UInt8 = 0
    public var MatchingType: UInt8 = 0
    public var Certificate: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = TLSA()
        r.Hdr = Hdr.copyHeader()
        r.Usage = Usage
        r.Selector = Selector
        r.MatchingType = MatchingType
        r.Certificate = Certificate
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 1 // Usage
        l += 1 // Selector
        l += 1 // MatchingType
        l += Certificate.size / 2
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Usage.toString() + " " + Selector.toString() + " " + MatchingType.toString() + " " + Certificate
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint8(Usage, msg, o)
        o = packUint8(Selector, msg, o)
        o = packUint8(MatchingType, msg, o)
        o = packStringHex(Certificate, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let rdStart = off
        let (u, o) = unpackUint8(msg, off)
        Usage = u
        if (o == msg.size) {
            return o
        }
        let (sl, o2) = unpackUint8(msg, o)
        Selector = sl
        if (o2 == msg.size) {
            return o2
        }
        let (m, o3) = unpackUint8(msg, o2)
        MatchingType = m
        if (o3 == msg.size) {
            return o3
        }
        let (c, o4) = unpackStringHex(msg, o3, rdStart + Int64(Hdr.Rdlength))
        Certificate = c
        return o4
    }
}

// TXT RR. See RFC 1035.
public class TXT <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Txt: ArrayList<String> = ArrayList<String>()

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = TXT()
        r.Hdr = Hdr.copyHeader()
        r.Txt = cloneStrList(Txt)
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        for (x in Txt) {
            l += x.size + 1
        }
        return l
    }

    public func toString(): String {
        return Hdr.toString() + sprintTxt(Txt)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packStringTxt(Txt, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (t, o) = unpackStringTxt(msg, off)
        Txt = t
        return o
    }
}

// URI RR. See RFC 7553.
public class URI <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Priority: UInt16 = 0
    public var Weight: UInt16 = 0
    public var Target: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = URI()
        r.Hdr = Hdr.copyHeader()
        r.Priority = Priority
        r.Weight = Weight
        r.Target = Target
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Priority
        l += 2 // Weight
        // Target 为 octet 字段：存转义格式，实际字节长需 unescapedByteLen（Go 原版为 len() 字节数）。
        l += unescapedByteLen(Target)
        return l
    }

    public func toString(): String {
        return Hdr.toString() + Priority.toString() + " " + Weight.toString() + " " + sprintTxtOctet(Target)
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Priority, msg, o)
        o = packUint16(Weight, msg, o)
        o = packStringOctet(Target, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = unpackUint16(msg, off)
        Priority = p
        if (o == msg.size) {
            return o
        }
        let (w, o2) = unpackUint16(msg, o)
        Weight = w
        if (o2 == msg.size) {
            return o2
        }
        let (t, o3) = unpackStringOctet(msg, o2)
        Target = t
        return o3
    }
}

// X25 RR. See RFC 1183, Section 3.1.
public class X25 <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var PSDNAddress: String = ""

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = X25()
        r.Hdr = Hdr.copyHeader()
        r.PSDNAddress = PSDNAddress
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += PSDNAddress.size + 1
        return l
    }

    public func toString(): String {
        return Hdr.toString() + PSDNAddress
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packString(PSDNAddress, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = unpackString(msg, off)
        PSDNAddress = p
        return o
    }
}

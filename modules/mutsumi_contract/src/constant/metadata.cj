package mutsumi_contract.constant

import mutsumi_base.common.net
import mutsumi_base.common.netip

public enum AddrType {
    AtypIPv4 | AtypDomainName | AtypIPv6

    public func toString(): String {
        match (this) {
            case AddrType.AtypIPv4 =>
                return "IPv4"
            case AddrType.AtypDomainName =>
                return "DomainName"
            case AddrType.AtypIPv6 =>
                return "IPv6"
        }
    }

    public operator func ==(other: AddrType): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: AddrType): Bool {
        return toString() != other.toString()
    }

    public func Value(): UInt8 {
        match (this) {
            case AddrType.AtypIPv4 =>
                return 1
            case AddrType.AtypDomainName =>
                return 3
            case AddrType.AtypIPv6 =>
                return 4
        }
    }
}

public enum NetWork {
    TCP | UDP | ALLNet | InvalidNet

    public func toString(): String {
        match (this) {
            case NetWork.TCP =>
                return "tcp"
            case NetWork.UDP =>
                return "udp"
            case NetWork.ALLNet =>
                return "all"
            case NetWork.InvalidNet =>
                return "invalid"
        }
    }

    public operator func ==(other: NetWork): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: NetWork): Bool {
        return toString() != other.toString()
    }
}

public enum Type {
    HTTP | HTTPS | SOCKS4 | SOCKS5 | SHADOWSOCKS | SNELL | VMESS | VLESS | REDIR |
    TPROXY | TROJAN | TUNNEL | TUN | TUIC | HYSTERIA2 | ANYTLS | MIERU | SUDOKU |
    TRUSTTUNNEL | SHADOWQUIC | INNER

    public func toString(): String {
        match (this) {
            case Type.HTTP =>
                return "HTTP"
            case Type.HTTPS =>
                return "HTTPS"
            case Type.SOCKS4 =>
                return "Socks4"
            case Type.SOCKS5 =>
                return "Socks5"
            case Type.SHADOWSOCKS =>
                return "ShadowSocks"
            case Type.SNELL =>
                return "Snell"
            case Type.VMESS =>
                return "Vmess"
            case Type.VLESS =>
                return "Vless"
            case Type.REDIR =>
                return "Redir"
            case Type.TPROXY =>
                return "TProxy"
            case Type.TROJAN =>
                return "Trojan"
            case Type.TUNNEL =>
                return "Tunnel"
            case Type.TUN =>
                return "Tun"
            case Type.TUIC =>
                return "Tuic"
            case Type.HYSTERIA2 =>
                return "Hysteria2"
            case Type.ANYTLS =>
                return "AnyTLS"
            case Type.MIERU =>
                return "Mieru"
            case Type.SUDOKU =>
                return "Sudoku"
            case Type.TRUSTTUNNEL =>
                return "TrustTunnel"
            case Type.SHADOWQUIC =>
                return "ShadowQuic"
            case Type.INNER =>
                return "Inner"
        }
    }

    public operator func ==(other: Type): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: Type): Bool {
        return toString() != other.toString()
    }
}

public func ParseType(t: String): Type {
    match (t) {
        case "HTTP" =>
            return Type.HTTP
        case "HTTPS" =>
            return Type.HTTPS
        case "SOCKS4" =>
            return Type.SOCKS4
        case "SOCKS5" =>
            return Type.SOCKS5
        case "SHADOWSOCKS" =>
            return Type.SHADOWSOCKS
        case "SNELL" =>
            return Type.SNELL
        case "VMESS" =>
            return Type.VMESS
        case "VLESS" =>
            return Type.VLESS
        case "REDIR" =>
            return Type.REDIR
        case "TPROXY" =>
            return Type.TPROXY
        case "TROJAN" =>
            return Type.TROJAN
        case "TUNNEL" =>
            return Type.TUNNEL
        case "TUN" =>
            return Type.TUN
        case "TUIC" =>
            return Type.TUIC
        case "HYSTERIA2" =>
            return Type.HYSTERIA2
        case "ANYTLS" =>
            return Type.ANYTLS
        case "MIERU" =>
            return Type.MIERU
        case "SUDOKU" =>
            return Type.SUDOKU
        case "TRUSTTUNNEL" =>
            return Type.TRUSTTUNNEL
        case "SHADOWQUIC" =>
            return Type.SHADOWQUIC
        case "INNER" =>
            return Type.INNER
        case _ =>
            throw IllegalArgumentException("unknown type: ${t}")
    }
}

let typeInnerConst: Type = Type.INNER
let netWorkUDPConst: NetWork = NetWork.UDP
let dnsModeMappingConst: DNSMode = DNSMode.DNSMapping
let dnsModeHostsConst: DNSMode = DNSMode.DNSHosts

private func parseUInt16(s: String): Option<UInt16> {
    if (s.size == 0) {
        return None
    }
    var v: Int64 = 0
    let bytes = s.toArray()
    for (b in bytes) {
        if (b < 48 || b > 57) {
            return None
        }
        v = v * 10 + Int64(b - 48)
        if (v > 65535) {
            return None
        }
    }
    return Some(UInt16(v))
}

public class Metadata <: ToString {
    public var NetWork: NetWork = NetWork.TCP
    public var Type: Type = Type.HTTP
    public var SrcIP: netip.Addr = netip.Addr()
    public var DstIP: netip.Addr = netip.Addr()
    public var SrcGeoIP: Option<Array<String>> = None
    public var DstGeoIP: Option<Array<String>> = None
    public var SrcIPASN: String = ""
    public var DstIPASN: String = ""
    public var SrcPort: UInt16 = 0
    public var DstPort: UInt16 = 0
    public var InIP: netip.Addr = netip.Addr()
    public var InPort: UInt16 = 0
    public var InName: String = ""
    public var InUser: String = ""
    public var RematchName: String = ""
    public var Host: String = ""
    public var DNSMode: DNSMode = DNSMode.DNSNormal
    public var Uid: UInt32 = 0
    public var Process: String = ""
    public var ProcessPath: String = ""
    public var SpecialProxy: String = ""
    public var SpecialRules: String = ""
    public var RemoteDst: String = ""
    public var DSCP: UInt8 = 0
    public var RawSrcAddr: Option<net.Addr> = None
    public var RawDstAddr: Option<net.Addr> = None
    public var SniffHost: String = ""

    public init() {
    }

    public func RemoteAddress(): String {
        return net.JoinHostPort(toString(), "${DstPort}")
    }

    public func SourceAddress(): String {
        return net.JoinHostPort(SrcIP.toString(), "${SrcPort}")
    }

    public func SourceAddrPort(): netip.AddrPort {
        return netip.AddrPortFrom(SrcIP.Unmap(), SrcPort)
    }

    public func SourceDetail(): String {
        if (Type == typeInnerConst) {
            return MihomoName
        }
        if (Process != "" && Uid != 0) {
            return "${SourceAddress()}(${Process}, uid=${Uid})"
        }
        if (Uid != 0) {
            return "${SourceAddress()}(uid=${Uid})"
        }
        if (Process != "") {
            return "${SourceAddress()}(${Process})"
        }
        return SourceAddress()
    }

    public func SourceValid(): Bool {
        return SrcPort != 0 && SrcIP.IsValid()
    }

    public func ToAddrType(): AddrType {
        if (Host != "" || !DstIP.IsValid()) {
            return AddrType.AtypDomainName
        }
        if (DstIP.Is4()) {
            return AddrType.AtypIPv4
        }
        return AddrType.AtypIPv6
    }

    public func Resolved(): Bool {
        return DstIP.IsValid()
    }

    public func RuleHost(): String {
        if (SniffHost.size == 0) {
            return Host
        }
        return SniffHost
    }

    public func Pure(): Metadata {
        if ((DNSMode == dnsModeMappingConst || DNSMode == dnsModeHostsConst) && DstIP.IsValid()) {
            let copyM = Clone()
            copyM.Host = ""
            return copyM
        }
        return this
    }

    public func Clone(): Metadata {
        let copyM = Metadata()
        copyM.NetWork = NetWork
        copyM.Type = Type
        copyM.SrcIP = SrcIP
        copyM.DstIP = DstIP
        copyM.SrcGeoIP = SrcGeoIP
        copyM.DstGeoIP = DstGeoIP
        copyM.SrcIPASN = SrcIPASN
        copyM.DstIPASN = DstIPASN
        copyM.SrcPort = SrcPort
        copyM.DstPort = DstPort
        copyM.InIP = InIP
        copyM.InPort = InPort
        copyM.InName = InName
        copyM.InUser = InUser
        copyM.RematchName = RematchName
        copyM.Host = Host
        copyM.DNSMode = DNSMode
        copyM.Uid = Uid
        copyM.Process = Process
        copyM.ProcessPath = ProcessPath
        copyM.SpecialProxy = SpecialProxy
        copyM.SpecialRules = SpecialRules
        copyM.RemoteDst = RemoteDst
        copyM.DSCP = DSCP
        copyM.RawSrcAddr = RawSrcAddr
        copyM.RawDstAddr = RawDstAddr
        copyM.SniffHost = SniffHost
        return copyM
    }

    public func AddrPort(): netip.AddrPort {
        return netip.AddrPortFrom(DstIP.Unmap(), DstPort)
    }

    public func UDPAddr(): Option<net.UDPAddr> {
        if (NetWork != netWorkUDPConst || !DstIP.IsValid()) {
            return None
        }
        return Some(net.UDPAddrFromAddrPort(AddrPort()))
    }

    public func toString(): String {
        if (Host != "") {
            return Host
        }
        if (DstIP.IsValid()) {
            return DstIP.toString()
        }
        return "<nil>"
    }

    public func Valid(): Bool {
        return Host != "" || DstIP.IsValid()
    }

    // SetRemoteAddr：对齐上游 SetRemoteAddr 语义（非字符串直拆）：
    //   1) CustomAddr（RawAddr，trojan/tun SNAT 键）→ 解包真实远端递归
    //      （差异：上游内层失败回退外层，本实现 RawAddr 必为真实地址，直接返回）
    //   2) UDPAddr（AddrPort 载体，TCP/UDP conn RemoteAddr 通用）→ 端口非 0 直取
    //   3) 兜底 SetRemoteAddress(addr.String()) 字符串解析
    // 批 36 修复：原实现直接 SetRemoteAddress(addr.toString())，遇 trojan
    // SNAT CustomAddr（toString 为 uuid，无端口）SplitHostPort 抛异常。
    public func SetRemoteAddr(addr: net.Addr): Unit {
        if (let Some(ca) <- (addr as net.CustomAddr)) {
            SetRemoteAddr(ca.RawAddr())
            return
        }
        if (let Some(ua) <- (addr as net.UDPAddr)) {
            if (ua.Port != 0) {
                DstPort = ua.Port
                DstIP = ua.IP.Unmap()
                return
            }
        }
        SetRemoteAddress(addr.toString())
    }

    public func SetRemoteAddress(rawAddress: String): Unit {
        let hp = net.SplitHostPort(rawAddress)
        var uint16Port: UInt16 = 0
        match (parseUInt16(hp.Port)) {
            case Some(p) =>
                uint16Port = p
            case None =>
                ()
        }
        match (netip.ParseAddr(hp.Host)) {
            case Some(ip) =>
                Host = ""
                DstIP = ip.Unmap()
            case None =>
                Host = hp.Host
                DstIP = netip.Addr()
        }
        DstPort = uint16Port
    }

    public func SwapSrcDst(): Unit {
        var tAddr: netip.Addr = SrcIP
        SrcIP = DstIP
        DstIP = tAddr
        var tPort: UInt16 = SrcPort
        SrcPort = DstPort
        DstPort = tPort
        var tASN: String = SrcIPASN
        SrcIPASN = DstIPASN
        DstIPASN = tASN
        var tGeo: Option<Array<String>> = SrcGeoIP
        SrcGeoIP = DstGeoIP
        DstGeoIP = tGeo
    }
}

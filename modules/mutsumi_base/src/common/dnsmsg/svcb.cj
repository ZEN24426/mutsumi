// SVCB/HTTPS RR 与 SvcParam 键值对，对应 miekg/dns v1.1.63 的 svcb.go 全部 +
// msg_helpers.go 的 unpackDataSVCB/packDataSVCB + zmsg.go/ztypes.go 的
// SVCB/HTTPS pack/unpack/copy/len。
//
// 与 Go 版的关键差异（消费面已核实：mihomo dns/util.go msgToHTTPSRRInfo、
// dns/resolver.go ResolveECH、dns/middleware.go）：
//   * zone 文本解析（parse 方法与 svcbParseParam）未移植——整个移植不含
//     zlexer；svcbStringToKey 保留供 SVCBMandatory.toString 之外的潜在
//     调用方使用（对齐 Go 公开语义）。
//   * SVCBKeyValue.pack()/unpack() 以 DnsException 异常代替 (bytes, error)。
//   * HTTPS 不嵌入 SVCB（Cangjie 无结构嵌入），字段与方法平铺重复一份
//     ——Go 侧 zmsg.go/ztypes.go 本就是双份生成，语义一致。
//   * Hint 为 ArrayList<Array<UInt8>>（4 字节/16 字节 IP）；mihomo 仅判
//     len(Hint) > 0，表示形式自由。
//   * SVCBAlpn.unpack/SVCBDoHPath.unpack 经 bytesToString：合法 UTF-8
//     直接转换，否则 \DDD 转义（Cangjie String 必须是合法 UTF-8）。
//   * packDataSVCB 的排序用插入排序（Go sort.Slice；键数量极小）。
//   * areSVCBPairArraysEqual（仅 zduplicate.go 使用）未移植。
//   * svcbKeyToString 对应 Go (SVCBKey).String()，因 UInt16 无法挂方法而
//     改为顶层函数。

package mutsumi_base.common.dnsmsg

import std.collection.{ArrayList, HashMap, HashSet}
import mutsumi_base.common.base64.StdEncoding

// ---------------------------------------------------------------------------
// SVCB 键码（RFC 9460）
// ---------------------------------------------------------------------------

public const SVCB_MANDATORY: UInt16 = 0
public const SVCB_ALPN: UInt16 = 1
public const SVCB_NO_DEFAULT_ALPN: UInt16 = 2
public const SVCB_PORT: UInt16 = 3
public const SVCB_IPV4HINT: UInt16 = 4
public const SVCB_ECHCONFIG: UInt16 = 5
public const SVCB_IPV6HINT: UInt16 = 6
public const SVCB_DOHPATH: UInt16 = 7 // rfc9461 Section 5
public const SVCB_OHTTP: UInt16 = 8 // rfc9540 Section 8

const svcb_RESERVED: UInt16 = 65535

func buildSvcbKeyToStringMap(): HashMap<UInt16, String> {
    let m = HashMap<UInt16, String>()
    m.add(SVCB_MANDATORY, "mandatory")
    m.add(SVCB_ALPN, "alpn")
    m.add(SVCB_NO_DEFAULT_ALPN, "no-default-alpn")
    m.add(SVCB_PORT, "port")
    m.add(SVCB_IPV4HINT, "ipv4hint")
    m.add(SVCB_ECHCONFIG, "ech")
    m.add(SVCB_IPV6HINT, "ipv6hint")
    m.add(SVCB_DOHPATH, "dohpath")
    m.add(SVCB_OHTTP, "ohttp")
    return m
}

func buildSvcbStringToKeyMap(): HashMap<String, UInt16> {
    let m = HashMap<String, UInt16>()
    m.add("mandatory", SVCB_MANDATORY)
    m.add("alpn", SVCB_ALPN)
    m.add("no-default-alpn", SVCB_NO_DEFAULT_ALPN)
    m.add("port", SVCB_PORT)
    m.add("ipv4hint", SVCB_IPV4HINT)
    m.add("ech", SVCB_ECHCONFIG)
    m.add("ipv6hint", SVCB_IPV6HINT)
    m.add("dohpath", SVCB_DOHPATH)
    m.add("ohttp", SVCB_OHTTP)
    return m
}

let svcbKeyToStringMap = buildSvcbKeyToStringMap()
let svcbStringToKeyMap = buildSvcbStringToKeyMap()

// svcbKeyToString 对应 Go (SVCBKey).String()：返回键名；保留键返回空串；
// 未分配/实验键返回 "key<N>"。
public func svcbKeyToString(key: UInt16): String {
    if (let Some(x) <- svcbKeyToStringMap.get(key)) {
        return x
    }
    if (key == svcb_RESERVED) {
        return ""
    }
    return "key" + key.toString()
}

// svcbStringToKey 对应 Go svcbStringToKey：返回键的数值码；保留/非法键
// 返回 svcb_RESERVED。
public func svcbStringToKey(s: String): UInt16 {
    if (s.startsWith("key")) {
        let b = s.toArray()
        if (b.size <= 3) {
            return svcb_RESERVED // "key" 后为空
        }
        if (b[3] == 0x30) {
            return svcb_RESERVED // 不允许前导零
        }
        var v: Int64 = 0
        for (i in 3..b.size) {
            if (!isDigit(b[i])) {
                return svcb_RESERVED
            }
            v = v * 10 + Int64(b[i]) - 0x30
            if (v > 65535) {
                return svcb_RESERVED
            }
        }
        let key = UInt16(v)
        if (v == 65535 || svcbKeyToStringMap.get(key).isSome()) {
            return svcb_RESERVED // 保留键或已注册键不接受 key<N> 形式
        }
        return key
    }
    if (let Some(key) <- svcbStringToKeyMap.get(s)) {
        return key
    }
    return svcb_RESERVED
}

// ---------------------------------------------------------------------------
// SVCBKeyValue 接口
// ---------------------------------------------------------------------------

// SVCBKeyValue 定义 SVCB RR 的一个 key=value 参数对（RFC 9460）。
public interface SVCBKeyValue <: ToString {
    // Key 返回参数键的数值码。
    func Key(): UInt16
    // pack 返回编码后的参数值；非法输入抛 DnsException。
    func pack(): Array<UInt8>
    // unpack 从缓冲设置参数值；非法输入抛 DnsException。
    func unpack(b: Array<UInt8>): Unit
    // copy 返回参数对的深拷贝。
    func copy(): SVCBKeyValue
    // len 返回参数值 wire 格式的长度。
    func len(): Int64
    func toString(): String
}

// makeSVCBKeyValue 返回给定键的 SVCBKeyValue 实例（对应 Go
// makeSVCBKeyValue）；svcb_RESERVED 由调用方先行拦截。
public func makeSVCBKeyValue(key: UInt16): SVCBKeyValue {
    match (key) {
        case 0 => return SVCBMandatory() // SVCB_MANDATORY
        case 1 => return SVCBAlpn() // SVCB_ALPN
        case 2 => return SVCBNoDefaultAlpn() // SVCB_NO_DEFAULT_ALPN
        case 3 => return SVCBPort() // SVCB_PORT
        case 4 => return SVCBIPv4Hint() // SVCB_IPV4HINT
        case 5 => return SVCBECHConfig() // SVCB_ECHCONFIG
        case 6 => return SVCBIPv6Hint() // SVCB_IPV6HINT
        case 7 => return SVCBDoHPath() // SVCB_DOHPATH
        case 8 => return SVCBOhttp() // SVCB_OHTTP
        case _ =>
            let e = SVCBLocal()
            e.KeyCode = key
            return e
    }
}

// svcbParamToStr 把 SVCB 参数值转为 DNS 呈现格式字符串
// （对应 Go svcbParamToStr）。
public func svcbParamToStr(s: Array<UInt8>): String {
    let out = ArrayList<UInt8>()
    for (e in s) {
        if (e >= 0x20 && e <= 0x7E) { // ' ' <= e <= '~'
            if (e == 0x22 || e == 0x3B || e == 0x20 || e == 0x5C) {
                // " ; 空格 \
                out.add(0x5C)
                out.add(e)
            } else {
                out.add(e)
            }
        } else {
            appendEscapeByte(out, e)
        }
    }
    return String.fromUtf8(out.toArray())
}

// ---------------------------------------------------------------------------
// 各参数对类型
// ---------------------------------------------------------------------------

// SVCBMandatory 声明为使 RR 生效必须被解释的键集合（RFC 9460）。
public class SVCBMandatory <: SVCBKeyValue {
    public var Code: ArrayList<UInt16> = ArrayList<UInt16>()

    public init() {}

    public func Key(): UInt16 {
        return SVCB_MANDATORY
    }

    public func toString(): String {
        var s = ""
        for (i in 0..Code.size) {
            if (i > 0) {
                s += ","
            }
            s += svcbKeyToString(Code[i])
        }
        return s
    }

    public func pack(): Array<UInt8> {
        // 键码按升序输出（对应 Go sort.Slice）。
        let codes = Array<UInt16>(Code.size, { i => Code[i] })
        for (i in 1..codes.size) {
            let k = codes[i]
            var j = i - 1
            while (j >= 0 && codes[j] > k) {
                codes[j + 1] = codes[j]
                j -= 1
            }
            codes[j + 1] = k
        }
        let b = Array<UInt8>(codes.size * 2, repeat: 0)
        for (i in 0..codes.size) {
            b[i * 2] = UInt8((Int64(codes[i]) >> 8) & 0xFF)
            b[i * 2 + 1] = UInt8(Int64(codes[i]) & 0xFF)
        }
        return b
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size % 2 != 0) {
            throw DnsException("svcbmandatory: value length is not a multiple of 2")
        }
        let codes = ArrayList<UInt16>()
        var i = 0
        while (i < b.size) {
            codes.add(UInt16((Int64(b[i]) << 8) | Int64(b[i + 1])))
            i += 2
        }
        Code = codes
    }

    public func len(): Int64 {
        return 2 * Code.size
    }

    public func copy(): SVCBKeyValue {
        let c = SVCBMandatory()
        for (e in Code) {
            c.Code.add(e)
        }
        return c
    }
}

// SVCBAlpn 列出支持的连接协议（RFC 9460）。
public class SVCBAlpn <: SVCBKeyValue {
    public var Alpn: ArrayList<String> = ArrayList<String>()

    public init() {}

    public func Key(): UInt16 {
        return SVCB_ALPN
    }

    public func toString(): String {
        // 逗号分隔；非可见字符 \DDD 转义；" ; 空格 前置反斜杠；
        // 逗号与反斜杠双重转义（`\\\044` / `\\\092`）。
        let out = ArrayList<UInt8>()
        for (i in 0..Alpn.size) {
            if (i > 0) {
                out.add(0x2C) // ','
            }
            let a = Alpn[i].toArray()
            for (e in a) {
                if (e < 0x20 || e > 0x7E) {
                    appendEscapeByte(out, e)
                } else if (e == 0x22 || e == 0x3B || e == 0x20) {
                    // " ; 空格
                    out.add(0x5C)
                    out.add(e)
                } else if (e == 0x2C) {
                    // ',' -> \\\044
                    out.add(0x5C)
                    out.add(0x5C)
                    out.add(0x5C)
                    out.add(0x30)
                    out.add(0x34)
                    out.add(0x34)
                } else if (e == 0x5C) {
                    // '\\' -> \\\092
                    out.add(0x5C)
                    out.add(0x5C)
                    out.add(0x5C)
                    out.add(0x30)
                    out.add(0x39)
                    out.add(0x32)
                } else {
                    out.add(e)
                }
            }
        }
        return String.fromUtf8(out.toArray())
    }

    public func pack(): Array<UInt8> {
        let out = ArrayList<UInt8>()
        for (e in Alpn) {
            let b = e.toArray()
            if (b.size == 0) {
                throw DnsException("svcbalpn: empty alpn-id")
            }
            if (b.size > 255) {
                throw DnsException("svcbalpn: alpn-id too long")
            }
            out.add(UInt8(b.size))
            for (c in b) {
                out.add(c)
            }
        }
        return out.toArray()
    }

    public func unpack(b: Array<UInt8>): Unit {
        let alpn = ArrayList<String>()
        var i = 0
        while (i < b.size) {
            let length = Int64(b[i])
            i += 1
            if (i + length > b.size) {
                throw DnsException("svcbalpn: alpn array overflowing")
            }
            alpn.add(bytesToString(b[i..i + length]))
            i += length
        }
        Alpn = alpn
    }

    public func len(): Int64 {
        var l: Int64 = 0
        for (e in Alpn) {
            l += 1 + e.toArray().size
        }
        return l
    }

    public func copy(): SVCBKeyValue {
        let c = SVCBAlpn()
        for (e in Alpn) {
            c.Alpn.add(e)
        }
        return c
    }
}

// SVCBNoDefaultAlpn 表示不支持默认连接协议（RFC 9460）。
public class SVCBNoDefaultAlpn <: SVCBKeyValue {
    public init() {}

    public func Key(): UInt16 {
        return SVCB_NO_DEFAULT_ALPN
    }

    public func toString(): String {
        return ""
    }

    public func pack(): Array<UInt8> {
        return Array<UInt8>(0, repeat: 0)
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size != 0) {
            throw DnsException("svcbnodefaultalpn: no-default-alpn must have no value")
        }
    }

    public func len(): Int64 {
        return 0
    }

    public func copy(): SVCBKeyValue {
        return SVCBNoDefaultAlpn()
    }
}

// SVCBPort 定义连接端口（RFC 9460）。
public class SVCBPort <: SVCBKeyValue {
    public var Port: UInt16 = 0

    public init() {}

    public func Key(): UInt16 {
        return SVCB_PORT
    }

    public func toString(): String {
        return Port.toString()
    }

    public func pack(): Array<UInt8> {
        let b = Array<UInt8>(2, repeat: 0)
        b[0] = UInt8((Int64(Port) >> 8) & 0xFF)
        b[1] = UInt8(Int64(Port) & 0xFF)
        return b
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size != 2) {
            throw DnsException("svcbport: port length is not exactly 2 octets")
        }
        Port = UInt16((Int64(b[0]) << 8) | Int64(b[1]))
    }

    public func len(): Int64 {
        return 2
    }

    public func copy(): SVCBKeyValue {
        let c = SVCBPort()
        c.Port = Port
        return c
    }
}

// SVCBIPv4Hint 提示可用于连接的 IPv4 地址（RFC 9460）。
public class SVCBIPv4Hint <: SVCBKeyValue {
    public var Hint: ArrayList<Array<UInt8>> = ArrayList<Array<UInt8>>()

    public init() {}

    public func Key(): UInt16 {
        return SVCB_IPV4HINT
    }

    public func toString(): String {
        var s = ""
        for (i in 0..Hint.size) {
            if (i > 0) {
                s += ","
            }
            let x = to4Bytes(Hint[i])
            if (x.size != 4) {
                return "<nil>"
            }
            s += dottedQuad(x)
        }
        return s
    }

    public func pack(): Array<UInt8> {
        let out = ArrayList<UInt8>()
        for (e in Hint) {
            let x = to4Bytes(e)
            if (x.size != 4) {
                throw DnsException("svcbipv4hint: expected ipv4, hint is ipv6")
            }
            for (c in x) {
                out.add(c)
            }
        }
        return out.toArray()
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size == 0 || b.size % 4 != 0) {
            throw DnsException("svcbipv4hint: ipv4 address byte array length is not a multiple of 4")
        }
        let x = ArrayList<Array<UInt8>>()
        var i = 0
        while (i < b.size) {
            x.add(cloneBytes(b[i..i + 4]))
            i += 4
        }
        Hint = x
    }

    public func len(): Int64 {
        return 4 * Hint.size
    }

    public func copy(): SVCBKeyValue {
        let c = SVCBIPv4Hint()
        for (ip in Hint) {
            c.Hint.add(cloneBytes(ip))
        }
        return c
    }
}

// SVCBECHConfig 含 ECHConfigList（RFC 9460；含冗余长度前缀）。
public class SVCBECHConfig <: SVCBKeyValue {
    public var ECH: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Key(): UInt16 {
        return SVCB_ECHCONFIG
    }

    public func toString(): String {
        return StdEncoding.encode(ECH)
    }

    public func pack(): Array<UInt8> {
        return cloneBytes(ECH)
    }

    public func unpack(b: Array<UInt8>): Unit {
        ECH = cloneBytes(b)
    }

    public func len(): Int64 {
        return ECH.size
    }

    public func copy(): SVCBKeyValue {
        let c = SVCBECHConfig()
        c.ECH = cloneBytes(ECH)
        return c
    }
}

// SVCBIPv6Hint 提示可用于连接的 IPv6 地址（RFC 9460）。
public class SVCBIPv6Hint <: SVCBKeyValue {
    public var Hint: ArrayList<Array<UInt8>> = ArrayList<Array<UInt8>>()

    public init() {}

    public func Key(): UInt16 {
        return SVCB_IPV6HINT
    }

    public func toString(): String {
        var s = ""
        for (i in 0..Hint.size) {
            if (i > 0) {
                s += ","
            }
            let x = to4Bytes(Hint[i])
            if (x.size == 4) {
                return "<nil>"
            }
            s += IPString(Hint[i])
        }
        return s
    }

    public func pack(): Array<UInt8> {
        let out = ArrayList<UInt8>()
        for (e in Hint) {
            if (e.size != 16 || to4Bytes(e).size == 4) {
                throw DnsException("svcbipv6hint: expected ipv6, hint is ipv4")
            }
            for (c in e) {
                out.add(c)
            }
        }
        return out.toArray()
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size == 0 || b.size % 16 != 0) {
            throw DnsException("svcbipv6hint: ipv6 address byte array length not a multiple of 16")
        }
        let x = ArrayList<Array<UInt8>>()
        var i = 0
        while (i < b.size) {
            let ip = cloneBytes(b[i..i + 16])
            if (to4Bytes(ip).size == 4) {
                throw DnsException("svcbipv6hint: expected ipv6, got ipv4")
            }
            x.add(ip)
            i += 16
        }
        Hint = x
    }

    public func len(): Int64 {
        return 16 * Hint.size
    }

    public func copy(): SVCBKeyValue {
        let c = SVCBIPv6Hint()
        for (ip in Hint) {
            c.Hint.add(cloneBytes(ip))
        }
        return c
    }
}

// SVCBDoHPath 指示构造 DoH URI 的 URI 模板（RFC 9461）。
public class SVCBDoHPath <: SVCBKeyValue {
    public var Template: String = ""

    public init() {}

    public func Key(): UInt16 {
        return SVCB_DOHPATH
    }

    public func toString(): String {
        return svcbParamToStr(Template.toArray())
    }

    public func pack(): Array<UInt8> {
        return Template.toArray()
    }

    public func unpack(b: Array<UInt8>): Unit {
        Template = bytesToString(b)
    }

    public func len(): Int64 {
        return Template.toArray().size
    }

    public func copy(): SVCBKeyValue {
        let c = SVCBDoHPath()
        c.Template = Template
        return c
    }
}

// SVCBOhttp 表示服务可经关联网关访问（RFC 9540）；值必须为空。
public class SVCBOhttp <: SVCBKeyValue {
    public init() {}

    public func Key(): UInt16 {
        return SVCB_OHTTP
    }

    public func toString(): String {
        return ""
    }

    public func pack(): Array<UInt8> {
        return Array<UInt8>(0, repeat: 0)
    }

    public func unpack(b: Array<UInt8>): Unit {
        if (b.size != 0) {
            throw DnsException("svcbotthp: svcbotthp must have no value")
        }
    }

    public func len(): Int64 {
        return 0
    }

    public func copy(): SVCBKeyValue {
        return SVCBOhttp()
    }
}

// SVCBLocal 供实验/私有用途（keyNNNNN）。
public class SVCBLocal <: SVCBKeyValue {
    public var KeyCode: UInt16 = 0 // 绝不为 65535 或任何已分配键
    public var Data: Array<UInt8> = Array<UInt8>(0, repeat: 0)

    public init() {}

    public func Key(): UInt16 {
        return KeyCode
    }

    public func toString(): String {
        return svcbParamToStr(Data)
    }

    public func pack(): Array<UInt8> {
        return cloneBytes(Data)
    }

    public func unpack(b: Array<UInt8>): Unit {
        Data = cloneBytes(b)
    }

    public func len(): Int64 {
        return Data.size
    }

    public func copy(): SVCBKeyValue {
        let c = SVCBLocal()
        c.KeyCode = KeyCode
        c.Data = cloneBytes(Data)
        return c
    }
}

// ---------------------------------------------------------------------------
// packDataSVCB / unpackDataSVCB（Go msg_helpers.go）
// ---------------------------------------------------------------------------

// unpackDataSVCB 从 msg[off:] 解包 SVCB 键值对列表。
public func unpackDataSVCB(msg: Array<UInt8>, off: Int64): (ArrayList<SVCBKeyValue>, Int64) {
    let xs = ArrayList<SVCBKeyValue>()
    var o = off
    while (o < msg.size) {
        if (o + 2 > msg.size) {
            throw DnsException("overflow unpacking SVCB")
        }
        let code = UInt16((Int64(msg[o]) << 8) | Int64(msg[o + 1]))
        o += 2
        if (o + 2 > msg.size) {
            throw DnsException("overflow unpacking SVCB")
        }
        let length = UInt16((Int64(msg[o]) << 8) | Int64(msg[o + 1]))
        o += 2
        if (o + Int64(length) > msg.size) {
            throw DnsException("overflow unpacking SVCB")
        }
        if (code == svcb_RESERVED) {
            throw DnsException("bad SVCB key")
        }
        let e = makeSVCBKeyValue(code)
        e.unpack(msg[o..o + Int64(length)])
        if (xs.size > 0 && e.Key() <= xs[xs.size - 1].Key()) {
            throw DnsException("SVCB keys not in strictly increasing order")
        }
        xs.add(e)
        o += Int64(length)
    }
    return (xs, o)
}

// packDataSVCB 把 SVCB 键值对列表按键升序打包进 msg[off:]。
public func packDataSVCB(pairs: ArrayList<SVCBKeyValue>, msg: Array<UInt8>, off: Int64): Int64 {
    var o = off
    // 按键升序排序副本（对应 Go sort.Slice；插入排序，键数量极小）。
    let sorted = Array<SVCBKeyValue>(pairs.size, { i => pairs[i] })
    for (i in 1..sorted.size) {
        let k = sorted[i]
        var j = i - 1
        while (j >= 0 && sorted[j].Key() > k.Key()) {
            sorted[j + 1] = sorted[j]
            j -= 1
        }
        sorted[j + 1] = k
    }
    var prev: UInt16 = svcb_RESERVED
    for (el in sorted) {
        if (el.Key() == prev) {
            throw DnsException("repeated SVCB keys are not allowed")
        }
        prev = el.Key()
        let packed = el.pack() // 出错抛 DnsException（Go 返回 err）
        if (o + 4 + packed.size > msg.size) {
            throw DnsException("overflow packing SVCB")
        }
        msg[o] = UInt8((Int64(el.Key()) >> 8) & 0xFF)
        msg[o + 1] = UInt8(Int64(el.Key()) & 0xFF)
        msg[o + 2] = UInt8((Int64(packed.size) >> 8) & 0xFF)
        msg[o + 3] = UInt8(Int64(packed.size) & 0xFF)
        o += 4
        for (i in 0..packed.size) {
            msg[o + i] = packed[i]
        }
        o += packed.size
    }
    return o
}

// ---------------------------------------------------------------------------
// SVCB / HTTPS RR
// ---------------------------------------------------------------------------

// SVCB RR. See RFC 9460 (https://datatracker.ietf.org/doc/html/rfc9460).
public class SVCB <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Priority: UInt16 = 0 // 为零时 Value 应为空或由使用者丢弃
    public var Target: String = ""
    public var Value: ArrayList<SVCBKeyValue> = ArrayList<SVCBKeyValue>()

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = SVCB()
        r.Hdr = Hdr.copyHeader()
        r.Priority = Priority
        r.Target = Target
        for (e in Value) {
            r.Value.add(e.copy())
        }
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Priority
        l += domainNameLen(Target, off + l, compression, false)
        for (x in Value) {
            l += 4 + x.len()
        }
        return l
    }

    public func toString(): String {
        var s = Hdr.toString() + Priority.toString() + " " + sprintName(Target)
        for (e in Value) {
            s += " " + svcbKeyToString(e.Key()) + "=\"" + e.toString() + "\""
        }
        return s
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Priority, msg, o)
        o = packDomainName(Target, msg, o, compression, false)
        o = packDataSVCB(Value, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = unpackUint16(msg, off)
        Priority = p
        if (o == msg.size) {
            return o
        }
        let (t, o2) = UnpackDomainName(msg, o)
        Target = t
        if (o2 == msg.size) {
            return o2
        }
        let (v, o3) = unpackDataSVCB(msg, o2)
        Value = v
        return o3
    }
}

// HTTPS RR：对 SVCB 的一切约束同样适用，仅面向 HTTP/HTTPS 协议
// （RFC 9460）。Cangjie 无结构嵌入，字段与方法按 Go 代码生成器的产物
// 平铺一份（zmsg.go/ztypes.go 本就双份生成）。
public class HTTPS <: RR {
    public var Hdr: RR_Header = RR_Header()
    public var Priority: UInt16 = 0
    public var Target: String = ""
    public var Value: ArrayList<SVCBKeyValue> = ArrayList<SVCBKeyValue>()

    public init() {}

    public func Header(): RR_Header {
        return Hdr
    }

    public func copy(): RR {
        let r = HTTPS()
        r.Hdr = Hdr.copyHeader()
        r.Priority = Priority
        r.Target = Target
        for (e in Value) {
            r.Value.add(e.copy())
        }
        return r
    }

    public func len(off: Int64, compression: Option<HashSet<String>>): Int64 {
        var l = Hdr.len(off, compression)
        l += 2 // Priority
        l += domainNameLen(Target, off + l, compression, false)
        for (x in Value) {
            l += 4 + x.len()
        }
        return l
    }

    public func toString(): String {
        var s = Hdr.toString() + Priority.toString() + " " + sprintName(Target)
        for (e in Value) {
            s += " " + svcbKeyToString(e.Key()) + "=\"" + e.toString() + "\""
        }
        return s
    }

    public func pack(msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
        var o = off
        o = packUint16(Priority, msg, o)
        o = packDomainName(Target, msg, o, compression, false)
        o = packDataSVCB(Value, msg, o)
        return o
    }

    public func unpack(msg: Array<UInt8>, off: Int64): Int64 {
        let (p, o) = unpackUint16(msg, off)
        Priority = p
        if (o == msg.size) {
            return o
        }
        let (t, o2) = UnpackDomainName(msg, o)
        Target = t
        if (o2 == msg.size) {
            return o2
        }
        let (v, o3) = unpackDataSVCB(msg, o2)
        Value = v
        return o3
    }
}

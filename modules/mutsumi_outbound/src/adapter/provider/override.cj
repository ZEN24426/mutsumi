package mutsumi_outbound.adapter.provider

// 对照 mihomo adapter/provider/override.go。
// 差异：
//   - Go *bool/*string/*int 指针 → structure.OptVal<T>（isSet 承载 nil 判定，
//     decoder 原生支持 OptVal 解码）；
//   - [-] override-expr（override_expr.go，3032 行 expr 表达式引擎，依赖 Go
//     expr 库）：不支持；override 映射出现 override-expr 字段时由
//     ParseProxyProvider 前置抛异常（见 parser.cj）；
//   - regexp2.Regexp 直接解码（TextUnmarshaler）→ Pattern 以 String 承载，
//     编译延迟到 Apply（失败语义："proxy name replace error: ..."）；
//   - regexp2.Replace($N 组引用) → 手写 regexReplaceAll（std.regex
//     Matcher.replaceAll 不支持 $N 替换，实测探针；find(input, group: true)
//     开捕获组后手工展开 $1..$9）。

import std.collection.ArrayList
import std.collection.HashMap
import std.regex.{MatchData, Regex}

import mutsumi_schema.common.json.Tag
import mutsumi_schema.common.structure.OptVal

public class overrideProxyNameSchema {
    // matching expression for regex replacement
    @Tag["pattern"]
    public var Pattern: String = ""
    // the new content after regex matching
    @Tag["target"]
    public var Target: String = ""

    public init() {
    }
}

public class overrideSchema {
    @Tag["tfo,omitempty"]
    public var TFO: OptVal<Bool> = OptVal<Bool>()
    @Tag["mptcp,omitempty"]
    public var MPTcp: OptVal<Bool> = OptVal<Bool>()
    @Tag["udp,omitempty"]
    public var UDP: OptVal<Bool> = OptVal<Bool>()
    @Tag["udp-over-tcp,omitempty"]
    public var UDPOverTCP: OptVal<Bool> = OptVal<Bool>()
    @Tag["up,omitempty"]
    public var Up: OptVal<String> = OptVal<String>()
    @Tag["down,omitempty"]
    public var Down: OptVal<String> = OptVal<String>()
    @Tag["dialer-proxy,omitempty"]
    public var DialerProxy: OptVal<String> = OptVal<String>()
    @Tag["skip-cert-verify,omitempty"]
    public var SkipCertVerify: OptVal<Bool> = OptVal<Bool>()
    @Tag["name-cert-verify,omitempty"]
    public var NameCertVerify: OptVal<String> = OptVal<String>()
    @Tag["interface-name,omitempty"]
    public var Interface: OptVal<String> = OptVal<String>()
    @Tag["routing-mark,omitempty"]
    public var RoutingMark: OptVal<Int64> = OptVal<Int64>()
    @Tag["ip-version,omitempty"]
    public var IPVersion: OptVal<String> = OptVal<String>()

    @Tag["additional-prefix,omitempty"]
    public var AdditionalPrefix: OptVal<String> = OptVal<String>()
    @Tag["additional-suffix,omitempty"]
    public var AdditionalSuffix: OptVal<String> = OptVal<String>()
    @Tag["proxy-name,omitempty"]
    public var ProxyName: ArrayList<overrideProxyNameSchema> = ArrayList<overrideProxyNameSchema>()
    // OverrideExpr：[-] 未移植（expr 引擎），ParseProxyProvider 对 override-expr
    // 字段前置报错，此处不声明字段。

    public init() {
    }

    // Apply 将覆写项写入代理映射（对照 Go overrideSchema.Apply；失败 throw）。
    public func Apply(mapping: HashMap<String, Any>): Unit {
        if (TFO.isSet()) {
            mapping.add("tfo", TFO.get())
        }
        if (MPTcp.isSet()) {
            mapping.add("mptcp", MPTcp.get())
        }
        if (UDP.isSet()) {
            mapping.add("udp", UDP.get())
        }
        if (UDPOverTCP.isSet()) {
            mapping.add("udp-over-tcp", UDPOverTCP.get())
        }
        if (Up.isSet()) {
            mapping.add("up", Up.get())
        }
        if (Down.isSet()) {
            mapping.add("down", Down.get())
        }
        if (DialerProxy.isSet()) {
            mapping.add("dialer-proxy", DialerProxy.get())
        }
        if (SkipCertVerify.isSet()) {
            mapping.add("skip-cert-verify", SkipCertVerify.get())
        }
        if (NameCertVerify.isSet()) {
            mapping.add("name-cert-verify", NameCertVerify.get())
        }
        if (Interface.isSet()) {
            mapping.add("interface-name", Interface.get())
        }
        if (RoutingMark.isSet()) {
            mapping.add("routing-mark", RoutingMark.get())
        }
        if (IPVersion.isSet()) {
            mapping.add("ip-version", IPVersion.get())
        }

        for (expr in ProxyName) {
            let nameRaw = mapping.get("name")
            if (nameRaw.isNone() || !(nameRaw.getOrThrow() is String)) {
                throw IllegalArgumentException("proxy name replace error: name is not a string")
            }
            let name = (nameRaw.getOrThrow() as String).getOrThrow()
            let newName = regexReplaceAll(expr.Pattern, name, expr.Target)
            mapping.add("name", newName)
        }
        if (AdditionalPrefix.isSet()) {
            let nameRaw = mapping.get("name")
            if (nameRaw.isSome() && nameRaw.getOrThrow() is String) {
                mapping.add("name", "${AdditionalPrefix.get()}${(nameRaw.getOrThrow() as String).getOrThrow()}")
            }
        }
        if (AdditionalSuffix.isSet()) {
            let nameRaw = mapping.get("name")
            if (nameRaw.isSome() && nameRaw.getOrThrow() is String) {
                mapping.add("name", "${(nameRaw.getOrThrow() as String).getOrThrow()}${AdditionalSuffix.get()}")
            }
        }
        // OverrideExpr：[-] 未移植（ParseProxyProvider 已前置拦截 override-expr）
    }
}

// regexReplaceAll：正则替换全部匹配，replacement 支持 $0..$9 组引用
// （对照 Go regexp2.Replace(name, target, 0, -1)；std.regex.Matcher.replaceAll
// 实测不支持 $N，手工展开）。pattern 非法 throw。
public func regexReplaceAll(pattern: String, name: String, target: String): String {
    var re: Regex
    try {
        re = Regex(pattern)
    } catch (e: Exception) {
        throw IllegalArgumentException("proxy name replace error: ${e.message}")
    }
    let matches = re.findAll(name, group: true)
    if (matches.size == 0) {
        return name
    }
    let nameArr = name.toArray()
    let sb = StringBuilder()
    var last: Int64 = 0
    for (md in matches) {
        let pos = md.matchPosition(0)
        sb.append(String.fromUtf8(nameArr[last..pos.start]))
        sb.append(expandGroups(md, target))
        last = pos.end
    }
    sb.append(String.fromUtf8(nameArr[last..nameArr.size]))
    return sb.toString()
}

// expandGroups：展开 replacement 中的 $0..$9 组引用（越界组替换为空串，
// 对齐 regexp2 未匹配组语义；"$" 后非数字原样输出）。
private func expandGroups(md: MatchData, target: String): String {
    let arr = target.toArray()
    let sb = StringBuilder()
    var i: Int64 = 0
    var litStart: Int64 = 0
    while (i < arr.size) {
        if (UInt32(arr[i]) == UInt32(r'$') && i + 1 < arr.size && UInt32(arr[i + 1]) >= UInt32(r'0') && UInt32(arr[i + 1]) <= UInt32(r'9')) {
            // 仅支持单位数 $N（regexp2 语义：$10 为 $1 + "0"）
            if (i > litStart) {
                sb.append(String.fromUtf8(arr[litStart..i]))
            }
            let num: Int64 = Int64(UInt32(arr[i + 1]) - UInt32(r'0'))
            if (num <= md.groupCount()) {
                sb.append(md.matchString(num))
            }
            i += 2
            litStart = i
        } else {
            i += 1
        }
    }
    if (litStart < arr.size) {
        sb.append(String.fromUtf8(arr[litStart..arr.size]))
    }
    return sb.toString()
}

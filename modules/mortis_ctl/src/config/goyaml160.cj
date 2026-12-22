package mortis_ctl.config

import std.collection.{ArrayList, HashMap}
import mutsumi_base.common.netip
import mutsumi_base.common.utils.{GoQuote, TrimSpace}
import mutsumi_schema.common.yaml.{
    YPos, MAP_TAG, SEQ_TAG, STR_TAG, NULL_TAG, BINARY_TAG, MERGE_TAG,
    ScalarInfo, ScalarResolve, BoolWordOf, SK_BOOL, SK_INT, SK_UINT, SK_FLOAT, SK_STR,
    SK_TIMESTAMP
}
import mutsumi_core.component.process
import mutsumi_contract.constant
import mutsumi_log.log

// GoYaml160：配置类型错的「上游文案预检器」（批 160-B）。
//
// 上游 mihomo 用 go.yaml.in/yaml/v3 把 YAML 直接解进 config.Config 结构体，
// 报错来自解码器本身：
//   · 类型错（TypeError）汇总成 `yaml: unmarshal errors:\n  line N: cannot
//     unmarshal !!seq into tunnel.TunnelMode` 这样的多行文案，按 DFS 文档序排列；
//   · 重复键（uniqueKeys）`line N: mapping key "x" already defined at line M`，
//     且一旦发现重复，该层所有值都不再解码；
//   · 枚举/netip/orderedmap/Tunnel 走 TextUnmarshaler/Unmarshaler，其错误经
//     fail() 升级为 fatal——独占输出，丢弃此前收集到的全部 terrors。
// 本端的 structure 反射解码给不出这些文案（无行号、无 !!tag、类型名是 Cangjie
// 侧的 Int64/slice/unknown、顺序按结构体声明序），因此改为：先用与值树并行的
// 位置树（YPos）+ 上游 schema 路径表（schema160.cj）按上述规则独立走一遍，
// 命中即以上游文案报错；未命中再交给 structure 解码。
//
// 已知不覆盖：显式 `!!tag` 标量（上游报 `yaml: cannot decode !!str ...`）、
// `field %s already set in type %s`、跨行 flow 子节点的行号精度。

private let GK_STR: Int64 = 1
private let GK_BOOL: Int64 = 2
private let GK_INT: Int64 = 3
private let GK_UINT: Int64 = 4
private let GK_FLOAT: Int64 = 5
private let GK_IFACE: Int64 = 6
private let GK_SLICE: Int64 = 7
private let GK_MAP: Int64 = 8
private let GK_STRUCT: Int64 = 9
private let GK_ENUM: Int64 = 10
private let GK_ORDEREDMAP: Int64 = 11
private let GK_PREFIX: Int64 = 12
private let GK_ADDR: Int64 = 13
private let GK_TUNNEL: Int64 = 14
private let GK_PTR: Int64 = 15

// 节点 Kind 序号（上游 yaml.Node：Document=1, Sequence=2, Mapping=4, Scalar=8,
// Alias=16）——orderedmap 的 fatal 文案直接打印该数字。
private let KIND_SEQ: Int64 = 2
private let KIND_MAP: Int64 = 4
private let KIND_SCALAR: Int64 = 8

// 枚举 id：对齐上游各类型的 UnmarshalText 实现（错误文案各不相同）
private let ENUM_TUNNEL_MODE: Int64 = 1
private let ENUM_LOG_LEVEL: Int64 = 2
private let ENUM_FIND_PROCESS: Int64 = 3
private let ENUM_DNS_MODE: Int64 = 4
private let ENUM_FILTER_MODE: Int64 = 5
private let ENUM_TUN_STACK: Int64 = 6

private class GoType {
    let kind: Int64
    let name: String
    // elem：切片的元素类型 / map 的值类型 / 指针的指向类型
    var elem: Option<GoType> = None
    var enumId: Int64 = 0

    init(kind!: Int64, name!: String) {
        this.kind = kind
        this.name = name
    }

    func elemOrSelf(): GoType {
        return match (elem) {
            case Some(e) => e
            case None => this
        }
    }
}

private let goTypeCache: HashMap<String, GoType> = HashMap<String, GoType>()

private func parseGoType(text: String): GoType {
    return match (goTypeCache.get(text)) {
        case Some(cached) => cached
        case None =>
            let t = buildGoType(text)
            goTypeCache.add(text, t)
            return t
    }
}

// typeNameOf：报错文案里的目标类型名。指针在 d.prepare 里已被解引用，
// 因此 *bool 的类型错写作 `into bool`（对齐 c7.sniffer_ptrseq）。
private func typeNameOf(t: GoType): String {
    var cur = t
    var guard: Int64 = 0
    while (cur.kind == GK_PTR && guard < 8) {
        cur = cur.elemOrSelf()
        guard += 1
    }
    return cur.name
}

private func tailStr(s: String, n: Int64): String {
    let b = s.toArray()
    if (n >= b.size) {
        return ""
    }
    return String.fromUtf8(b[n..b.size])
}

private func buildGoType(text: String): GoType {
    var t: GoType
    if (text.startsWith("*orderedmap.OrderedMap")) {
        t = GoType(kind: GK_ORDEREDMAP, name: text)
    } else if (text.startsWith("*")) {
        t = GoType(kind: GK_PTR, name: text)
        t.elem = Some(parseGoType(tailStr(text, 1)))
    } else if (text.startsWith("[]")) {
        t = GoType(kind: GK_SLICE, name: text)
        t.elem = Some(parseGoType(tailStr(text, 2)))
    } else if (text.startsWith("map[string]")) {
        t = GoType(kind: GK_MAP, name: text)
        t.elem = Some(parseGoType(tailStr(text, 11)))
    } else if (text == "interface {}") {
        t = GoType(kind: GK_IFACE, name: text)
    } else if (text == "string") {
        t = GoType(kind: GK_STR, name: text)
    } else if (text == "bool") {
        t = GoType(kind: GK_BOOL, name: text)
    } else if (text == "int" || text == "int64" || text == "int32" || text == "int16" || text == "int8") {
        t = GoType(kind: GK_INT, name: text)
    } else if (text == "uint" || text == "uint64" || text == "uint32" || text == "uint16" || text == "uint8") {
        t = GoType(kind: GK_UINT, name: text)
    } else if (text == "float64" || text == "float32" || text == "float") {
        t = GoType(kind: GK_FLOAT, name: text)
    } else if (text == "netip.Prefix") {
        t = GoType(kind: GK_PREFIX, name: text)
    } else if (text == "netip.Addr") {
        t = GoType(kind: GK_ADDR, name: text)
    } else if (text == "config.Tunnel") {
        t = GoType(kind: GK_TUNNEL, name: text)
    } else if (text == "tunnel.TunnelMode") {
        t = enumType(ENUM_TUNNEL_MODE, text)
    } else if (text == "log.LogLevel") {
        t = enumType(ENUM_LOG_LEVEL, text)
    } else if (text == "process.FindProcessMode") {
        t = enumType(ENUM_FIND_PROCESS, text)
    } else if (text == "constant.DNSMode") {
        t = enumType(ENUM_DNS_MODE, text)
    } else if (text == "constant.FilterMode") {
        t = enumType(ENUM_FILTER_MODE, text)
    } else if (text == "constant.TUNStack") {
        t = enumType(ENUM_TUN_STACK, text)
    } else {
        t = GoType(kind: GK_STRUCT, name: text)
    }
    return t
}

private func enumType(id: Int64, name: String): GoType {
    let t = GoType(kind: GK_ENUM, name: name)
    t.enumId = id
    return t
}

// ---- schema 路径树 ----

private class Sn {
    var goType: String
    let kids: HashMap<String, Sn> = HashMap<String, Sn>()

    init(goType!: String) {
        this.goType = goType
    }

    func kid(name: String): Option<Sn> {
        return kids.get(name)
    }

    func kidOrSelf(name: String): Sn {
        return match (kids.get(name)) {
            case Some(cn) => cn
            case None => this
        }
    }
}

private func buildSchema(): Sn {
    let root = Sn(goType: "config.Config")
    let table = SchemaTable()
    FillSchemaTable(table)
    var i: Int64 = 0
    while (i < table.paths.size) {
        let path = (table.paths.get(i)).getOrThrow()
        let typ = (table.types.get(i)).getOrThrow()
        var node = root
        for (seg in path.split(".")) {
            var next = match (node.kids.get(seg)) {
                case Some(exist) => exist
                case None =>
                    let created = Sn(goType: "")
                    node.kids.add(seg, created)
                    created
            }
            node = next
        }
        node.goType = typ
        i += 1
    }
    return root
}

private let schemaTree: Sn = buildSchema()
private let configGoType: GoType = parseGoType("config.Config")

// ---- 预检器 ----

private class Y160Check {
    let terrors: ArrayList<String> = ArrayList<String>()
    var fatal: String = ""
    var hasFatal: Bool = false

    // fail：非 TypeError 的错误经 panic 上抛——独占输出，丢弃已收集的 terrors
    func fail(msg: String): Unit {
        if (!hasFatal) {
            hasFatal = true
            fatal = msg
            terrors.clear()
        }
    }

    // terror：对齐 (*decoder).terror——tag 为 seq/map 时不带值段，否则 ` \`v\``，
    // 值超 10 字节取前 7 字节加省略号。
    func terror(line: Int64, tag: String, raw: String, typeName: String): Unit {
        if (hasFatal) {
            return
        }
        var value = ""
        if (tag != SEQ_TAG && tag != MAP_TAG) {
            value = " `${clipBytes(raw)}`"
        }
        terrors.add("line ${line}: cannot unmarshal ${tag}${value} into ${typeName}")
    }

    func result(): Option<String> {
        if (hasFatal) {
            return Some(fatal)
        }
        if (terrors.size == 0) {
            return None
        }
        var joined = ""
        var i: Int64 = 0
        while (i < terrors.size) {
            if (i > 0) {
                joined += "\n  "
            }
            joined += (terrors.get(i)).getOrThrow()
            i += 1
        }
        return Some("yaml: unmarshal errors:\n  ${joined}")
    }

    func nodeKind(n: YPos): Int64 {
        if (n.isMap()) {
            return KIND_MAP
        }
        if (n.isSeq()) {
            return KIND_SEQ
        }
        return KIND_SCALAR
    }

    // check：d.unmarshal 的等价物。null 节点（含键后空值、~）在 d.prepare 里
    // 提前返回、d.null 对任何目标类型都不产生 terror，故直接放行。
    func check(n: YPos, t0: GoType, sp: Sn): Unit {
        if (hasFatal) {
            return
        }
        if (!n.isMap() && !n.isSeq() && n.tag == NULL_TAG) {
            return
        }
        var t = t0
        // d.prepare：指针解引用（orderedmap 是指针 + Unmarshaler，单独识别）
        var guard: Int64 = 0
        while (t.kind == GK_PTR && guard < 8) {
            t = t.elemOrSelf()
            guard += 1
        }
        if (t.kind == GK_ORDEREDMAP) {
            // OrderedMap.UnmarshalYAML：非 MappingNode 即 fatal，Kind 序号进文案
            if (n.isMap()) {
                return
            }
            let k = if (n.isSeq()) {
                KIND_SEQ
            } else {
                KIND_SCALAR
            }
            fail("pipeline must contain YAML mapping, has ${k}")
            return
        }
        if (n.isSeq()) {
            checkSeq(n, t, sp)
            return
        }
        if (n.isMap()) {
            checkMap(n, t, sp)
            return
        }
        checkScalar(n, t, sp)
    }

    func checkSeq(n: YPos, t: GoType, sp: Sn): Unit {
        if (t.kind == GK_IFACE) {
            return
        }
        if (t.kind == GK_SLICE) {
            var i: Int64 = 0
            while (i < n.items.size) {
                check((n.items.get(i)).getOrThrow(), t.elemOrSelf(), sp.kidOrSelf("*"))
                i += 1
            }
            return
        }
        terror(n.line, SEQ_TAG, "", typeNameOf(t))
    }

    func checkMap(n: YPos, t: GoType, sp: Sn): Unit {
        // uniqueKeys：同层键两两比对（Kind 与 Value 都相等才算重复）；
        // 命中即返回——该层所有值都不再解码（上游 d.mapping 的行为）。
        var dupped = false
        let pc = n.pairCount()
        var i: Int64 = 0
        while (i < pc) {
            let ni = n.keyNode(i)
            var j = i + 1
            while (j < pc) {
                let nj = n.keyNode(j)
                if (nodeKind(ni) == nodeKind(nj) && ni.raw == nj.raw) {
                    terrors.add("line ${nj.line}: mapping key ${GoQuote(nj.raw)} already defined at line ${ni.line}")
                    dupped = true
                }
                j += 1
            }
            i += 1
        }
        if (dupped) {
            return
        }
        if (t.kind == GK_IFACE) {
            return
        }
        if (t.kind == GK_STRUCT || t.kind == GK_TUNNEL) {
            checkMappingStruct(n, t, sp)
        } else if (t.kind == GK_MAP) {
            checkMappingMap(n, t, sp)
        } else if (t.kind == GK_ORDEREDMAP) {
            return
        } else {
            terror(n.line, MAP_TAG, "", typeNameOf(t))
        }
    }

    // checkMappingStruct：d.mappingStruct——键须先解进 string（非标量键报
    // `cannot unmarshal !!seq into string` 并跳过该对），字段名按 FieldsMap
    // 精确匹配（大小写敏感，取自 yaml 标签），未知键整棵子树不再解码。
    func checkMappingStruct(n: YPos, t: GoType, sp: Sn): Unit {
        let pc = n.pairCount()
        var i: Int64 = 0
        while (i < pc) {
            let kn = n.keyNode(i)
            let vn = n.valNode(i)
            i += 1
            if (kn.tag == MERGE_TAG) {
                continue
            }
            if (kn.isMap() || kn.isSeq()) {
                terror(kn.line, kn.tag, kn.raw, "string")
                continue
            }
            match (sp.kid(kn.raw)) {
                case Some(cn) =>
                    let ct = if (cn.goType == "") {
                        t.elemOrSelf()
                    } else {
                        parseGoType(cn.goType)
                    }
                    check(vn, ct, cn)
                case None =>
                    ()
            }
        }
    }

    func checkMappingMap(n: YPos, t: GoType, sp: Sn): Unit {
        let pc = n.pairCount()
        var i: Int64 = 0
        while (i < pc) {
            let kn = n.keyNode(i)
            let vn = n.valNode(i)
            i += 1
            if (kn.isMap() || kn.isSeq()) {
                terror(kn.line, kn.tag, kn.raw, "string")
                continue
            }
            check(vn, t.elemOrSelf(), sp.kidOrSelf("*"))
        }
    }

    func checkScalar(n: YPos, t: GoType, sp: Sn): Unit {
        if (t.kind == GK_IFACE || t.kind == GK_STR) {
            // GK_STR：d.scalar 的 String 分支 SetString(n.Value)——任何标量都收
            return
        }
        if (t.kind == GK_ENUM) {
            enumFatal(t.enumId, n.raw)
        } else if (t.kind == GK_PREFIX) {
            prefixFatal(n.raw)
        } else if (t.kind == GK_ADDR) {
            addrFatal(n.raw)
        } else if (t.kind == GK_TUNNEL) {
            tunnelFatal(n.raw)
        } else if (t.kind == GK_BOOL) {
            boolScalar(n, t)
        } else if (t.kind == GK_INT) {
            intScalar(n, t)
        } else if (t.kind == GK_UINT) {
            uintScalar(n, t)
        } else if (t.kind == GK_FLOAT) {
            floatScalar(n, t)
        } else {
            terror(n.line, n.tag, n.raw, typeNameOf(t))
        }
    }

    func info(n: YPos): ScalarInfo {
        if (n.quoted) {
            // indicatedString：tag 恒 !!str、落值恒字符串，不按内容猜隐式类型
            return ScalarInfo(tag: STR_TAG, kind: SK_STR)
        }
        if (n.tag == BINARY_TAG) {
            return ScalarInfo(tag: BINARY_TAG, kind: SK_STR)
        }
        return ScalarResolve(n.raw)
    }

    func boolScalar(n: YPos, t: GoType): Unit {
        let si = info(n)
        var ok = false
        if (si.kind == SK_BOOL) {
            ok = true
        } else if (si.kind == SK_STR) {
            ok = BoolWordOf(n.raw).isSome()
        }
        if (!ok) {
            terror(n.line, si.tag, n.raw, "bool")
        }
    }

    func intScalar(n: YPos, t: GoType): Unit {
        let si = info(n)
        var ok = false
        if (si.kind == SK_INT) {
            ok = true
        } else if (si.kind == SK_UINT) {
            ok = si.u64 <= UInt64(9223372036854775807)
        } else if (si.kind == SK_FLOAT) {
            ok = si.special == 0 && si.f64 <= 9223372036854775807.0
        }
        if (!ok) {
            terror(n.line, si.tag, n.raw, typeNameOf(t))
        }
    }

    func uintScalar(n: YPos, t: GoType): Unit {
        let si = info(n)
        var ok = false
        if (si.kind == SK_INT) {
            ok = si.i64 >= 0
        } else if (si.kind == SK_UINT) {
            ok = true
        } else if (si.kind == SK_FLOAT) {
            ok = si.special == 0 && si.f64 >= 0.0 && si.f64 <= 18446744073709551615.0
        }
        if (!ok) {
            terror(n.line, si.tag, n.raw, typeNameOf(t))
        }
    }

    func floatScalar(n: YPos, t: GoType): Unit {
        let si = info(n)
        var ok = si.kind == SK_INT || si.kind == SK_UINT || si.kind == SK_FLOAT
        if (!ok) {
            terror(n.line, si.tag, n.raw, typeNameOf(t))
        }
    }

    // ---- fatal 分支：TextUnmarshaler / Unmarshaler 的错误经 fail() 独占输出 ----

    func enumFatal(id: Int64, s: String): Unit {
        try {
            if (id == ENUM_TUNNEL_MODE) {
                let _ = constant.ParseTunnelMode(s)
            } else if (id == ENUM_LOG_LEVEL) {
                let _ = log.ParseLogLevel(s)
            } else if (id == ENUM_FIND_PROCESS) {
                let _ = process.ParseFindProcessMode(s)
            } else if (id == ENUM_DNS_MODE) {
                let _ = constant.ParseDNSMode(s)
            } else if (id == ENUM_FILTER_MODE) {
                let _ = constant.ParseFilterMode(s)
            } else if (id == ENUM_TUN_STACK) {
                let _ = constant.ParseTUNStack(s)
            }
        } catch (e: Exception) {
            fail(e.message)
        }
    }

    func addrFatal(s: String): Unit {
        // Addr.UnmarshalText：空文本按零值处理，不报错
        if (s == "") {
            return
        }
        try {
            let _ = netip.MustParseAddr(s)
        } catch (e: Exception) {
            fail("ParseAddr(${GoQuote(s)}): ${e.message}")
        }
    }

    func prefixFatal(s: String): Unit {
        if (s == "") {
            return
        }
        if (let Some(msg) <- prefixErr(s)) {
            fail(msg)
        }
    }

    // tunnelFatal：listener/config.Tunnel 的 obsolete UnmarshalYAML——标量恒按
    // 「network,addr,target[,proxy]」逗号串解析，非法即 fatal。
    func tunnelFatal(s: String): Unit {
        let parts = ArrayList<String>()
        for (p in s.split(",")) {
            parts.add(TrimSpace(p))
        }
        if (parts.size != 3 && parts.size != 4) {
            fail("invalid tunnel config ${s}")
            return
        }
        for (n2 in ((parts.get(0)).getOrThrow()).split("/")) {
            if (n2 != "tcp" && n2 != "udp") {
                fail("invalid tunnel network ${n2}")
                return
            }
        }
        let address = (parts.get(1)).getOrThrow()
        let target = (parts.get(2)).getOrThrow()
        for (a in [address, target]) {
            if (!splitHostPortOk(a)) {
                fail("invalid tunnel target or address ${a}")
                return
            }
        }
    }
}

// CheckRawConfigYaml：按上游 yaml.v3 解码语义走一遍位置树，返回上游口径的错误
// 文案（None 表示上游能干净解出）。root 取自 UnmarshalOrderedWithPos。
public func CheckRawConfigYaml(root: YPos): Option<String> {
    let c = Y160Check()
    c.check(root, configGoType, schemaTree)
    return c.result()
}

// prefixErr：复刻 Go netip.ParsePrefix 的错误文案（本端 netip 只回 Option，
// fatal 面需要原文）。格式 `netip.ParsePrefix("in"): <msg>`。
private func prefixErr(s: String): Option<String> {
    let bytes = s.toArray()
    var slash: Int64 = -1
    var i: Int64 = 0
    while (i < bytes.size) {
        if (bytes[i] == 47) {
            slash = i
        }
        i += 1
    }
    if (slash < 0) {
        return Some("netip.ParsePrefix(${GoQuote(s)}): no '/'")
    }
    let host = String.fromUtf8(bytes[0..slash])
    let bitsStr = String.fromUtf8(bytes[(slash + 1)..bytes.size])
    match (netip.ParseAddr(host)) {
        case Some(_) =>
            if (host.contains(":") && host.contains("%")) {
                return Some("netip.ParsePrefix(${GoQuote(s)}): IPv6 zones cannot be present in a prefix")
            }
            match (parseBitsStrict(bitsStr)) {
                case Some(bits) =>
                    let maxBits = if (host.contains(":")) {
                        128
                    } else {
                        32
                    }
                    if (bits > maxBits) {
                        return Some("netip.ParsePrefix(${GoQuote(s)}): prefix length out of range")
                    }
                    return None
                case None =>
                    return Some("netip.ParsePrefix(${GoQuote(s)}): bad bits after slash: ${GoQuote(bitsStr)}")
            }
        case None =>
            return Some("netip.ParsePrefix(${GoQuote(s)}): ${addrErr(host)}")
    }
}

// addrErr：ParseAddr 的失败文案（含 ParseAddr 前缀，供前缀错误内嵌复用）。
private func addrErr(s: String): String {
    try {
        let _ = netip.MustParseAddr(s)
        return "unable to parse IP"
    } catch (e: Exception) {
        return "ParseAddr(${GoQuote(s)}): ${e.message}"
    }
}

// parseBitsStrict：Go 侧要求「无前导零、无符号、纯数字」。
private func parseBitsStrict(s: String): Option<Int64> {
    if (s == "") {
        return None
    }
    let r = s.toRuneArray()
    if (r.size > 1 && (r[0] < r'1' || r[0] > r'9')) {
        return None
    }
    var v: Int64 = 0
    for (c in r) {
        if (c < r'0' || c > r'9') {
            return None
        }
        v = v * 10 + Int64(UInt32(c) - UInt32(r'0'))
        if (v > 1000000) {
            return Some(Int64(1000000))
        }
    }
    return Some(v)
}

// splitHostPortOk：对齐 net.SplitHostPort 的用途——上游只拿它判「host:port」格式。
private func splitHostPortOk(s: String): Bool {
    let colons = ArrayList<Int64>()
    let r = s.toRuneArray()
    var i: Int64 = 0
    while (i < r.size) {
        if (r[i] == r':') {
            colons.add(i)
        }
        i += 1
    }
    if (colons.size == 0) {
        return false
    }
    if (colons.size > 1) {
        // [v6]:port 形式：最后一个冒号后须有非空端口，且以 ']' 结尾
        let last = (colons.get(colons.size - 1)).getOrThrow()
        return s.startsWith("[") && s.endsWith("]") && last + 1 < r.size
    }
    let only = (colons.get(0)).getOrThrow()
    return only > 0 && only + 1 < r.size
}

// clipBytes：上游 terror 的值截断——len(value) > 10 时取前 7 个字节加省略号。
private func clipBytes(s: String): String {
    let b = s.toArray()
    if (b.size <= 10) {
        return s
    }
    var n: Int64 = 7
    while (n > 0 && n < b.size) {
        let hi = UInt32(b[n])
        if (hi >= 128 && hi < 192) {
            n -= 1
        } else {
            break
        }
    }
    return String.fromUtf8(b[0..n]) + "..."
}


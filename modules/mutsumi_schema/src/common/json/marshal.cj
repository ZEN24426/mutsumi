package mutsumi_schema.common.json

// Marshal：对齐 Go encoding/json 的序列化语义。
// - 类字段用 @Tag("name,omitempty") 标注（与 structure 解码共用同一注解）
// - 浮点输出 Go 最短往返表示（'f' / 'e' 规则同 Go json：abs<1e-6 或 >=1e21 用指数）
// - 默认 HTML 转义（<、>、& → \u003c 等），MarshalNoEscapeHTML 关闭
// - MarshalJSON(): String 协议：类可实现该方法自定义输出（对应 Go json.Marshaler）
// - HashMap key 排序输出（对齐 Go json.Marshal 的 map 行为）

import std.collection.ArrayList
import std.core.Collection
import std.collection.HashMap
import std.collection.HashSet
import std.convert.*
import std.reflect.{TypeInfo, ClassTypeInfo}
import std.sort.sort

import std.core.StringBuilder

public func Marshal(v: Any): String {
    let sb = StringBuilder()
    marshalValue(v, sb, true)
    return sb.toString()
}

public func MarshalNoEscapeHTML(v: Any): String {
    let sb = StringBuilder()
    marshalValue(v, sb, false)
    return sb.toString()
}

// ===== 动态值序列化（Parse 产出的动态树 + 任意类实例） =====

func marshalValue(v: Any, sb: StringBuilder, esc: Bool): Unit {
    // 单一 checked-cast（旧写法 is + as 每值查两次）+ 按实际负载频次排序：
    // 这些 API 响应里 String / Int64 / Bool / map / list 占绝大多数，原先 String 排在第 13 位。
    if (let Some(x) <- (v as String)) {
        encodeString(sb, x, esc)
        return
    }
    if (let Some(x) <- (v as Int64)) {
        sb.append("${x}")
        return
    }
    if (let Some(x) <- (v as Bool)) {
        sb.append(if (x) {
            "true"
        } else {
            "false"
        })
        return
    }
    if (let Some(m) <- (v as HashMap<String, Any>)) {
        sb.append("{")
        if (m.size > 0) {
            marshalPairs(sortedAnyPairs(m), sb, esc)
        }
        sb.append("}")
        return
    }
    if (let Some(arr) <- (v as ArrayList<Any>)) {
        sb.append("[")
        var i: Int64 = 0
        while (i < arr.size) {
            if (i > 0) {
                sb.append(",")
            }
            marshalValue((arr.get(i)).getOrThrow(), sb, esc)
            i += 1
        }
        sb.append("]")
        return
    }
    if (let Some(x) <- (v as RawJson)) {
        sb.append(x.raw)
        return
    }
    if (v is JsonNull) {
        sb.append("null")
        return
    }
    if (let Some(x) <- (v as Float64)) {
        sb.append(formatFloatJSON(x))
        return
    }
    if (let Some(x) <- (v as Int32)) {
        sb.append("${x}")
        return
    }
    if (let Some(x) <- (v as Int16)) {
        sb.append("${x}")
        return
    }
    if (let Some(x) <- (v as Int8)) {
        sb.append("${x}")
        return
    }
    if (let Some(x) <- (v as UInt64)) {
        sb.append("${x}")
        return
    }
    if (let Some(x) <- (v as UInt32)) {
        sb.append("${x}")
        return
    }
    if (let Some(x) <- (v as UInt16)) {
        sb.append("${x}")
        return
    }
    if (let Some(x) <- (v as UInt8)) {
        sb.append("${x}")
        return
    }
    if (let Some(x) <- (v as Float32)) {
        sb.append(formatFloatJSON32(x))
        return
    }
    // 具体元素类型集合快路：泛型实参不同则 is 不命中上面的 canonical 分支，
    // 若直接落到下方 marshalTyped 要付 ~13us/次的反射建表/取值开销（GET /configs 实测占 marshal 7 成）。
    if (v is ArrayList<String>) {
        marshalRawList((v as ArrayList<String>).getOrThrow(), sb, esc)
        return
    }
    if (v is ArrayList<Int64>) {
        let arr = (v as ArrayList<Int64>).getOrThrow()
        marshalNumList(arr.size, { x => "${arr[x]}" }, sb)
        return
    }
    if (v is ArrayList<UInt32>) {
        let arr = (v as ArrayList<UInt32>).getOrThrow()
        marshalNumList(arr.size, { x => "${arr[x]}" }, sb)
        return
    }
    if (v is ArrayList<UInt64>) {
        let arr = (v as ArrayList<UInt64>).getOrThrow()
        marshalNumList(arr.size, { x => "${arr[x]}" }, sb)
        return
    }
    if (v is ArrayList<Int32>) {
        let arr = (v as ArrayList<Int32>).getOrThrow()
        marshalNumList(arr.size, { x => "${arr[x]}" }, sb)
        return
    }
    if (v is ArrayList<Bool>) {
        marshalBoolList((v as ArrayList<Bool>).getOrThrow(), sb)
        return
    }
    if (v is HashMap<String, String>) {
        marshalRawMap((v as HashMap<String, String>).getOrThrow(), sb, esc)
        return
    }
    if (v is HashMap<String, RawJson>) {
        marshalRawMap((v as HashMap<String, RawJson>).getOrThrow(), sb, esc)
        return
    }
    if (v is HashSet<String>) {
        marshalRawSet((v as HashSet<String>).getOrThrow(), sb, esc)
        return
    }
    // typed 集合兜底：is 检查对泛型实参严格（ArrayList<String> is ArrayList<Any> == false），
    // 未命中上方 canonical 分支的 typed 列表/映射按运行时类型走 marshalTyped 通用集合路径
    // （对齐 Go json.Marshal([]string{...}) 语义，此前会误落类反射分支输出 "{}"）
    let ti = TypeInfo.of(v)
    let qnDyn = ti.qualifiedName
    if (qnDyn.startsWith("std.collection.ArrayList<") || qnDyn.startsWith("std.collection.HashSet<") ||
            qnDyn.startsWith("std.collection.HashMap<")) {
        marshalTyped(v, ti, sb, esc)
        return
    }
    // 类实例：MarshalJSON 协议优先，否则反射序列化
    let ctiOpt = ti as ClassTypeInfo
    if (ctiOpt.isSome()) {
        let cti = ctiOpt.getOrThrow()
        if (cti.getInstanceFunctions("MarshalJSON").size > 0) {
            let fn = cti.getInstanceFunction("MarshalJSON", Array<TypeInfo>())
            sb.append((fn.apply(v, Array<Any>()) as String).getOrThrow())
            return
        }
        sb.append("{")
        marshalClassFields(cti, v, sb, esc, firstIn: true)
        sb.append("}")
        return
    }
    throw IllegalArgumentException("json: unsupported type: ${ti.qualifiedName}")
}

// ===== 具体类型集合快路（输出与 marshalTyped 反射路径逐字节一致） =====

func marshalRawList(arr: ArrayList<String>, sb: StringBuilder, esc: Bool): Unit {
    sb.append("[")
    var i: Int64 = 0
    while (i < arr.size) {
        if (i > 0) {
            sb.append(",")
        }
        encodeString(sb, arr[i], esc)
        i += 1
    }
    sb.append("]")
}

func marshalRawSet(set: HashSet<String>, sb: StringBuilder, esc: Bool): Unit {
    sb.append("[")
    var first = true
    for (s in set) {
        if (!first) {
            sb.append(",")
        }
        first = false
        encodeString(sb, s, esc)
    }
    sb.append("]")
}

func marshalNumList(size: Int64, at: (Int64) -> String, sb: StringBuilder): Unit {
    sb.append("[")
    var i: Int64 = 0
    while (i < size) {
        if (i > 0) {
            sb.append(",")
        }
        sb.append(at(i))
        i += 1
    }
    sb.append("]")
}

func marshalBoolList(arr: ArrayList<Bool>, sb: StringBuilder): Unit {
    sb.append("[")
    var i: Int64 = 0
    while (i < arr.size) {
        if (i > 0) {
            sb.append(",")
        }
        sb.append(if (arr[i]) {
            "true"
        } else {
            "false"
        })
        i += 1
    }
    sb.append("]")
}

func marshalRawMap<V>(m: HashMap<String, V>, sb: StringBuilder, esc: Bool): Unit {
    sb.append("{")
    if (m.size > 0) {
        marshalPairs(sortedAnyPairs(m), sb, esc)
    }
    sb.append("}")
}

// jsonPairLess：按键升序（对齐 Go map 序列化排序）。
func jsonPairLess(a: (String, Any), b: (String, Any)): Ordering {
    let (ak, _) = a
    let (bk, _) = b
    if (ak < bk) {
        return Ordering.LT
    }
    if (ak > bk) {
        return Ordering.GT
    }
    return Ordering.EQ
}

// sortedAnyPairs：单次遍历取 (key, value) 后排序。
// 旧写法 m.keys() 填数组 + 每键 m.get() 二次哈希，实测 37 键 24.8us；此路 17.8us。
func sortedAnyPairs<V>(m: HashMap<String, V>): Array<(String, Any)> {
    let items = ArrayList<(String, Any)>()
    for ((k, val) in m) {
        items.add((k, val))
    }
    let arr = items.toArray()
    sort(arr, by: jsonPairLess)
    return arr
}

func marshalPairs(items: Array<(String, Any)>, sb: StringBuilder, esc: Bool): Unit {
    var i: Int64 = 0
    while (i < items.size) {
        if (i > 0) {
            sb.append(",")
        }
        let (k, val) = items[i]
        encodeString(sb, k, esc)
        sb.append(":")
        marshalValue(val, sb, esc)
        i += 1
    }
}

// ===== 类字段序列化（@Tag 注解驱动） =====

func marshalClassFields(cti: ClassTypeInfo, inst: Any, sb: StringBuilder, esc: Bool, firstIn!: Bool): Bool {
    var first = firstIn
    for (vi in cti.instanceVariables) {
        var tagValue = ""
        match (vi.findAnnotation<Tag>()) {
            case Some(t) =>
                tagValue = t.value
            case None =>
                ()
        }
        if (tagValue == "-") {
            continue
        }
        let parts = if (tagValue == "") {
            Array<String>(1, repeat: "")
        } else {
            tagValue.split(",")
        }
        var squash = false
        var pi: Int64 = 1
        while (pi < parts.size) {
            if (parts[pi] == "squash") {
                squash = true
            }
            pi += 1
        }
        if (squash) {
            let subCtiOpt = vi.typeInfo as ClassTypeInfo
            let subInst = vi.getValue(inst)
            first = marshalClassFields(subCtiOpt.getOrThrow(), subInst, sb, esc, firstIn: first)
            continue
        }
        var omitempty = false
        var pj: Int64 = 1
        while (pj < parts.size) {
            if (parts[pj] == "omitempty") {
                omitempty = true
            }
            pj += 1
        }
        let name = if (parts[0] == "") {
            vi.name
        } else {
            parts[0]
        }
        let val = vi.getValue(inst)
        if (omitempty && isEmptyValue(val, vi.typeInfo)) {
            continue
        }
        if (!first) {
            sb.append(",")
        }
        first = false
        encodeString(sb, name, esc)
        sb.append(":")
        marshalTyped(val, vi.typeInfo, sb, esc)
    }
    return first
}

// ===== 按声明类型序列化（反射字段值） =====

// 反射遍历 Collection<E> 的通用手段：
// 迭代器实现类（ArrayListIterator/MapIterator 等）非 public，hasNext 反射不可达，
// next() 返回 Option<E> 装在 Any 中无法通用解包（as Option<具体类型> 需编译期类型）。
// 因此统一经 ArrayList<E>(elements: Collection<E>) 构造器转换（ArrayList/HashSet/HashMapKeys
// 均实现 Collection），再以 size prop + [](Int64) 反射逐元素取裸值。
func jsonCollectionToArrayList(v: Any, elemQn: String): Any {
    let alCti = if (elemQn == "String") {
        (TypeInfo.of<ArrayList<String>>() as ClassTypeInfo).getOrThrow()
    } else {
        (jsonTypeInfoByName("std.collection.ArrayList<${elemQn}>") as ClassTypeInfo).getOrThrow()
    }
    let colTi = if (elemQn == "String") {
        TypeInfo.of<Collection<String>>()
    } else {
        jsonTypeInfoByName("std.core.Collection<${elemQn}>")
    }
    let ctor = alCti.getConstructor([colTi])
    return ctor.apply([v])
}

func marshalTyped(v: Any, ti: TypeInfo, sb: StringBuilder, esc: Bool): Unit {
    let qn = ti.qualifiedName
    if (qn == "Bool") {
        sb.append(if ((v as Bool).getOrThrow()) {
            "true"
        } else {
            "false"
        })
        return
    }
    if (qn == "Int64") {
        sb.append("${(v as Int64).getOrThrow()}")
        return
    }
    if (qn == "Int32") {
        sb.append("${(v as Int32).getOrThrow()}")
        return
    }
    if (qn == "Int16") {
        sb.append("${(v as Int16).getOrThrow()}")
        return
    }
    if (qn == "Int8") {
        sb.append("${(v as Int8).getOrThrow()}")
        return
    }
    if (qn == "UInt64") {
        sb.append("${(v as UInt64).getOrThrow()}")
        return
    }
    if (qn == "UInt32") {
        sb.append("${(v as UInt32).getOrThrow()}")
        return
    }
    if (qn == "UInt16") {
        sb.append("${(v as UInt16).getOrThrow()}")
        return
    }
    if (qn == "UInt8") {
        sb.append("${(v as UInt8).getOrThrow()}")
        return
    }
    if (qn == "Float64") {
        sb.append(formatFloatJSON((v as Float64).getOrThrow()))
        return
    }
    if (qn == "Float32") {
        sb.append(formatFloatJSON32((v as Float32).getOrThrow()))
        return
    }
    if (qn == "String") {
        encodeString(sb, (v as String).getOrThrow(), esc)
        return
    }
    if (qn == "Any" || qn == "std.core.Any") {
        marshalValue(v, sb, esc)
        return
    }
    if (qn == "mutsumi_schema.common.json.JsonNull") {
        sb.append("null")
        return
    }
    if (qn == "mutsumi_schema.common.json.RawJson") {
        sb.append((v as RawJson).getOrThrow().raw)
        return
    }
    if (qn.startsWith("std.collection.ArrayList<") || qn.startsWith("std.collection.HashSet<")) {
        let elemQn = trimJsonSpaces(jsonInnerOf(qn))
        // 反射限制：迭代器实例（非 public 类）上 hasNext/next 需解包 Option<E> 且无法通用解包；
        // HashSet 经 ArrayList<E>(Collection<E>) 构造器转换，ArrayList 直接走 size prop + []。
        let al = if (qn.startsWith("std.collection.ArrayList<")) {
            v
        } else {
            jsonCollectionToArrayList(v, elemQn)
        }
        let alCti = ClassTypeInfo.of(al)
        let size = (alCti.getInstanceProperty("size").getValue(al) as Int64).getOrThrow()
        let idxFn = alCti.getInstanceFunction("[]", [TypeInfo.of<Int64>()])
        let elemTi = idxFn.returnType
        sb.append("[")
        var i: Int64 = 0
        while (i < size) {
            if (i > 0) {
                sb.append(",")
            }
            marshalTyped(idxFn.apply(al, [i]), elemTi, sb, esc)
            i += 1
        }
        sb.append("]")
        return
    }
    if (qn.startsWith("std.collection.HashMap<")) {
        let inner = trimJsonSpaces(jsonInnerOf(qn))
        let (kq, _) = jsonSplitMapInner(inner)
        let keyQn = trimJsonSpaces(kq)
        if (keyQn != "String") {
            throw IllegalArgumentException("json: map key must be String, got ${keyQn}")
        }
        let cti = ClassTypeInfo.of(v)
        let valTi = cti.getInstanceFunction("[]", [TypeInfo.of<String>()]).returnType
        let keysFn = cti.getInstanceFunction("keys", Array<TypeInfo>())
        let keysView = keysFn.apply(v, Array<Any>())
        // HashMapKeys <: Collection<String>，同样经构造器转 ArrayList 后 size+[] 取键
        let keysAl = jsonCollectionToArrayList(keysView, "String")
        let kaCti = ClassTypeInfo.of(keysAl)
        let kSize = (kaCti.getInstanceProperty("size").getValue(keysAl) as Int64).getOrThrow()
        let kIdx = kaCti.getInstanceFunction("[]", [TypeInfo.of<Int64>()])
        let keysList = ArrayList<String>()
        var j: Int64 = 0
        while (j < kSize) {
            keysList.add((kIdx.apply(keysAl, [j]) as String).getOrThrow())
            j += 1
        }
        let keys = keysList.toArray()
        sort(keys)
        let getFn = cti.getInstanceFunction("[]", [TypeInfo.of<String>()])
        sb.append("{")
        var i: Int64 = 0
        while (i < keys.size) {
            if (i > 0) {
                sb.append(",")
            }
            encodeString(sb, keys[i], esc)
            sb.append(":")
            marshalTyped(getFn.apply(v, [keys[i]]), valTi, sb, esc)
            i += 1
        }
        sb.append("}")
        return
    }
    if (qn.startsWith("mutsumi_schema.common.structure.OptVal<")) {
        let cti = ClassTypeInfo.of(v)
        let isSetFn = cti.getInstanceFunction("isSet", Array<TypeInfo>())
        if (!((isSetFn.apply(v, Array<Any>()) as Bool).getOrThrow())) {
            sb.append("null")
            return
        }
        let getFn = cti.getInstanceFunction("get", Array<TypeInfo>())
        let innerTi = getFn.returnType
        let inner = getFn.apply(v, Array<Any>())
        marshalTyped(inner, innerTi, sb, esc)
        return
    }
    let ctiOpt = ti as ClassTypeInfo
    if (ctiOpt.isSome()) {
        // MarshalJSON 协议
        let cti = ctiOpt.getOrThrow()
        let fns = cti.getInstanceFunctions("MarshalJSON")
        if (fns.size > 0) {
            let fn = cti.getInstanceFunction("MarshalJSON", Array<TypeInfo>())
            sb.append((fn.apply(v, Array<Any>()) as String).getOrThrow())
            return
        }
        sb.append("{")
        marshalClassFields(cti, v, sb, esc, firstIn: true)
        sb.append("}")
        return
    }
    throw IllegalArgumentException("json: unsupported type: ${qn}")
}

// ===== omitempty 空值判定 =====

func isEmptyValue(v: Any, ti: TypeInfo): Bool {
    let qn = ti.qualifiedName
    if (qn == "String") {
        return (v as String).getOrThrow() == ""
    }
    if (qn == "Bool") {
        return !((v as Bool).getOrThrow())
    }
    if (qn == "Int64") {
        return (v as Int64).getOrThrow() == 0
    }
    if (qn == "Int32") {
        return (v as Int32).getOrThrow() == Int32(0)
    }
    if (qn == "Int16") {
        return (v as Int16).getOrThrow() == Int16(0)
    }
    if (qn == "Int8") {
        return (v as Int8).getOrThrow() == Int8(0)
    }
    if (qn == "UInt64") {
        return (v as UInt64).getOrThrow() == UInt64(0)
    }
    if (qn == "UInt32") {
        return (v as UInt32).getOrThrow() == UInt32(0)
    }
    if (qn == "UInt16") {
        return (v as UInt16).getOrThrow() == UInt16(0)
    }
    if (qn == "UInt8") {
        return (v as UInt8).getOrThrow() == UInt8(0)
    }
    if (qn == "Float64") {
        return (v as Float64).getOrThrow() == 0.0
    }
    if (qn == "Float32") {
        return (v as Float32).getOrThrow() == Float32(0.0)
    }
    if (qn == "mutsumi_schema.common.json.JsonNull") {
        return true
    }
    if (qn.startsWith("std.collection.ArrayList<") || qn.startsWith("std.collection.HashSet<") ||
            qn.startsWith("std.collection.HashMap<")) {
        let cti = ClassTypeInfo.of(v)
        let sizeProp = cti.getInstanceProperty("size")
        return ((sizeProp.getValue(v)) as Int64).getOrThrow() == 0
    }
    if (qn.startsWith("mutsumi_schema.common.structure.OptVal<")) {
        let cti = ClassTypeInfo.of(v)
        let isSetFn = cti.getInstanceFunction("isSet", Array<TypeInfo>())
        return !((isSetFn.apply(v, Array<Any>()) as Bool).getOrThrow())
    }
    return false
}

// ===== 字符串转义（对齐 Go encoding/json） =====

func encodeString(sb: StringBuilder, s: String, esc: Bool): Unit {
    // 快路：可见 ASCII 且无需转义时整串直写（避免 toRuneArray 分配 + 逐 rune 分派）。
    var clean = true
    for (c in s) {
        let u = UInt32(c)
        // 0x22 "  0x5C \  0x3C <  0x3E >  0x26 &
        if (u < 0x20 || u > 0x7E || u == 0x22 || u == 0x5C ||
                (esc && (u == 0x3C || u == 0x3E || u == 0x26))) {
            clean = false
            break
        }
    }
    if (clean) {
        sb.append("\"")
        sb.append(s)
        sb.append("\"")
        return
    }
    sb.append("\"")
    let r = s.toRuneArray()
    var i: Int64 = 0
    while (i < r.size) {
        let c = r[i]
        let u = UInt32(c)
        if (c == r'"') {
            sb.append("\\\"")
        } else if (c == r'\\') {
            sb.append("\\\\")
        } else if (c == r'\n') {
            sb.append("\\n")
        } else if (c == r'\r') {
            sb.append("\\r")
        } else if (c == r'\t') {
            sb.append("\\t")
        } else if (u < 0x20) {
            sb.append("\\u")
            sb.append(jsonHex4(u))
        } else if (esc && (c == r'<' || c == r'>' || c == r'&')) {
            sb.append("\\u")
            sb.append(jsonHex4(u))
        } else if (u == 0x2028 || u == 0x2029) {
            sb.append("\\u")
            sb.append(jsonHex4(u))
        } else {
            sb.append(c)
        }
        i += 1
    }
    sb.append("\"")
}

func jsonHex4(u: UInt32): String {
    let digits = "0123456789abcdef".toRuneArray()
    var out = ""
    var v = u
    var i: Int64 = 0
    while (i < 4) {
        out = String(digits[(Int64(v % UInt32(16)))]) + out
        v = v / UInt32(16)
        i += 1
    }
    return out
}

// ===== 浮点格式化：Go json 最短往返表示 =====

func formatFloatJSON(v: Float64): String {
    if (v != v) {
        throw IllegalArgumentException("json: unsupported value: NaN")
    }
    let maxF64 = 1.7976931348623157e308
    if (v > maxF64 || v < -maxF64) {
        throw IllegalArgumentException("json: unsupported value: +Inf")
    }
    if (v == 0.0) {
        if (1.0 / v < 0.0) {
            return "-0"
        }
        return "0"
    }
    var g = v.format(".17g")
    var p: Int64 = 1
    while (p <= 16) {
        let cand = v.format(".${p}g")
        if (Float64.parse(cand) == v) {
            g = cand
            break
        }
        p += 1
    }
    return reformatGoJSON(g, v)
}

func formatFloatJSON32(v: Float32): String {
    if (v != v) {
        throw IllegalArgumentException("json: unsupported value: NaN")
    }
    let maxF32 = Float32(3.4028234663852886e38)
    if (v > maxF32 || v < -maxF32) {
        throw IllegalArgumentException("json: unsupported value: +Inf")
    }
    if (v == Float32(0.0)) {
        if (Float32(1.0) / v < Float32(0.0)) {
            return "-0"
        }
        return "0"
    }
    var g = v.format(".9g")
    var p: Int64 = 1
    while (p <= 8) {
        let cand = v.format(".${p}g")
        if (Float32.parse(cand) == v) {
            g = cand
            break
        }
        p += 1
    }
    return reformatGoJSON(g, Float64(v))
}

// 把 C 风格 %g 输出重排为 Go json 格式（'f'：1e-6 <= abs < 1e21；否则 'e'）
func reformatGoJSON(g: String, v: Float64): String {
    let r = g.toRuneArray()
    var i: Int64 = 0
    var neg = false
    if (i < r.size && r[i] == r'-') {
        neg = true
        i += 1
    }
    var digits = ""
    var intLen: Int64 = 0
    var exp10: Int64 = 0
    while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
        digits = digits + String(r[i])
        intLen += 1
        i += 1
    }
    if (i < r.size && r[i] == r'.') {
        i += 1
        while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
            digits = digits + String(r[i])
            i += 1
        }
    }
    if (i < r.size && (r[i] == r'e' || r[i] == r'E')) {
        i += 1
        var eneg = false
        if (i < r.size && (r[i] == r'+' || r[i] == r'-')) {
            if (r[i] == r'-') {
                eneg = true
            }
            i += 1
        }
        var e: Int64 = 0
        while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
            e = e * 10 + Int64(UInt32(r[i]) - UInt32(r'0'))
            i += 1
        }
        exp10 = if (eneg) {
            -e
        } else {
            e
        }
    }
    let e = intLen - 1 + exp10
    let abs = if (neg) {
        -v
    } else {
        v
    }
    var out = ""
    if (neg) {
        out = "-"
    }
    let db = digits.toArray()
    if (abs >= 1e-6 && abs < 1e21) {
        if (e >= 0) {
            let intDigits = e + 1
            if (db.size >= intDigits) {
                out = out + String.fromUtf8(db[0..intDigits])
                if (db.size > intDigits) {
                    out = out + "." + String.fromUtf8(db[intDigits..db.size])
                }
            } else {
                out = out + digits
                var z: Int64 = db.size
                while (z < intDigits) {
                    out = out + "0"
                    z += 1
                }
            }
        } else {
            out = out + "0."
            var z: Int64 = 0
            while (z < -e - 1) {
                out = out + "0"
                z += 1
            }
            out = out + digits
        }
    } else {
        out = out + String.fromUtf8(db[0..1])
        if (db.size > 1) {
            out = out + "." + String.fromUtf8(db[1..db.size])
        }
        if (e >= 0) {
            out = out + "e+${e}"
        } else {
            out = out + "e${e}"
        }
    }
    return out
}

// ===== 小工具（structure.cj 私有版本的 json 侧副本，避免包循环依赖） =====

func jsonTypeInfoByName(n: String): TypeInfo {
    if (n == "Bool") {
        return TypeInfo.of<Bool>()
    }
    if (n == "Int64") {
        return TypeInfo.of<Int64>()
    }
    if (n == "Int32") {
        return TypeInfo.of<Int32>()
    }
    if (n == "Int16") {
        return TypeInfo.of<Int16>()
    }
    if (n == "Int8") {
        return TypeInfo.of<Int8>()
    }
    if (n == "UInt64") {
        return TypeInfo.of<UInt64>()
    }
    if (n == "UInt32") {
        return TypeInfo.of<UInt32>()
    }
    if (n == "UInt16") {
        return TypeInfo.of<UInt16>()
    }
    if (n == "UInt8") {
        return TypeInfo.of<UInt8>()
    }
    if (n == "Float64") {
        return TypeInfo.of<Float64>()
    }
    if (n == "Float32") {
        return TypeInfo.of<Float32>()
    }
    if (n == "Rune") {
        return TypeInfo.of<Rune>()
    }
    if (n == "String") {
        return TypeInfo.of<String>()
    }
    return TypeInfo.get(n)
}

func jsonInnerOf(qn: String): String {
    let posOpt = qn.indexOf("<")
    if (posOpt.isNone()) {
        return ""
    }
    let start = posOpt.getOrThrow() + 1
    let b = qn.toArray()
    if (start >= b.size) {
        return ""
    }
    return String.fromUtf8(b[start..(b.size - 1)])
}

func jsonSplitMapInner(inner: String): (String, String) {
    let r = inner.toRuneArray()
    var depth: Int64 = 0
    var i: Int64 = 0
    var cut: Int64 = -1
    while (i < r.size) {
        if (r[i] == r'<') {
            depth += 1
        } else if (r[i] == r'>') {
            depth -= 1
        } else if (r[i] == r',' && depth == 0) {
            cut = i
            break
        }
        i += 1
    }
    if (cut < 0) {
        return ("", "")
    }
    let b = inner.toArray()
    return (String.fromUtf8(b[0..cut]), String.fromUtf8(b[(cut + 1)..b.size]))
}

func trimJsonSpaces(s: String): String {
    let r = s.toRuneArray()
    var a: Int64 = 0
    var z: Int64 = r.size
    while (a < z && r[a] == r' ') {
        a += 1
    }
    while (z > a && r[z - 1] == r' ') {
        z -= 1
    }
    if (a == 0 && z == r.size) {
        return s
    }
    let b = s.toArray()
    return String.fromUtf8(b[a..z])
}

// ===== 流式映射写出（控制面热路径） =====

// EncodeKey：按 Marshal 写 map 键的方式转义输出（含引号，默认 HTML 转义）。
// 手写 "{"k":v}" 的拼装必须走这里，否则 < > & 的键会与 Marshal 输出不一致。
public func EncodeKey(sb: StringBuilder, k: String): Unit {
    encodeString(sb, k, true)
}

func keyAsc(a: String, b: String): Ordering {
    if (a < b) {
        return Ordering.LT
    }
    if (a > b) {
        return Ordering.GT
    }
    return Ordering.EQ
}

// SortKeysAsc：给出与 map 序列化一致的键次序（同 jsonPairLess 的比较口径）。
public func SortKeysAsc(keys: Array<String>): Unit {
    sort(keys, by: keyAsc)
}

// JsonMapping：渲染「内层先写一批键、外层再补一批同名以覆盖」的对象（/proxies 一类）。
// 写出复用 marshalValue + sortedAnyPairs + encodeString，因此与
// json.Marshal(HashMap<String, Any>) 逐字节一致；省掉的是内层「序列化成文本 →
// 再 Parse 回来」这一趟（每个代理一次全文档解析）。
public class JsonMapping {
    let fields = HashMap<String, Any>()

    public init() {
    }

    // Put：写入或覆盖一个键（后者胜，与 HashMap.add 同语义）。
    public func Put(key: String, v: Any): Unit {
        fields.add(key, v)
    }

    // PutAll：并入一棵已解析的动态树（非 Base 适配器的兜底路径用）。
    public func PutAll(src: HashMap<String, Any>): Unit {
        for ((k, v) in src) {
            fields.add(k, v)
        }
    }

    // WriteTo：把对象（含花括号）追加进 sb。
    public func WriteTo(sb: StringBuilder): Unit {
        marshalValue(fields, sb, true)
    }

    public func Bytes(): Array<Byte> {
        let sb = StringBuilder()
        WriteTo(sb)
        return sb.toString().toArray()
    }
}

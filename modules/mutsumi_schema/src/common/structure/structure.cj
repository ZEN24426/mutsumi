package mutsumi_schema.common.structure

import std.collection.{ArrayList, HashMap}
import std.reflect.{TypeInfo, ClassTypeInfo, InstanceVariableInfo}
import std.sync.Mutex
import mutsumi_schema.common.json.{JsonNull, ParseFloatText, Tag, Parse}
import mutsumi_base.common.orderedmap.OrderedMap
import mutsumi_base.common.utils.{IsAnyMap, AnyMapPairs, ToLower}
import mutsumi_schema.common.yaml.BoolWordOf

public class StringReplacer {
    private let fromStr: String
    private let toStr: String
    private let hasPair: Bool

    public init() {
        fromStr = ""
        toStr = ""
        hasPair = false
    }

    public init(from!: String, to!: String) {
        fromStr = from
        toStr = to
        hasPair = true
    }

    public func replace(input: String): String {
        if (!hasPair) {
            return input
        }
        return input.replace(fromStr, toStr)
    }
}

public let DefaultKeyReplacer: StringReplacer = StringReplacer(from: "_", to: "-")

public class OptVal<T> {
    private let box: ArrayList<T> = ArrayList<T>()

    public init() {
    }

    public func set(v: T): Unit {
        box.clear()
        box.add(v)
    }

    public func isSet(): Bool {
        return box.size > 0
    }

    public func get(): T {
        if (box.size == 0) {
            throw IllegalStateException("OptVal is not set")
        }
        return (box.get(0)).getOrThrow()
    }

    public func valueOr(d: T): T {
        if (box.size > 0) {
            return (box.get(0)).getOrThrow()
        }
        return d
    }
}

public class Option {
    public let TagName: String
    public let WeaklyTypedInput: Bool
    public let KeyReplacer: StringReplacer
    // JSONMode：启用 Go encoding/json 语义——
    // 缺失字段不报错（保持零值）、Int64/Float64 数字互转（整数校验）
    public let JSONMode: Bool
    // GoYamlMode：启用 go.yaml.in/yaml/v3 d.scalar 的标量互收口径——
    // String 目标收任何标量（SetString(n.Value)），Bool 目标另认 y/yes/on/n/no/off
    // 这组 YAML 1.1 词。仅在 yaml 解码路径开启，JSON 路径保持严格。
    public let GoYamlMode: Bool

    public init(TagName!: String = "structure", WeaklyTypedInput!: Bool = false,
            KeyReplacer!: StringReplacer = StringReplacer(), JSONMode!: Bool = false,
            GoYamlMode!: Bool = false) {
        this.TagName = TagName
        this.WeaklyTypedInput = WeaklyTypedInput
        this.KeyReplacer = KeyReplacer
        this.JSONMode = JSONMode
        this.GoYamlMode = GoYamlMode
    }
}

public func NewDecoder(option: Option): Decoder {
    return Decoder(option)
}

// 文本解码器注册表：枚举与 struct 类型（Cangjie 无法实现变异式 UnmarshalText 实例方法）
// 经此注册 文本→值 解析器，由 Decoder 在目标类型匹配注册名时调用。
// 对齐 Go encoding.TextUnmarshaler 的解码路径（上游 yaml 库对实现该接口的类型走文本解码）。
// 注册键：类型全限定名（亦接受简单名兜底）。注册动作通常在 config 包初始化时完成。
private let textDecoderRegistry: HashMap<String, (String) -> Any> = HashMap<String, (String) -> Any>()

public func RegisterTextDecoder(typeQName: String, fn: (String) -> Any): Unit {
    textDecoderRegistry.add(typeQName, fn)
}

// Unmarshal：对齐 Go json.Unmarshal 的类型化解码。
// 解析 JSON 文本并解码到 T（类、ArrayList<E>、HashMap、基础类型均可）。
// 语义：缺失字段保持零值不报错；数字类型间按 Go json 规则转换；字段名精确→KeyReplacer→忽略大小写匹配。
// 注意：因 Cangjie 禁止包循环依赖而置于 structure 包（json 包被本包依赖）。
public func Unmarshal<T>(text: String): T {
    let v = Parse(text)
    let dec = NewDecoder(Option(JSONMode: true))
    let ti = TypeInfo.of<T>()
    let r = dec.DecodeValue(v, ti)
    return (r as T).getOrThrow()
}

// UnmarshalInto：解码到已存在的类实例（对象顶层 JSON）。
public func UnmarshalInto(text: String, dst: Any): Unit {
    let v = Parse(text)
    if (!(v is HashMap<String, Any>)) {
        throw IllegalArgumentException("UnmarshalInto: top-level JSON must be an object")
    }
    let dec = NewDecoder(Option(JSONMode: true))
    dec.Decode((v as HashMap<String, Any>).getOrThrow(), dst)
}

class SkipValue {
    init() {
    }
}



// 字段计划：collectFields 的产物中与实例无关的部分（tag 解析、squash 展平、omitempty）。
// 每个结构体类型只求一次；解码时按 chain 从根实例走到 owner，语义与逐次反射收集一致。
class PlanEntry {
    let vi: InstanceVariableInfo
    let chain: Array<InstanceVariableInfo>
    let fieldName: String
    let dash: Bool
    let omitempty: Bool

    init(vi: InstanceVariableInfo, chain: Array<InstanceVariableInfo>, fieldName: String,
            dash: Bool, omitempty: Bool) {
        this.vi = vi
        this.chain = chain
        this.fieldName = fieldName
        this.dash = dash
        this.omitempty = omitempty
    }
}

class FieldPlan {
    let entries: Array<PlanEntry>
    let remainList: ArrayList<PlanEntry>
    let preErrors: Array<String>

    init(entries: Array<PlanEntry>, remainList: ArrayList<PlanEntry>, preErrors: Array<String>) {
        this.entries = entries
        this.remainList = remainList
        this.preErrors = preErrors
    }
}

private func emptyViChain(): Array<InstanceVariableInfo> {
    return ArrayList<InstanceVariableInfo>().toArray()
}

private let planMux = Mutex()
private let planCache = HashMap<String, FieldPlan>()

func fieldPlanOf(cti: ClassTypeInfo): FieldPlan {
    let qn = cti.qualifiedName
    planMux.lock()
    let hit = planCache.get(qn)
    planMux.unlock()
    if (let Some(p) <- hit) {
        return p
    }
    let entries = ArrayList<PlanEntry>()
    let remainBox = ArrayList<PlanEntry>()
    let errors = ArrayList<String>()
    collectPlan(cti, emptyViChain(), entries, remainBox, errors)
    let plan = FieldPlan(entries.toArray(), remainBox, errors.toArray())
    planMux.lock()
    planCache.add(qn, plan)
    planMux.unlock()
    return plan
}

func collectPlan(cti: ClassTypeInfo, chain: Array<InstanceVariableInfo>,
        entries: ArrayList<PlanEntry>, remainBox: ArrayList<PlanEntry>,
        errors: ArrayList<String>): Unit {
    for (vi in cti.instanceVariables) {
        var tagValue = ""
        match (vi.findAnnotation<Tag>()) {
            case Some(t) =>
                tagValue = t.value
            case None =>
                ()
        }
        let parts = if (tagValue == "") {
            Array<String>(1, repeat: "")
        } else {
            tagValue.split(",")
        }
        var squash = false
        var remain = false
        var pi: Int64 = 1
        while (pi < parts.size) {
            if (parts[pi] == "squash") {
                squash = true
                break
            }
            if (parts[pi] == "remain") {
                remain = true
                break
            }
            pi += 1
        }
        let fieldName = if (parts[0] == "") {
            vi.name
        } else {
            parts[0]
        }
        let dash = parts[0] == "-"
        if (squash) {
            let subCtiOpt = vi.typeInfo as ClassTypeInfo
            if (subCtiOpt.isNone()) {
                errors.add("${vi.name}: unsupported type for squash: ${vi.typeInfo.qualifiedName}")
            } else {
                let subChain = Array<InstanceVariableInfo>(chain.size + 1, { i =>
                    if (i < chain.size) {
                        chain[i]
                    } else {
                        vi
                    }
                })
                collectPlan(subCtiOpt.getOrThrow(), subChain, entries, remainBox, errors)
            }
            continue
        }
        if (remain) {
            remainBox.add(PlanEntry(vi, chain, fieldName, dash, false))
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
        entries.add(PlanEntry(vi, chain, fieldName, dash, omitempty))
    }
}

func ownerOf(inst: Any, chain: Array<InstanceVariableInfo>): Any {
    var cur = inst
    for (c in chain) {
        cur = c.getValue(cur)
    }
    return cur
}

// 与 equalFold 等价的归一化键：仅折叠 ASCII 大写，全小写时零分配。
private func foldKey(s: String): String {
    var hit = false
    for (c in s) {
        let u = UInt32(c)
        if (u >= 0x41 && u <= 0x5A) {
            hit = true
            break
        }
    }
    if (!hit) {
        return s
    }
    return ToLower(s)
}

// 反向键索引：把「每个字段全扫 data 键并 replace+equalFold」换成一次建表 + O(1) 查表。
// 建表顺序即 data 迭代顺序，同键保留首次出现，与原先 break 取第一个命中的口径一致。
private func buildKeyIndex(out: HashMap<String, String>, data: HashMap<String, Any>,
        replacer: StringReplacer): Unit {
    for ((mk, _) in data) {
        let k = foldKey(replacer.replace(mk))
        if (!out.contains(k)) {
            out.add(k, mk)
        }
    }
}

public class Decoder {
    private let option: Option
    private var decodeDepth: Int64 = 0

    public init(option: Option) {
        this.option = option
    }

    // src 可为 HashMap<String,Any> 或 OrderedMap<String,Any>（OrderedMap 转为 HashMap 后
    // 按无序结构解码；字段级保序由 OrderedMap 目标字段自身承担）
    public func Decode(src: Any, dst: Any): Unit {
        let cti = ClassTypeInfo.of(dst)
        decodeStructFromMap("", toHashMap(src), cti, dst)
    }

    // 公开的单值解码入口：json.Unmarshal 等复用
    public func DecodeValue(data: Any, target: TypeInfo): Any {
        return decodeValue("", data, target)
    }

    private let MaxDecodeDepth: Int64 = 64

    private func decodeValue(name: String, data: Any, target: TypeInfo): Any {
        if (this.decodeDepth >= this.MaxDecodeDepth) {
            throw IllegalArgumentException("structure: decode nesting too deep (max ${this.MaxDecodeDepth})")
        }
        this.decodeDepth += 1
        try {
            return this.decodeValueInner(name, data, target)
        } finally {
            this.decodeDepth -= 1
        }
    }

    private func decodeValueInner(name: String, data: Any, target: TypeInfo): Any {
        if (data is JsonNull) {
            // 对齐 Go encoding/json：JSON null 解到 slice/map/interface/pointer 时
            // 将目标设为 nil（Cangjie 集合无 nil，近似为空集合）；
            // 解到其他类型 no effect（保持原值，返回 SkipValue 跳过赋值）。
            let nqn = target.qualifiedName
            if (nqn.startsWith("std.collection.ArrayList<") || nqn.startsWith("ArrayList<") ||
                nqn.startsWith("std.collection.HashSet<") || nqn.startsWith("HashSet<") ||
                nqn.startsWith("std.collection.HashMap<") || nqn.startsWith("HashMap<")) {
                let ncti = (target as ClassTypeInfo).getOrThrow()
                return ncti.construct(Array<Any>())
            }
            return SkipValue()
        }
        let qn = target.qualifiedName
        if (qn == "Bool") {
            return decodeBoolValue(name, data)
        }
        if (qn == "Int64" || qn == "Int32" || qn == "Int16" || qn == "Int8") {
            let bits: Int64 = if (qn == "Int64") {
                64
            } else if (qn == "Int32") {
                32
            } else if (qn == "Int16") {
                16
            } else {
                8
            }
            return decodeIntValue(name, data, bits, qn)
        }
        if (qn == "UInt64" || qn == "UInt32" || qn == "UInt16" || qn == "UInt8") {
            let bits: Int64 = if (qn == "UInt64") {
                64
            } else if (qn == "UInt32") {
                32
            } else if (qn == "UInt16") {
                16
            } else {
                8
            }
            return decodeUintValue(name, data, bits, qn)
        }
        if (qn == "Float64" || qn == "Float32") {
            return decodeFloatValue(name, data, qn)
        }
        if (qn == "String") {
            return decodeStringValue(name, data)
        }
        if (qn == "Any" || qn == "std.core.Any") {
            return data
        }
        if (qn.startsWith("mutsumi_schema.common.structure.OptVal<") || qn.startsWith("OptVal<")) {
            return decodeOptVal(name, data, target)
        }
        if (qn.startsWith("std.collection.ArrayList<") || qn.startsWith("ArrayList<")) {
            return decodeSliceValue(name, data, target)
        }
        if (qn.startsWith("std.collection.HashSet<") || qn.startsWith("HashSet<")) {
            return decodeSetValue(name, data, target)
        }
        if (qn.startsWith("std.collection.HashMap<") || qn.startsWith("HashMap<")) {
            return decodeMapValue(name, data, target)
        }
        if (qn.startsWith("mutsumi_base.common.orderedmap.OrderedMap<") || qn.startsWith("OrderedMap<")) {
            return decodeOrderedMapValue(name, data, target)
        }
        // 注册表：枚举/struct 等无法实现实例 UnmarshalText 的类型（全限定名优先，简单名兜底）
        if (textDecoderRegistry.contains(qn)) {
            let fn = (textDecoderRegistry.get(qn)).getOrThrow()
            let str = (decodeStringValue(name, data) as String).getOrThrow()
            return fn(str)
        }
        if (textDecoderRegistry.contains(target.name)) {
            let fn = (textDecoderRegistry.get(target.name)).getOrThrow()
            let str = (decodeStringValue(name, data) as String).getOrThrow()
            return fn(str)
        }
        let ctiOpt = target as ClassTypeInfo
        if (ctiOpt.isNone()) {
            throw IllegalArgumentException("type ${qn} not support")
        }
        return decodeClassValue(name, data, ctiOpt.getOrThrow())
    }

    // OrderedMap<String, Any> 目标：保序接收 map 数据（HashMap 数据按其内部序，OrderedMap
    // 数据按插入序）。上游对应 *orderedmap.OrderedMap / orderedmap.New[any] 的 yaml 解码。
    private func decodeOrderedMapValue(name: String, data: Any, target: TypeInfo): Any {
        if (!IsAnyMap(data)) {
            throw IllegalArgumentException("'${name}' expected a map, got '${kindName(data)}'")
        }
        let inner = innerOf(target.qualifiedName)
        let (_, vRaw) = splitMapInner(inner)
        let vName = trimSpaces(vRaw)
        if (vName != "Any" && vName != "std.core.Any") {
            throw IllegalArgumentException("'${name}' unsupported OrderedMap value type '${vName}'")
        }
        let cti = (target as ClassTypeInfo).getOrThrow()
        let inst = cti.construct(Array<Any>())
        let typed = (inst as OrderedMap<String, Any>).getOrThrow()
        for ((k, v) in AnyMapPairs(data)) {
            // 同 decodeMapValue：orderedmap[string]any 经 yaml.v3 可存 nil，放行 JsonNull
            let _ = typed.Set(k, v)
        }
        return inst
    }

    private func decodeIntValue(name: String, data: Any, bits: Int64, targetQn: String): Any {
        if (data is Int64) {
            let v = (data as Int64).getOrThrow()
            if (!intFits(v, bits)) {
                throw IllegalArgumentException("overflow")
            }
            return narrowInt(v, bits)
        }
        if (data is UInt64 && option.WeaklyTypedInput) {
            let u = (data as UInt64).getOrThrow()
            if (u > uintMaxOf(bits)) {
                throw IllegalArgumentException("overflow")
            }
            return narrowInt(Int64(u), bits)
        }
        if (data is Float64 && (option.WeaklyTypedInput || option.JSONMode)) {
            let fv = (data as Float64).getOrThrow()
            if (option.JSONMode && !option.WeaklyTypedInput) {
                // Go json：浮点转整型必须无小数部分
                if (fv != Float64(Int64(fv))) {
                    throw IllegalArgumentException("'${name}' expected type '${targetQn}', got unconvertible type 'float64'")
                }
            }
            var iv: Int64 = 0
            try {
                iv = Int64(fv)
            } catch (e: Exception) {
                throw IllegalArgumentException("'${name}' expected type '${targetQn}', got unconvertible type 'float64'")
            }
            if (!intFits(iv, bits)) {
                throw IllegalArgumentException("overflow")
            }
            return narrowInt(iv, bits)
        }
        if (data is String && option.WeaklyTypedInput) {
            let (v, okParse) = parseIntBase0((data as String).getOrThrow(), bits)
            if (!okParse) {
                throw IllegalArgumentException("cannot parse '${name}' as int: invalid syntax")
            }
            return narrowInt(v, bits)
        }
        throw IllegalArgumentException("'${name}' expected type '${targetQn}', got unconvertible type '${kindName(data)}'")
    }

    private func decodeUintValue(name: String, data: Any, bits: Int64, targetQn: String): Any {
        if (data is UInt64) {
            let u = (data as UInt64).getOrThrow()
            if (u > uintMaxOf(bits)) {
                throw IllegalArgumentException("overflow")
            }
            return narrowUint(u, bits)
        }
        if (data is Int64 && (option.WeaklyTypedInput || option.JSONMode)) {
            let v = (data as Int64).getOrThrow()
            if (v < 0 || UInt64(v) > uintMaxOf(bits)) {
                throw IllegalArgumentException("'${name}' expected type '${targetQn}', got unconvertible type 'int64'")
            }
            return narrowUint(UInt64(v), bits)
        }
        if (data is Float64 && option.WeaklyTypedInput) {
            let fv = (data as Float64).getOrThrow()
            var uv: UInt64 = 0
            try {
                uv = UInt64(fv)
            } catch (e: Exception) {
                throw IllegalArgumentException("'${name}' expected type '${targetQn}', got unconvertible type 'float64'")
            }
            if (uv > uintMaxOf(bits)) {
                throw IllegalArgumentException("overflow")
            }
            return narrowUint(uv, bits)
        }
        if (data is String && option.WeaklyTypedInput) {
            let (u, okParse) = parseUintBase0((data as String).getOrThrow(), bits)
            if (!okParse) {
                throw IllegalArgumentException("cannot parse '${name}' as int: invalid syntax")
            }
            return narrowUint(u, bits)
        }
        throw IllegalArgumentException("'${name}' expected type '${targetQn}', got unconvertible type '${kindName(data)}'")
    }

    private func decodeFloatValue(name: String, data: Any, targetQn: String): Any {
        var f: Float64 = 0.0
        if (data is Float64) {
            f = (data as Float64).getOrThrow()
        } else if (data is UInt64) {
            f = Float64((data as UInt64).getOrThrow())
        } else if (data is Int64 && (option.WeaklyTypedInput || option.JSONMode)) {
            f = Float64((data as Int64).getOrThrow())
        } else if (data is String && option.WeaklyTypedInput) {
            f = parseFloatChecked((data as String).getOrThrow())
        } else {
            throw IllegalArgumentException("'${name}' expected type '${targetQn}', got unconvertible type '${kindName(data)}'")
        }
        if (targetQn == "Float32") {
            return Float32(f)
        }
        return f
    }

    private func decodeStringValue(name: String, data: Any): Any {
        if (data is String) {
            return data
        }
        if (data is Int64 && option.WeaklyTypedInput) {
            return "${(data as Int64).getOrThrow()}"
        }
        if (data is UInt64 && option.WeaklyTypedInput) {
            return "${(data as UInt64).getOrThrow()}"
        }
        if (data is Float64 && option.WeaklyTypedInput) {
            return formatFloatE((data as Float64).getOrThrow())
        }
        if (data is Bool && option.GoYamlMode) {
            // 上游 String 目标对任何标量都 SetString(n.Value)：Bool 只可能来自
            // true/True/TRUE/false/False/FALSE 六种写法（本端统一成小写文本）
            return if ((data as Bool).getOrThrow()) { "true" } else { "false" }
        }
        throw IllegalArgumentException("'${name}' expected type 'String', got unconvertible type '${kindName(data)}'")
    }

    private func decodeBoolValue(name: String, data: Any): Any {
        if (data is Bool) {
            return data
        }
        if (data is Int64 && option.WeaklyTypedInput) {
            return (data as Int64).getOrThrow() != 0
        }
        if (data is UInt64 && option.WeaklyTypedInput) {
            return (data as UInt64).getOrThrow() != UInt64(0)
        }
        if (data is String && option.GoYamlMode) {
            // 上游 Bool 目标另收 YAML 1.1 词（y/yes/on 与 n/no/off 及其大小写变体）
            if (let Some(b) <- BoolWordOf((data as String).getOrThrow())) {
                return b
            }
        }
        throw IllegalArgumentException("'${name}' expected type 'Bool', got unconvertible type '${kindName(data)}'")
    }

    private func decodeOptVal(name: String, data: Any, target: TypeInfo): Any {
        let cti = (target as ClassTypeInfo).getOrThrow()
        let innerTi = cti.getInstanceFunction("get", Array<TypeInfo>()).returnType
        let innerVal = decodeValue(name, data, innerTi)
        let inst = cti.construct(Array<Any>())
        let fn = cti.getInstanceFunction("set", [innerTi])
        fn.apply(inst, [innerVal])
        return inst
    }

    private func decodeSliceValue(name: String, data: Any, target: TypeInfo): Any {
        if (!(data is ArrayList<Any>)) {
            throw IllegalArgumentException("'${name}' is not a slice")
        }
        let src = (data as ArrayList<Any>).getOrThrow()
        let cti = (target as ClassTypeInfo).getOrThrow()
        let elemName = trimSpaces(innerOf(target.qualifiedName))
        let inst = cti.construct(Array<Any>())
        if (elemName == "Any" || elemName == "std.core.Any") {
            let typed = (inst as ArrayList<Any>).getOrThrow()
            var k: Int64 = 0
            while (k < src.size) {
                let e = (src.get(k)).getOrThrow()
                if (e is JsonNull) {
                    if (!option.WeaklyTypedInput) {
                        throw IllegalArgumentException("'${name}[${k}]' can not be null")
                    }
                } else {
                    typed.add(e)
                }
                k += 1
            }
            return inst
        }
        let elemTi = cti.getInstanceFunction("[]", [TypeInfo.of<Int64>()]).returnType
        let addFn = cti.getInstanceFunction("add", [elemTi])
        var i: Int64 = 0
        while (i < src.size) {
            let e = (src.get(i)).getOrThrow()
            let fieldName = "${name}[${i}]"
            if (e is JsonNull) {
                if (option.WeaklyTypedInput) {
                    addFn.apply(inst, [zeroValue(elemTi)])
                    i += 1
                    continue
                }
                if ((elemTi as ClassTypeInfo).isSome()) {
                    addFn.apply(inst, [zeroValue(elemTi)])
                    i += 1
                    continue
                }
                throw IllegalArgumentException("'${fieldName}' can not be null")
            }
            let v = decodeValue(fieldName, e, elemTi)
            if (!(v is SkipValue)) {
                addFn.apply(inst, [v])
            }
            i += 1
        }
        return inst
    }

    private func decodeSetValue(name: String, data: Any, target: TypeInfo): Any {
        if (!(data is ArrayList<Any>)) {
            throw IllegalArgumentException("'${name}' is not a slice")
        }
        let src = (data as ArrayList<Any>).getOrThrow()
        let cti = (target as ClassTypeInfo).getOrThrow()
        let elemTi = setElemTypeOf(cti)
        let inst = cti.construct(Array<Any>())
        let addFn = cti.getInstanceFunction("add", [elemTi])
        var i: Int64 = 0
        while (i < src.size) {
            let e = (src.get(i)).getOrThrow()
            if (e is JsonNull) {
                i += 1
                continue
            }
            let v = decodeValue("${name}[${i}]", e, elemTi)
            if (!(v is SkipValue)) {
                addFn.apply(inst, [v])
            }
            i += 1
        }
        return inst
    }

    private func setElemTypeOf(cti: ClassTypeInfo): TypeInfo {
        for (f in cti.getInstanceFunctions("contains")) {
            let ps = f.parameters
            if (ps.size == 1) {
                let pt = ps[0].typeInfo
                if (!pt.qualifiedName.startsWith("std.core.Collection<")) {
                    return pt
                }
            }
        }
        throw IllegalArgumentException("cannot resolve set element type from ${cti.qualifiedName}")
    }

    private func decodeMapValue(name: String, data: Any, target: TypeInfo): Any {
        if (!IsAnyMap(data)) {
            throw IllegalArgumentException("'${name}' expected a map, got '${kindName(data)}'")
        }
        let src = toHashMap(data)
        let cti = (target as ClassTypeInfo).getOrThrow()
        let (kRaw, vRaw) = splitMapInner(innerOf(target.qualifiedName))
        let kName = trimSpaces(kRaw)
        let vName = trimSpaces(vRaw)
        if (kName != "String") {
            throw IllegalArgumentException("'${name}' needs a map with string keys")
        }
        let inst = cti.construct(Array<Any>())
        let errors = ArrayList<String>()
        // 差异：上游 structure.go 对 map 值中的 nil 报 "filed %s invalid"，但 config 路径
        // 实际走 yaml.v3 直解（map[string]any 存 nil、map[string]T 存零值且键保留），
        // 本解码器承担 config 解码，故按 yaml.v3 语义放行 null（批 155/#84）。
        if (vName == "Any" || vName == "std.core.Any") {
            let typed = (inst as HashMap<String, Any>).getOrThrow()
            for ((k, v) in src) {
                typed.add(k, v)
            }
        } else {
            let vTi = cti.getInstanceFunction("[]", [TypeInfo.of<String>()]).returnType
            let addFn = cti.getInstanceFunction("add", [TypeInfo.of<String>(), vTi])
            for ((k, v) in src) {
                let fieldName = "${name}[${k}]"
                if (v is JsonNull) {
                    addFn.apply(inst, [k, zeroValue(vTi)])
                    continue
                }
                try {
                    let dv = decodeValue(fieldName, v, vTi)
                    if (!(dv is SkipValue)) {
                        addFn.apply(inst, [k, dv])
                    }
                } catch (e: Exception) {
                    errors.add(e.message)
                }
            }
        }
        if (errors.size > 0) {
            throw IllegalArgumentException(joinAll(errors, ","))
        }
        return inst
    }

    private func decodeClassValue(name: String, data: Any, cti: ClassTypeInfo): Any {
        let textFns = cti.getInstanceFunctions("UnmarshalText")
        // UnmarshalText 钩子仅在数据为字符串时生效：LC.Tunnel 等双形态类型
        // 字符串短格式走钩子，map 形态继续走结构化解码
        if (textFns.size > 0 && data is String) {
            let str = (data as String).getOrThrow()
            let inst = cti.construct(Array<Any>())
            try {
                let fn = cti.getInstanceFunction("UnmarshalText", [TypeInfo.of<String>()])
                fn.apply(inst, [str])
            } catch (e: Exception) {
                throw IllegalArgumentException("cannot parse '${name}' as ${cti.name}: ${e.message}")
            }
            return inst
        }
        if (IsAnyMap(data)) {
            let inst = cti.construct(Array<Any>())
            decodeStructFromMap(name, toHashMap(data), cti, inst)
            return inst
        }
        throw IllegalArgumentException("'${name}' expected a map, got '${kindName(data)}'")
    }

    // 将任意受支持 map 形态（HashMap/OrderedMap）规范为 HashMap（OrderedMap 丢失顺序，
    // 仅用于无需保序的结构化解码路径）
    private func toHashMap(data: Any): HashMap<String, Any> {
        if (data is HashMap<String, Any>) {
            return (data as HashMap<String, Any>).getOrThrow()
        }
        if (data is OrderedMap<String, Any>) {
            let out = HashMap<String, Any>()
            for ((k, v) in AnyMapPairs(data)) {
                out.add(k, v)
            }
            return out
        }
        throw IllegalArgumentException("expected a map, got '${kindName(data)}'")
    }

    private func decodeStructFromMap(name: String, data: HashMap<String, Any>,
            targetCti: ClassTypeInfo, inst: Any): Unit {
        let plan = fieldPlanOf(targetCti)
        let errors = ArrayList<String>()
        for (m in plan.preErrors) {
            errors.add(m)
        }
        let keyIndex = HashMap<String, String>()
        var keyIndexBuilt = false
        let targetUnused = ArrayList<String>()
        // 未匹配键清单只有 remain 字段会用；没有 remain 时不再建表、不再逐个线性删。
        let wantRemain = plan.remainList.size > 0
        let dataKeysUnused = ArrayList<String>()
        if (wantRemain) {
            for ((k0, _) in data) {
                dataKeysUnused.add(k0)
            }
        }
        for (f in plan.entries) {
            let fieldName = f.fieldName
            if (f.dash) {
                continue
            }
            var found = ""
            var replacedField = fieldName
            if (data.contains(fieldName)) {
                found = fieldName
            } else {
                replacedField = option.KeyReplacer.replace(fieldName)
                if (!keyIndexBuilt) {
                    buildKeyIndex(keyIndex, data, option.KeyReplacer)
                    keyIndexBuilt = true
                }
                let hit = keyIndex.get(foldKey(replacedField))
                if (hit.isNone()) {
                    if (!f.omitempty) {
                        targetUnused.add(replacedField)
                    }
                    continue
                }
                found = hit.getOrThrow()
            }
            if (wantRemain) {
                var idx: Int64 = 0
                while (idx < dataKeysUnused.size) {
                    if (dataKeysUnused.get(idx) == found) {
                        dataKeysUnused.remove(at: idx)
                        break
                    }
                    idx += 1
                }
            }
            let childName = if (name == "") {
                fieldName
            } else {
                "${name}.${fieldName}"
            }
            let rawVal = (data.get(found)).getOrThrow()
            try {
                let v = decodeValue(childName, rawVal, f.vi.typeInfo)
                if (!(v is SkipValue)) {
                    f.vi.setValue(ownerOf(inst, f.chain), v)
                }
            } catch (e: Exception) {
                errors.add(e.message)
            }
        }
        if (wantRemain && dataKeysUnused.size > 0) {
            let rv = plan.remainList.get(0).getOrThrow()
            let remainMap = HashMap<String, Any>()
            for (k in dataKeysUnused) {
                remainMap.add(k, (data.get(k)).getOrThrow())
            }
            try {
                let v = decodeValue(name, remainMap, rv.vi.typeInfo)
                if (!(v is SkipValue)) {
                    rv.vi.setValue(ownerOf(inst, rv.chain), v)
                }
            } catch (e: Exception) {
                errors.add(e.message)
            }
        }
        if (targetUnused.size > 0 && !option.JSONMode) {
            errors.add("'${name}' has unset fields: ${sortedJoin(targetUnused, ", ")}")
        }
        if (errors.size > 0) {
            throw IllegalArgumentException(joinAll(errors, ","))
        }
    }

}

private func kindName(data: Any): String {
    if (data is String) {
        return "string"
    }
    if (data is Bool) {
        return "bool"
    }
    if (data is Int64) {
        return "int64"
    }
    if (data is UInt64) {
        return "uint64"
    }
    if (data is Float64) {
        return "float64"
    }
    if (data is ArrayList<Any>) {
        return "slice"
    }
    if (data is HashMap<String, Any>) {
        return "map"
    }
    if (data is JsonNull) {
        return "nil"
    }
    return "unknown"
}


private func zeroValue(ti: TypeInfo): Any {
    let qn = ti.qualifiedName
    if (qn == "String") {
        return ""
    }
    if (qn == "Bool") {
        return false
    }
    if (qn == "Int64") {
        return Int64(0)
    }
    if (qn == "Int32") {
        return Int32(0)
    }
    if (qn == "Int16") {
        return Int16(0)
    }
    if (qn == "Int8") {
        return Int8(0)
    }
    if (qn == "UInt64") {
        return UInt64(0)
    }
    if (qn == "UInt32") {
        return UInt32(0)
    }
    if (qn == "UInt16") {
        return UInt16(0)
    }
    if (qn == "UInt8") {
        return UInt8(0)
    }
    if (qn == "Float64") {
        return 0.0
    }
    if (qn == "Float32") {
        return Float32(0.0)
    }
    let ctiOpt = ti as ClassTypeInfo
    if (ctiOpt.isNone()) {
        throw IllegalArgumentException("cannot make zero value of ${qn}")
    }
    return ctiOpt.getOrThrow().construct(Array<Any>())
}

private func innerOf(qn: String): String {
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

private func splitMapInner(inner: String): (String, String) {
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

private func trimSpaces(s: String): String {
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

private func joinAll(lst: ArrayList<String>, sep: String): String {
    var out = ""
    var i: Int64 = 0
    while (i < lst.size) {
        if (i > 0) {
            out = out + sep
        }
        out = out + (lst.get(i)).getOrThrow()
        i += 1
    }
    return out
}

private func sortedJoin(lst: ArrayList<String>, sep: String): String {
    let n = lst.size
    let arr = Array<String>(n, repeat: "")
    var i: Int64 = 0
    while (i < n) {
        arr[i] = (lst.get(i)).getOrThrow()
        i += 1
    }
    i = 1
    while (i < n) {
        let x = arr[i]
        var j: Int64 = i - 1
        while (j >= 0 && arr[j] > x) {
            arr[j + 1] = arr[j]
            j -= 1
        }
        arr[j + 1] = x
        i += 1
    }
    var out = ""
    i = 0
    while (i < n) {
        if (i > 0) {
            out = out + sep
        }
        out = out + arr[i]
        i += 1
    }
    return out
}

private func uintMaxOf(bits: Int64): UInt64 {
    if (bits >= 64) {
        return UInt64(9223372036854775807) * 2 + 1
    }
    // 2^bits-1：逐位累加（1<<63 之类在 UInt64 上会溢出）。
    // parseIntBase0 传的是 bits-1（有符号上限），所以 63/31/15/7 也必须给真值——
    // 早先只认 64/32/16，其余一律落到 255，导致 "512"/"1024" 这类字符串整数
    // 在 WeaklyTypedInput 下被当成溢出报 "invalid syntax"。
    var v: UInt64 = UInt64(0)
    var i: Int64 = 0
    while (i < bits) {
        v = v * UInt64(2) + UInt64(1)
        i += 1
    }
    return v
}

private func intFits(v: Int64, bits: Int64): Bool {
    if (bits == 64) {
        return true
    }
    if (bits == 32) {
        return v >= -2147483648 && v <= 2147483647
    }
    if (bits == 16) {
        return v >= -32768 && v <= 32767
    }
    return v >= -128 && v <= 127
}

private func narrowInt(v: Int64, bits: Int64): Any {
    if (bits == 64) {
        return v
    }
    if (bits == 32) {
        return Int32(v)
    }
    if (bits == 16) {
        return Int16(v)
    }
    return Int8(v)
}

private func narrowUint(u: UInt64, bits: Int64): Any {
    if (bits == 64) {
        return u
    }
    if (bits == 32) {
        return UInt32(u)
    }
    if (bits == 16) {
        return UInt16(u)
    }
    return UInt8(u)
}

private func digitVal(c: Rune): Int64 {
    if (c >= r'0' && c <= r'9') {
        return Int64(UInt32(c) - UInt32(r'0'))
    }
    if (c >= r'a' && c <= r'f') {
        return Int64(UInt32(c) - UInt32(r'a')) + 10
    }
    if (c >= r'A' && c <= r'F') {
        return Int64(UInt32(c) - UInt32(r'A')) + 10
    }
    return -1
}

private func parseUintCore(s: String, limit: UInt64): (UInt64, Bool) {
    let r = s.toRuneArray()
    var i: Int64 = 0
    var base: Int64 = 10
    if (i + 1 < r.size && r[i] == r'0') {
        let c = r[i + 1]
        if (c == r'x' || c == r'X') {
            base = 16
            i += 2
        } else if (c == r'o' || c == r'O') {
            base = 8
            i += 2
        } else if (c == r'b' || c == r'B') {
            base = 2
            i += 2
        } else {
            base = 8
            i += 1
        }
    }
    var v: UInt64 = UInt64(0)
    var digits: Int64 = 0
    let b64: UInt64 = UInt64(base)
    while (i < r.size) {
        let c = r[i]
        if (c == r'_') {
            if (digits == 0) {
                return (UInt64(0), false)
            }
            i += 1
            continue
        }
        let d = digitVal(c)
        if (d < 0 || d >= base) {
            return (UInt64(0), false)
        }
        let ud = UInt64(d)
        if (v > (limit - ud) / b64) {
            return (UInt64(0), false)
        }
        v = v * b64 + ud
        digits += 1
        i += 1
    }
    if (digits == 0) {
        return (UInt64(0), false)
    }
    return (v, true)
}

private func parseUintBase0(s: String, bits: Int64): (UInt64, Bool) {
    let r = s.toRuneArray()
    if (r.size > 0 && (r[0] == r'+' || r[0] == r'-')) {
        return (UInt64(0), false)
    }
    return parseUintCore(s, uintMaxOf(bits))
}

private func parseIntBase0(s: String, bits: Int64): (Int64, Bool) {
    let r = s.toRuneArray()
    var neg = false
    var body = s
    if (r.size > 0 && (r[0] == r'+' || r[0] == r'-')) {
        neg = (r[0] == r'-')
        if (r.size == 1) {
            return (Int64(0), false)
        }
        let bb = s.toArray()
        body = String.fromUtf8(bb[1..bb.size])
    }
    let lim: UInt64 = if (neg) {
        uintMaxOf(bits - 1) + UInt64(1)
    } else {
        uintMaxOf(bits - 1)
    }
    let (u, okP) = parseUintCore(body, lim)
    if (!okP) {
        return (Int64(0), false)
    }
    if (neg) {
        if (bits == 64 && u == uintMaxOf(63) + UInt64(1)) {
            return (-9223372036854775807 - 1, true)
        }
        return (-Int64(u), true)
    }
    return (Int64(u), true)
}

private func parseFloatChecked(s: String): Float64 {
    let r = s.toRuneArray()
    var i: Int64 = 0
    var hasPlus = false
    if (i < r.size && (r[i] == r'+' || r[i] == r'-')) {
        hasPlus = (r[i] == r'+')
        i += 1
    }
    var intD: Int64 = 0
    while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
        i += 1
        intD += 1
    }
    var fracD: Int64 = 0
    if (i < r.size && r[i] == r'.') {
        i += 1
        while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
            i += 1
            fracD += 1
        }
    }
    if (intD + fracD == 0) {
        throw IllegalArgumentException("invalid float syntax")
    }
    if (i < r.size && (r[i] == r'e' || r[i] == r'E')) {
        i += 1
        if (i < r.size && (r[i] == r'+' || r[i] == r'-')) {
            i += 1
        }
        var expD: Int64 = 0
        while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
            i += 1
            expD += 1
        }
        if (expD == 0) {
            throw IllegalArgumentException("invalid float syntax")
        }
    }
    if (i != r.size) {
        throw IllegalArgumentException("invalid float syntax")
    }
    var body = s
    if (hasPlus) {
        let bb = s.toArray()
        body = String.fromUtf8(bb[1..bb.size])
    }
    return ParseFloatText(body)
}

private func formatFloatE(f: Float64): String {
    if (f == 0.0) {
        return "0E+00"
    }
    let s = "${f}"
    let r = s.toRuneArray()
    var i: Int64 = 0
    var neg = false
    if (r[0] == r'-') {
        neg = true
        i = 1
    }
    let mant = ArrayList<Rune>()
    var intDigits: Int64 = 0
    var expSci: Int64 = 0
    while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
        mant.add(r[i])
        intDigits += 1
        i += 1
    }
    if (i < r.size && r[i] == r'.') {
        i += 1
        while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
            mant.add(r[i])
            i += 1
        }
    }
    if (i < r.size && (r[i] == r'e' || r[i] == r'E')) {
        i += 1
        var eneg = false
        if (i < r.size && (r[i] == r'+' || r[i] == r'-')) {
            eneg = (r[i] == r'-')
            i += 1
        }
        var ev: Int64 = 0
        while (i < r.size && r[i] >= r'0' && r[i] <= r'9') {
            ev = ev * 10 + Int64(UInt32(r[i]) - UInt32(r'0'))
            i += 1
        }
        if (eneg) {
            ev = -ev
        }
        expSci = ev
    }
    var lz: Int64 = 0
    while (lz < mant.size && mant.get(lz) == r'0') {
        lz += 1
    }
    if (lz >= mant.size) {
        return "0E+00"
    }
    var tz: Int64 = mant.size
    while (tz > lz && mant.get(tz - 1) == r'0') {
        tz -= 1
    }
    if (tz <= lz) {
        return "0E+00"
    }
    let exp10: Int64 = expSci + intDigits - 1 - lz
    let out = ArrayList<Rune>()
    if (neg) {
        out.add(r'-')
    }
    out.add((mant.get(lz)).getOrThrow())
    if (tz - lz > 1) {
        out.add(r'.')
        var k: Int64 = lz + 1
        while (k < tz) {
            out.add((mant.get(k)).getOrThrow())
            k += 1
        }
    }
    out.add(r'E')
    if (exp10 >= 0) {
        out.add(r'+')
    } else {
        out.add(r'-')
    }
    var ea: Int64 = exp10
    if (ea < 0) {
        ea = -ea
    }
    if (ea < 10) {
        out.add(r'0')
    }
    let eStr = "${ea}"
    for (c in eStr.toRuneArray()) {
        out.add(c)
    }
    return String(out.toArray())
}

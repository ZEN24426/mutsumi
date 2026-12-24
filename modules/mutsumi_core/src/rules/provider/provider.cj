package mutsumi_core.rules.provider

// 对齐 mihomo rules/provider/{provider.go,mrs_reader.go,mrs_converter.go}。
// 差异：
// 1. zstd 未移植（std 无压缩库）：.mrs 的解压（RulesMrsParse）与压缩写出
//    （ConvertToMrs 的二进制分支）fail-fast 抛 UnsupportedException；
//    无压缩路径完整实现——DumpMrs 文本导出、FromMrs/WriteMrs（本体不涉及压缩）。
// 2. runtime.SetFinalizer 无对应：RuleSetProvider 显式 Close() 关闭 Fetcher。
// 3. MarshalJSON（RESTFUL API）暂不实现（api 层未移植）。

import std.collection.{ArrayList, HashMap}
import std.sync.{AtomicInt64, AtomicReference, Mutex}
import std.time.DateTime

import mutsumi_base.common.io
import mutsumi_base.common.mmap.MMapRegion
import mutsumi_schema.common.json
import mutsumi_schema.common.yaml
import mutsumi_core.component.resource.Fetcher
import mutsumi_core.rules.mrule.{RegionBacked, TryLoadOrBuildImage}
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_core.rules.common

// SetTunnel 注入全局 Tunnel（config 层启动时调用一次）。
// 注意：**当前零调用点**，且不能像上游那样在解析前注入——RuleSet 若在扫描段（scanOnce 锁内）经
// tunnel.RuleProviders() 取表，会对同一把 configMux 递归加锁。可重入是真（探针 tools/refactor-gate/stage/mux180.cj 定案，
// 见 records/MUXREENTER-107.md；批 168 任务 #41 记的"不可重入 ⇒ 自死锁"现场件已不存在，按未证处理），
// 所以不会挂死；但热路径每条 RULE-SET 连接要在这把锁上多递归一层，跨线程的其它连接全排在它后面
// ⇒ 取表口仍改走下面的快照，Tunnel 引用只留给
// 更新回调（provider.cj 里 Emit 那条腿，目前也无人 Subscribe，故保持 None 即空转）。
// 空转是**定案**而非漏接（任务 #87）：全仓没有任何"以 provider 结果为键的缓存"（grep -i cache
// src/rules src/tunnel 零命中），我们的判定又是逐连接现算的 ⇒ 没有需要被通知失效的对象。
// 将来若真要接订阅者，先认清两条代价：① utils.Callback.Emit 每次都锁一把全局 Mutex、新建一个
// ArrayList，再为每个订阅者 spawn 协程 ⇒ 只许留在 fetcher 线程，绝不允许挪进判定路径；
// ② 下面的 tunnelRef 是裸 var，写侧（config 发布）与读侧（fetcher）不同线程 ⇒ 接线时必须换
// AtomicOptionReference，不能沿用现在的裸赋值。
private var tunnelRef: Option<P.Tunnel> = None

public func SetTunnel(t: P.Tunnel): Unit {
    tunnelRef = Some(t)
}

public func GetTunnel(): Option<P.Tunnel> {
    return tunnelRef
}

// rule-providers 快照槽：写侧只在配置发布点（hub/executor.updateRules）整体替换一次，
// 读侧在每次 RULE-SET 求值时做一次原子 load —— 无锁、无重入风险，也不逐包分配。
// map 交出后不得再改（快照语义靠"只换不写"成立），所以初值给空表而不是 None。
let providersRef = AtomicReference<HashMap<String, P.RuleProvider>>(HashMap<String, P.RuleProvider>())

// SetRuleProviders 注入本轮 rule-providers。
public func SetRuleProviders(m: HashMap<String, P.RuleProvider>): Unit {
    providersRef.store(m)
}

// LookupRuleProvider 按名取 provider；未注入/未注册一律 None（调用方按"不命中"处理）。
public func LookupRuleProvider(name: String): Option<P.RuleProvider> {
    return providersRef.load().get(name)
}

public let ErrNoPayloadMsg: String = "file must have a `payload` field"
public let ErrInvalidFormatMsg: String = "invalid format"

// MrsMagicBytes MRSv1 魔数。
public let MrsMagicBytes: Array<Byte> = [b'M', b'R', b'S', 0x01]

// === RuleSetProvider ===

// StrategyNode：策略的不可变快照。之所以多包一层，是因为 Cangjie 的原子引用类型
// 约束是 `T <: Object`，接口值不能直接作实参——实测 AtomicReference<RuleStrategy>、
// AtomicOptionReference<RuleStrategy>、AtomicReference<Any> 三种写法都被编译器拒掉
// （`'Interface-...' is not a subtype of 'Class-Object'`）。
private let NodeRefMask: Int64 = (Int64(1) << 62) - 1
private let NodeRetiredBit: Int64 = Int64(1) << 62

class StrategyNode {
    let v: RuleStrategy
    private let regionOpt: Option<MMapRegion>
    private let state: AtomicInt64 = AtomicInt64(1)
    private let finalized: AtomicInt64 = AtomicInt64(0)

    init(v: RuleStrategy) {
        this.v = v
        var r: Option<MMapRegion> = None
        if (v is RegionBacked) {
            r = (v as RegionBacked).getOrThrow().ImageRegion()
        }
        this.regionOpt = r
    }

    func TryPin(): Bool {
        while (true) {
            let cur = state.load()
            if ((cur & NodeRetiredBit) != 0) {
                return false
            }
            if (state.compareAndSwap(cur, cur + 1)) {
                return true
            }
        }
        return false
    }

    func Unpin(): Unit {
        while (true) {
            let cur = state.load()
            if ((cur & NodeRefMask) == 0) {
                return
            }
            let next = cur - 1
            if (state.compareAndSwap(cur, next)) {
                if ((next & NodeRetiredBit) != 0 && (next & NodeRefMask) == 0) {
                    finalize()
                }
                return
            }
        }
        return
    }

    func RetireOwner(): Unit {
        while (true) {
            let cur = state.load()
            if ((cur & NodeRetiredBit) != 0) {
                return
            }
            let next = (cur | NodeRetiredBit) - 1
            if (state.compareAndSwap(cur, next)) {
                if ((next & NodeRefMask) == 0) {
                    finalize()
                }
                return
            }
        }
        return
    }

    private func finalize(): Unit {
        if (!finalized.compareAndSwap(0, 1)) {
            return
        }
        if (let Some(r) <- regionOpt) {
            r.Retire()
        }
    }
}

class EmptyRuleStrategy <: RuleStrategy {
    private let behaviorV: P.RuleBehavior

    init(behavior: P.RuleBehavior) {
        this.behaviorV = behavior
    }

    public func Behavior(): P.RuleBehavior {
        return behaviorV
    }

    public func Match(_: constant.Metadata, _: constant.RuleMatchHelper): Bool {
        return false
    }

    public func Count(): Int64 {
        return 0
    }

    public func Reset(): Unit {
    }

    public func Insert(_: String): Unit {
    }

    public func FinishInsert(): Unit {
    }
}

class StrategyHolder {
    private let ref: AtomicReference<StrategyNode>
    private let writeMu: Mutex = Mutex()

    init(v: RuleStrategy) {
        this.ref = AtomicReference<StrategyNode>(StrategyNode(v))
    }

    func get(): RuleStrategy {
        return ref.load().v
    }

    func withCurrent<T>(f: (RuleStrategy) -> T): T {
        while (true) {
            let node = ref.load()
            if (node.TryPin()) {
                try {
                    return f(node.v)
                } finally {
                    node.Unpin()
                }
            }
        }
        throw IllegalStateException("unreachable strategy holder loop")
    }

    func set(v: RuleStrategy): Unit {
        writeMu.lock()
        try {
            let old = ref.load()
            ref.store(StrategyNode(v))
            old.RetireOwner()
        } finally {
            writeMu.unlock()
        }
    }

    func retireCurrent(behavior: P.RuleBehavior): Unit {
        writeMu.lock()
        try {
            let old = ref.load()
            ref.store(StrategyNode(EmptyRuleStrategy(behavior)))
            old.RetireOwner()
        } finally {
            writeMu.unlock()
        }
    }
}

// SelfHolder：onUpdate 闭包中延迟引用 provider 自身（init 内闭包不可捕获未完成构造的 this）。
class SelfHolder {
    var v: Option<RuleSetProvider> = None
}

public class RuleSetProvider <: P.RuleProvider {
    private let behaviorV: P.RuleBehavior
    private let formatV: P.RuleFormat
    private let holder: StrategyHolder
    private let fetcherV: Fetcher<RuleStrategy>
    private let serialV: UInt64 = P.NextProviderSerial()

    public func Serial(): UInt64 {
        return serialV
    }

    public init(name: String, behavior: P.RuleBehavior, format: P.RuleFormat, interval: Duration,
        vehicle: P.Vehicle, payload: Array<String>, parse: common.ParseRuleFunc) {
        this.behaviorV = behavior
        this.formatV = format
        let holderLocal = StrategyHolder(NewStrategy(behavior, parse))
        if (payload.size > 0) { // using as fallback rules
            holderLocal.set(RulesParseInline(payload, holderLocal.get()))
        }
        this.holder = holderLocal
        let selfHolder = SelfHolder()
        this.fetcherV = Fetcher<RuleStrategy>(name, interval, vehicle, None,
            { buf: Array<Byte> =>
                match (TryLoadOrBuildImage(name, behavior, format, vehicle, buf)) {
                    case Some(img) =>
                        if (behavior == P.RuleBehavior.Domain) {
                            let ds: RuleStrategy = DomainImageStrategy(img)
                            return ds
                        }
                        let ips: RuleStrategy = IPCidrImageStrategy(img)
                        return ips
                    case None =>
                        return RulesParse(buf, NewStrategy(behavior, parse), format)
                }
            },
            { strategy: RuleStrategy =>
                holderLocal.set(strategy)
                if (let Some(t) <- GetTunnel()) {
                    if (let Some(p) <- selfHolder.v) {
                        t.RuleUpdateCallback().Emit(p)
                    }
                }
            })
        // 全部字段已初始化，此刻起 this 可被引用
        selfHolder.v = Some(this)
    }

    public func Name(): String {
        return fetcherV.Name()
    }

    public func VehicleType(): P.VehicleType {
        return fetcherV.VehicleType()
    }

    public func Type(): P.ProviderType {
        return P.ProviderType.Rule
    }

    public func Behavior(): P.RuleBehavior {
        return behaviorV
    }

    public func Count(): Int64 {
        return holder.withCurrent<Int64>({ s: RuleStrategy => s.Count() })
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): Bool {
        return holder.withCurrent<Bool>({ s: RuleStrategy => s.Match(metadata, helper) })
    }

    public func Strategy(): Any {
        return holder.get()
    }

    public func Format(): P.RuleFormat {
        return formatV
    }

    public func Initial(): Unit {
        fetcherV.Initial()
    }

    public func Update(): Unit {
        fetcherV.Update()
    }

    // MarshalJSON：RESTFUL API providerForApi（批 31 补齐）。
    public func MarshalJSON(): Array<Byte> {
        let m = HashMap<String, Any>()
        m.add("behavior", behaviorV.toString())
        m.add("format", formatV.toString())
        m.add("name", Name())
        m.add("ruleCount", Count())
        m.add("type", Type().toString())
        m.add("vehicleType", VehicleType().toString())
        m.add("updatedAt", fetcherV.UpdatedAt().toUnixTimeStamp().toMilliseconds())
        return json.Marshal(m).toArray()
    }

    public func Close(): Unit {
        fetcherV.Close()
        fetcherV.AwaitStopped()
        holder.retireCurrent(behaviorV)
    }

    public func Closed(): Bool {
        return fetcherV.Closed()
    }
}

// === InlineProvider ===

public class InlineProvider <: P.RuleProvider {
    private let nameV: String
    private let behaviorV: P.RuleBehavior
    private let strategyV: RuleStrategy
    private let payloadV: Array<String>
    private var updateAtV: DateTime
    private let serialV: UInt64 = P.NextProviderSerial()

    public init(name: String, behavior: P.RuleBehavior, payload: Array<String>, parse: common.ParseRuleFunc) {
        this.nameV = name
        this.behaviorV = behavior
        this.payloadV = payload
        this.updateAtV = DateTime.now()
        var s: RuleStrategy = NewStrategy(behavior, parse)
        s = RulesParseInline(payload, s)
        this.strategyV = s
    }

    public func Name(): String {
        return nameV
    }

    public func VehicleType(): P.VehicleType {
        return P.VehicleType.Inline
    }

    public func Type(): P.ProviderType {
        return P.ProviderType.Rule
    }

    public func Behavior(): P.RuleBehavior {
        return behaviorV
    }

    public func Count(): Int64 {
        return strategyV.Count()
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): Bool {
        return strategyV.Match(metadata, helper)
    }

    public func Strategy(): Any {
        return strategyV
    }

    public func Initial(): Unit {
    }

    public func Update(): Unit {
        // make api update happy
        updateAtV = DateTime.now()
    }

    // Close：内联 provider 没有后台纤程（无 fetcher、无 healthcheck），空实现即可——
    // 接口的意义在于让调用方**无条件**关，不必先判类型（任务 #114）。
    public func Close(): Unit {
    }

    // Closed：无后台纤程 ⇒ 恒 true。**因此它不能当"已停"的证据用**（回归面别拿内联 provider
    // 断言 Closed 来验 closeStale 生效，只有 RuleSetProvider 才有区分度）。
    public func Closed(): Bool {
        return true
    }

    public func Serial(): UInt64 {
        return serialV
    }

    public func Payload(): Array<String> {
        return payloadV
    }

    public func UpdatedAt(): DateTime {
        return updateAtV
    }

    // MarshalJSON：RESTFUL API providerForApi（批 31 补齐；payload 含内联规则）。
    public func MarshalJSON(): Array<Byte> {
        let m = HashMap<String, Any>()
        m.add("behavior", behaviorV.toString())
        m.add("name", nameV)
        m.add("ruleCount", Count())
        m.add("type", Type().toString())
        m.add("vehicleType", VehicleType().toString())
        m.add("updatedAt", updateAtV.toUnixTimeStamp().toMilliseconds())
        m.add("payload", payloadV)
        return json.Marshal(m).toArray()
    }
}

// === 解析 ===

// RulesParse 对齐 Go rulesParse：Text/Yaml 逐行 Insert；Mrs 走 zstd fail-fast。
public func RulesParse(buf: Array<Byte>, strategy: RuleStrategy, format: P.RuleFormat): RuleStrategy {
    strategy.Reset()
    if (format == P.RuleFormat.MrsRule) {
        return RulesMrsParse(buf, strategy)
    }

    let text = String.fromUtf8(buf)
    var headBuf = StringBuilder() // YamlRule 的 payload 头累积
    var headStr = "" // 已确认的头（含换行）
    var s: Int64 = 0
    let lines = text.split("\n")
    while (s < lines.size) {
        let line = lines[s]
        s += 1
        var str = ""
        match (format) {
            case P.RuleFormat.TextRule =>
                str = line.trimAscii()
                if (str.size == 0) {
                    continue
                }
                if (str[0] == b'#') { // comment
                    continue
                }
                if (str.startsWith("//")) { // comment in Premium core
                    continue
                }
            case P.RuleFormat.YamlRule =>
                let trimLine = line.trimAscii()
                if (trimLine.size == 0) {
                    continue
                }
                if (trimLine[0] == b'#') { // comment
                    continue
                }
                if (headStr == "") {
                    // 寻找 payload 头
                    headBuf.append(line)
                    headBuf.append("\n")
                    let test = headBuf.toString() + "  - ''" // a test line
                    if (hasYamlPayloadHead(test)) {
                        headStr = headBuf.toString()
                    } else {
                        headBuf = StringBuilder()
                    }
                    continue
                }

                // 解析 payload 体
                str = extractYamlRule(headStr + line + "\n")
            case _ =>
                throw IllegalArgumentException(ErrInvalidFormatMsg)
        }

        if (str == "") {
            continue
        }

        strategy.Insert(str)
    }

    strategy.FinishInsert()
    return strategy
}

// RulesParseInline 对齐 Go rulesParseInline。
public func RulesParseInline(rs: Array<String>, strategy: RuleStrategy): RuleStrategy {
    strategy.Reset()
    for (r in rs) {
        if (r != "") {
            strategy.Insert(r)
        }
    }
    strategy.FinishInsert()
    return strategy
}

// RulesMrsParse 对齐 Go rulesMrsParse；zstd 未移植 fail-fast。
public func RulesMrsParse(_: Array<Byte>, strategy: RuleStrategy): RuleStrategy {
    if (strategy is MrsRuleStrategy) {
        throw UnsupportedException("mrs rule-set is zstd-compressed: std 无 zstd 解压库（压缩组件未移植）")
    }
    throw IllegalArgumentException(ErrInvalidFormatMsg)
}

// ConvertToMrs 对齐 Go ConvertToMrs：
//   - format == MrsRule：DumpMrs 导出 TextRule 文本行（无压缩，完整支持）；
//   - 其余 format：需 zstd 编码器，fail-fast。
public func ConvertToMrs(buf: Array<Byte>, behavior: P.RuleBehavior, format: P.RuleFormat, w: io.Writer): Unit {
    var strategy: RuleStrategy = NewStrategy(behavior, throwParse)
    strategy = RulesParse(buf, strategy, format)
    if (strategy.Count() == 0) {
        throw IllegalArgumentException("empty rule")
    }
    if (strategy is MrsRuleStrategy) {
        let s = (strategy as MrsRuleStrategy).getOrThrow()
        if (format == P.RuleFormat.MrsRule) { // export to TextRule
            s.DumpMrs({ key =>
                let bytes = (key + "\n").toArray()
                let (_, err) = w.Write(bytes, 0, bytes.size)
                if (err.isSome()) {
                    return false
                }
                return true
            })
            return
        }
        throw UnsupportedException("zstd compression not supported yet: std 无压缩库（压缩组件未移植）")
    }
    throw IllegalArgumentException(ErrInvalidFormatMsg)
}

// throwParse：ConvertToMrs 不解析 classical 规则（其非 MrsRuleStrategy，不会触达解析）。
func throwParse(_: String, _: String, _: String, _: Array<String>,
    _: HashMap<String, Array<constant.Rule>>): constant.Rule {
    throw IllegalArgumentException("parse function not provided")
}

// hasYamlPayloadHead：测试文本可解析且含非空 rules/payload 列表。
func hasYamlPayloadHead(test: String): Bool {
    try {
        let v = yaml.Unmarshal(test)
        if (v is HashMap<String, Any>) {
            let m = (v as HashMap<String, Any>).getOrThrow()
            if (nonEmptyList(m.get("rules")) || nonEmptyList(m.get("payload"))) {
                return true
            }
        }
        return false
    } catch (e: Exception) {
        return false
    }
}

func nonEmptyList(v: Option<Any>): Bool {
    if (let Some(x) <- v) {
        if (x is ArrayList<Any>) {
            return (x as ArrayList<Any>).getOrThrow().size > 0
        }
    }
    return false
}

// extractYamlRule：提取 rules[0]/payload[0]（payload 优先），无则返回 ""。
func extractYamlRule(text: String): String {
    try {
        let v = yaml.Unmarshal(text)
        if (!(v is HashMap<String, Any>)) {
            return ""
        }
        let m = (v as HashMap<String, Any>).getOrThrow()
        var str = ""
        if (let Some(rules) <- m.get("rules")) {
            if (rules is ArrayList<Any>) {
                let a = (rules as ArrayList<Any>).getOrThrow()
                if (a.size > 0) {
                    let e0 = (a.get(0)).getOrThrow()
                    if (e0 is String) {
                        str = (e0 as String).getOrThrow()
                    }
                }
            }
        }
        if (let Some(payload) <- m.get("payload")) {
            if (payload is ArrayList<Any>) {
                let a = (payload as ArrayList<Any>).getOrThrow()
                if (a.size > 0) {
                    let e0 = (a.get(0)).getOrThrow()
                    if (e0 is String) {
                        str = (e0 as String).getOrThrow()
                    }
                }
            }
        }
        return str
    } catch (e: Exception) {
        return ""
    }
}

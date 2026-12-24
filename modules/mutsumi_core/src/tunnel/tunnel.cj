package mutsumi_core.tunnel

// 对照 mihomo tunnel/tunnel.go（mode.go/status.go 见 constant/tunnel.cj 与本包 status.cj）。
// 差异：
//   - TCPIn/UDPIn（Deprecated fan-in 队列）[-] 未移植：上游仅剩兼容注释，
//     无外部调用方；
//   - Go sync.RWMutex configMux → std.sync.Mutex（同线程可重入 + 递归计数、跨线程互斥正常，
//     匹配读重入语义；仓内探针 tools/refactor-gate/stage/mux180.cj 复验，#107 定案）；
//   - Go 包级 var 收敛到 tunnelState 实例 + configMux 保护；
//   - Go match() → matchRules()（match 是 Cangjie 关键字，pitfall #35）；
//     无标签 continue 的多层规则扫描重构为 ScanOutcome 枚举 + scanRules（Step3-② 后不带锁）；
//   - Go peekMutex「主线程 lock、嗅探线程 unlock」不可直译（std.sync.Mutex
//     属主校验 + 同线程重入，跨线程 unlock 抛 IllegalSynchronizationStateException 且不放锁，
//     tools/refactor-gate/stage/mux180.cj 实证）→ PeekHandoff 单向交接原语；
//   - retry 泛型化：ft 返回 (Option<T>, Option<Exception>)（Cangjie 无零值）；
//   - 读侧快照的**代际** [-]：ResolveMetadata 在入口 load 一次快照并下传，故 Rematch 重扫看
//     同一代规则表；上游 Go 逐轮读 live 表 ⇒ 拨号途中落地的 PUT /configs 会被本轮看到，
//     此处只对下一条连接生效（verify/src/t_matchlock189.cj §3 按新语义钉）；
//   - proxies["DIRECT"]/["GLOBAL"] 未注册时返回错误（Go 依赖 hub 预置，
//     空值将空指针；MiaoMeng 显式报错防 None 解包）。

import std.collection.{ArrayList, HashMap, ReadOnlyList, ReadOnlyMap}
import std.sync.{Mutex, AtomicReference, Condition}

import mutsumi_base.common.atomic
import mutsumi_base.common.context
import mutsumi_base.common.mmap.MRuleRegistry
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.utils
import mutsumi_core.component.loopback
import mutsumi_core.component.nat
import mutsumi_core.component.process
import mutsumi_core.component.proxydialer
import mutsumi_core.component.resolver
import mutsumi_core.component.slowdown
import mutsumi_core.component.sniffer
import mutsumi_contract.constant
import mutsumi_contract.constant.features
import mutsumi_contract.constant.provider as P
import mutsumi_contract.context.ConnContext
import mutsumi_log.log.{Debugln, Infoln, Warnln}
import mutsumi_core.tunnel.statistic

let queueCapacity: Int64 = 64 // chan capacity tcpQueue and udpQueue
let senderCapacity: Int64 = 128 // chan capacity of PacketSender

// tunnelState：configMux 保护的全局配置态（对照 Go 包级 var 块）。
internal class tunnelState {
    var rules: Array<constant.Rule> = Array<constant.Rule>()
    var listeners: HashMap<String, constant.InboundListener> = HashMap<String, constant.InboundListener>()
    var subRules: HashMap<String, Array<constant.Rule>> = HashMap<String, Array<constant.Rule>>()
    var proxies: HashMap<String, constant.Proxy> = HashMap<String, constant.Proxy>()
    var providers: HashMap<String, P.ProxyProvider> = HashMap<String, P.ProxyProvider>()
    var ruleProviders: HashMap<String, P.RuleProvider> = HashMap<String, P.RuleProvider>()

    // Outbound Rule
    var mode: constant.TunnelMode = constant.TunnelMode.Rule

    var snifferDispatcher: Option<sniffer.Dispatcher> = None
    var sniffingEnable: Bool = false
}

let state = tunnelState()
let configMux = Mutex()
let natTable = nat.New()
let statusEnum = atomic.NewInt32Enum<TunnelStatus>(TunnelStatus.Suspend)
let findProcessModeEnum = atomic.NewInt32Enum<process.FindProcessMode>(process.FindProcessMode.FindProcessStrict)
let ruleUpdateCallback = utils.Callback<P.RuleProvider>()
let udpTimeoutMs: Int64 = 60 * 1000 // default timeout for UDP session（对照 Go 60s）

let udpInitMutex = Mutex()
var udpQueues: Array<packetQueue> = Array<packetQueue>(0, { _ => packetQueue(1) })
var udpInitialized = false

// ---- RuntimeSnapshot（计划内 Step 3-② 骨架）----
//
// configMux 保护的那份配置态的**不可变快照**：读侧从此只需一次原子 load，写侧仍在原锁内换表、
// 出锁前顺手拍下这一代。本批只立对象与双写，把热路径五次取锁换成一次 load 是后续子步（#174）。
//
// 只读性的真口径（1.0.6 实测，别照抄教科书）：
//   - std.collection 里没有 Vec/Vector，只读载体是 ReadOnlyList/ReadOnlyMap/ReadOnlySet **接口**；
//     HashMap 可直接上转型（零拷贝），实测字段声明成 ReadOnlyMap 后 .remove() 在编译期被拒。
//   - Array **不能**上转型成 ReadOnlyList，而且 `let` 字段挡不住就地写（实测 s.a[0] = x 编译通过）
//     ⇒ 规则表用 ArrayList 拷一份换类型。拷贝顺带斩断"拿到数组就地改 ⇒ 污染全局"这条老坑
//     （Array 赋值共享元素存储，features.md PROBE K）。
public class RuntimeSnapshot {
    private let snapRules: ReadOnlyList<constant.Rule>
    private let snapSubRules: ReadOnlyMap<String, Array<constant.Rule>>
    private let snapProxies: ReadOnlyMap<String, constant.Proxy>
    private let snapProviders: ReadOnlyMap<String, P.ProxyProvider>
    private let snapRuleProviders: ReadOnlyMap<String, P.RuleProvider>
    private let snapListeners: ReadOnlyMap<String, constant.InboundListener>
    private let snapMode: constant.TunnelMode
    private let snapDispatcher: Option<sniffer.Dispatcher>
    private let snapSniffing: Bool

    init(rules!: ReadOnlyList<constant.Rule>, subRules!: ReadOnlyMap<String, Array<constant.Rule>>,
        proxies!: ReadOnlyMap<String, constant.Proxy>, providers!: ReadOnlyMap<String, P.ProxyProvider>,
        ruleProviders!: ReadOnlyMap<String, P.RuleProvider>,
        listeners!: ReadOnlyMap<String, constant.InboundListener>, mode!: constant.TunnelMode,
        dispatcher!: Option<sniffer.Dispatcher>, sniffing!: Bool) {
        this.snapRules = rules
        this.snapSubRules = subRules
        this.snapProxies = proxies
        this.snapProviders = providers
        this.snapRuleProviders = ruleProviders
        this.snapListeners = listeners
        this.snapMode = mode
        this.snapDispatcher = dispatcher
        this.snapSniffing = sniffing
    }

    public static func empty(): RuntimeSnapshot {
        return RuntimeSnapshot(rules: ArrayList<constant.Rule>(),
            subRules: HashMap<String, Array<constant.Rule>>(),
            proxies: HashMap<String, constant.Proxy>(),
            providers: HashMap<String, P.ProxyProvider>(),
            ruleProviders: HashMap<String, P.RuleProvider>(),
            listeners: HashMap<String, constant.InboundListener>(),
            mode: constant.TunnelMode.Rule, dispatcher: None, sniffing: false)
    }

    // 热路径读侧：只有查找与计数，交出的是 Option 引用，不给裸容器。
    public func ruleCount(): Int64 {
        return snapRules.size
    }

    public func ruleAt(i: Int64): Option<constant.Rule> {
        if (i < 0 || i >= snapRules.size) {
            return None
        }
        return Some(snapRules[i])
    }

    public func lookupProxy(name: String): Option<constant.Proxy> {
        return snapProxies.get(name)
    }

    public func lookupProvider(name: String): Option<P.ProxyProvider> {
        return snapProviders.get(name)
    }

    public func lookupRuleProvider(name: String): Option<P.RuleProvider> {
        return snapRuleProviders.get(name)
    }

    public func lookupListener(name: String): Option<constant.InboundListener> {
        return snapListeners.get(name)
    }

    public func subRuleCount(name: String): Int64 {
        return match (snapSubRules.get(name)) {
            case Some(v) => v.size
            case None => -1
        }
    }

    public func subRuleAt(name: String, i: Int64): Option<constant.Rule> {
        return match (snapSubRules.get(name)) {
            case Some(v) =>
                if (i < 0 || i >= v.size) {
                    None
                } else {
                    Some(v[i])
                }
            case None => None
        }
    }

    public func mode(): constant.TunnelMode {
        return snapMode
    }

    public func sniffing(): Bool {
        return snapSniffing
    }

    // dispatcherEnabled：快照里那份 dispatcher 的开关位。**故意不用"是否 Some"当判据**——
    // 上一张面的收尾会把 dispatcher 留成 Some(disabled)，presence 位在套跑序里是恒真的（坑 622），
    // 只有翻转位能证明"这一代确实把 UpdateSniffer 的结果带出来了"。
    public func dispatcherEnabled(): Bool {
        return match (snapDispatcher) {
            case Some(d) => d.Enable()
            case None => false
        }
    }

    // dispatcher：这一代的嗅探器实例。交出的共享对象本身不受 configMux 保护（与旧路径同），
    // 快照只保证"取到哪一代"，不复制嗅探器。
    public func dispatcher(): Option<sniffer.Dispatcher> {
        return snapDispatcher
    }

    // subRuleList：命中的子规则表本体。扫描循环靠它把"查子表"降成一次哈希查找，
    // 否则每个规则元素都要走 subRuleAt 的查表 + 越界判定，比省下的锁还贵。
    public func subRuleList(name: String): Option<Array<constant.Rule>> {
        return snapSubRules.get(name)
    }

    // ---- 注册表容器面（ctl / 面板 / reload 的冷路径；热路径一律走 lookupProxy、ruleAt）----
    //
    // 交出的是**键值拷贝**而不是 state 里那张 live map。安全性依据：写侧只整体换表、从不就地改
    // 这些映射（现账：state.providers / state.ruleProviders / state.listeners / state.subRules 的
    // 就地写为 0 处，全部走 Update*）⇒ 对只读调用方看"这一代"与看"取锁后的 live map"等价，
    // 而拷贝顺带让调用方再也改不到配置态（对照 features.md PROBE K：Array 赋值共享元素存储）。
    // 四张表各写一遍而不抽泛型助手：HashMap 的键约束是 Hashable，抽助手要把约束写进签名，
    // 而这里没有可复用的第二处调用者。
    public func proxiesMap(): HashMap<String, constant.Proxy> {
        let out = HashMap<String, constant.Proxy>()
        for (k in snapProxies.keys()) {
            match (snapProxies.get(k)) {
                case Some(v) =>
                    out.add(k, v)
                case None =>
                    ()
            }
        }
        return out
    }

    public func providersMap(): HashMap<String, P.ProxyProvider> {
        let out = HashMap<String, P.ProxyProvider>()
        for (k in snapProviders.keys()) {
            match (snapProviders.get(k)) {
                case Some(v) =>
                    out.add(k, v)
                case None =>
                    ()
            }
        }
        return out
    }

    public func ruleProvidersMap(): HashMap<String, P.RuleProvider> {
        let out = HashMap<String, P.RuleProvider>()
        for (k in snapRuleProviders.keys()) {
            match (snapRuleProviders.get(k)) {
                case Some(v) =>
                    out.add(k, v)
                case None =>
                    ()
            }
        }
        return out
    }

    public func listenersMap(): HashMap<String, constant.InboundListener> {
        let out = HashMap<String, constant.InboundListener>()
        for (k in snapListeners.keys()) {
            match (snapListeners.get(k)) {
                case Some(v) =>
                    out.add(k, v)
                case None =>
                    ()
            }
        }
        return out
    }

    // rulesArray：规则表拷贝。快照侧已是 ArrayList（与调用方传入的 Array 解耦），这里再出一份
    // Array 只为保住旧 Rules() 的返回型；面板逐条渲染本就是 O(规则数)，拷贝与遍历同阶。
    public func rulesArray(): Array<constant.Rule> {
        let n = snapRules.size
        return Array<constant.Rule>(n, { i => snapRules[i] })
    }

    // 冷路径枚举面（ctl 侧对拍/面板用；每次付一份键拷贝，热路径不许调）。
    public func proxyNames(): ArrayList<String> {
        let out = ArrayList<String>()
        for (k in snapProxies.keys()) {
            out.add(k)
        }
        return out
    }

    public func providerNames(): ArrayList<String> {
        let out = ArrayList<String>()
        for (k in snapProviders.keys()) {
            out.add(k)
        }
        return out
    }

    public func ruleProviderNames(): ArrayList<String> {
        let out = ArrayList<String>()
        for (k in snapRuleProviders.keys()) {
            out.add(k)
        }
        return out
    }

    public func listenerNames(): ArrayList<String> {
        let out = ArrayList<String>()
        for (k in snapListeners.keys()) {
            out.add(k)
        }
        return out
    }

    public func subRuleNames(): ArrayList<String> {
        let out = ArrayList<String>()
        for (k in snapSubRules.keys()) {
            out.add(k)
        }
        return out
    }
}

private let CURRENT = AtomicReference<RuntimeSnapshot>(RuntimeSnapshot.empty())

// currentSnapshot：读侧唯一入口。硬规则——每"操作"（一条 TCP 连接选路 / 一个 UDP 会话）最多 load
// 一次，快照作参数沿调用链下传，被调函数内不许再取。
// Step3-② 已接入：选路链（ResolveMetadata → matchRules → scanOnce → scanRules → directOrError）
// 只在入口 load 一次；注册表访问器（Rules/ProxiesFn/ProvidersFn/RuleProvidersFn/Listeners/
// currentMode/currentDispatcher/sniffingActive/IsSniffing）也改走快照，configMux 现只剩六处写侧
// （UpdateRules/UpdateProxies/UpdateListeners/UpdateSniffer/SetMode/SetSniffing）——写侧必须继续
// 持锁，它保证的是"换表 + 拍快照"这一代拼装不撕裂。
public func currentSnapshot(): RuntimeSnapshot {
    return CURRENT.load()
}

// publishSnapshot：写侧唯一入口。swap 拿回上一代——快照不拥有活跃资源，上一代只是交给 retire 的句柄，
// 本批无资源可回收（红线③：数据面内部禁跨进程 IPC，retire 也留在同进程）。
public func publishSnapshot(next: RuntimeSnapshot): RuntimeSnapshot {
    return CURRENT.swap(next)
}

// snapNowLocked：在**当前 configMux 临界区内**为 st 拍一张快照。锁内只多一次引用拷贝与规则表的
// O(规则数) 指针数组拷贝（µs 级）；把拼装搬到锁外会跨代撕裂，一致性比这点拷贝贵。
func snapNowLocked(st: tunnelState): RuntimeSnapshot {
    return RuntimeSnapshot(rules: ArrayList<constant.Rule>(st.rules), subRules: st.subRules,
        proxies: st.proxies, providers: st.providers, ruleProviders: st.ruleProviders,
        listeners: st.listeners, mode: st.mode, dispatcher: st.snifferDispatcher,
        sniffing: st.sniffingEnable)
}

// ---- Tunnel 实例 ----

public class TunnelImpl <: constant.Tunnel & P.Tunnel & proxydialer.Tunnel {
    public init() {
    }

    public func HandleTCPConn(conn: net.Conn, metadata: constant.Metadata): Unit {
        let connCtx = ConnContext(conn, metadata)
        handleTCPConn(connCtx)
    }

    public func HandleUDPPacket(packet: constant.UDPPacket, metadata: constant.Metadata): Unit {
        udpInitMutex.lock()
        if (!udpInitialized) {
            initUDP()
            udpInitialized = true
        }
        udpInitMutex.unlock()

        let packetAdapter = constant.NewPacketAdapter(packet, metadata)
        let key = packetAdapter.Key()

        let hash = utils.MapHash(key)
        let queueNo = Int64(hash % UInt64(udpQueues.size))

        if (!udpQueues[queueNo].tryPush(packetAdapter)) {
            packet.Drop()
        }
    }

    public func NatTable(): constant.NatTableT {
        return natTable
    }

    public func Proxies(): HashMap<String, constant.Proxy> {
        return ProxiesFn()
    }

    public func Providers(): HashMap<String, P.ProxyProvider> {
        return ProvidersFn()
    }

    public func RuleProviders(): HashMap<String, P.RuleProvider> {
        return RuleProvidersFn()
    }

    public func RuleUpdateCallback(): utils.Callback<P.RuleProvider> {
        return ruleUpdateCallback
    }
}

public let Tunnel = TunnelImpl()

// ---- 状态机 ----

public func OnSuspend(): Unit {
    statusEnum.Store(TunnelStatus.Suspend)
}

public func OnInnerLoading(): Unit {
    statusEnum.Store(TunnelStatus.Inner)
}

public func OnRunning(): Unit {
    statusEnum.Store(TunnelStatus.Running)
}

public func Status(): TunnelStatus {
    return statusEnum.Load()
}

public func SetSniffing(b: Bool): Unit {
    let disp = currentDispatcher()
    match (disp) {
        case Some(d) =>
            if (d.Enable()) {
                configMux.lock()
                state.sniffingEnable = b
                let snap = snapNowLocked(state)
                configMux.unlock()
                publishSnapshot(snap)
            }
        case None =>
            ()
    }
}

public func IsSniffing(): Bool {
    return currentSnapshot().sniffing()
}

// ---- 注册表 ----

// Rules return all rules
public func Rules(): Array<constant.Rule> {
    return currentSnapshot().rulesArray()
}

public func Listeners(): HashMap<String, constant.InboundListener> {
    return currentSnapshot().listenersMap()
}

// UpdateRules handle update rules
public func UpdateRules(newRules: Array<constant.Rule>, newSubRule: HashMap<String, Array<constant.Rule>>,
    rp: HashMap<String, P.RuleProvider>): Unit {
    configMux.lock()
    state.rules = newRules
    state.ruleProviders = rp
    state.subRules = newSubRule
    let snap = snapNowLocked(state)
    configMux.unlock()
    publishSnapshot(snap)
}

// ClearRuleProviders 仅清空规则 provider 表（停止路径用，不重置规则/其它 globals）。
public func ClearRuleProviders(): Unit {
    configMux.lock()
    state.ruleProviders = HashMap<String, P.RuleProvider>()
    let snap = snapNowLocked(state)
    configMux.unlock()
    publishSnapshot(snap)
}

func ProxiesFn(): HashMap<String, constant.Proxy> {
    return currentSnapshot().proxiesMap()
}

// Proxies return all proxies
public func Proxies(): HashMap<String, constant.Proxy> {
    return ProxiesFn()
}

func ProvidersFn(): HashMap<String, P.ProxyProvider> {
    return currentSnapshot().providersMap()
}

// Providers return all compatible providers
public func Providers(): HashMap<String, P.ProxyProvider> {
    return ProvidersFn()
}

func RuleProvidersFn(): HashMap<String, P.RuleProvider> {
    return currentSnapshot().ruleProvidersMap()
}

// RuleProviders return all loaded rule providers
public func RuleProviders(): HashMap<String, P.RuleProvider> {
    return RuleProvidersFn()
}

// UpdateProxies handle update proxies
public func UpdateProxies(newProxies: HashMap<String, constant.Proxy>, newProviders: HashMap<String, P.ProxyProvider>): Unit {
    configMux.lock()
    state.proxies = newProxies
    state.providers = newProviders
    let snap = snapNowLocked(state)
    configMux.unlock()
    publishSnapshot(snap)
}

public func UpdateListeners(newListeners: HashMap<String, constant.InboundListener>): Unit {
    configMux.lock()
    state.listeners = newListeners
    let snap = snapNowLocked(state)
    configMux.unlock()
    publishSnapshot(snap)
}

public func UpdateSniffer(dispatcher: sniffer.Dispatcher): Unit {
    configMux.lock()
    state.snifferDispatcher = Some(dispatcher)
    state.sniffingEnable = dispatcher.Enable()
    let snap = snapNowLocked(state)
    configMux.unlock()
    publishSnapshot(snap)
}

// ---- Mode / FindProcessMode ----

func currentMode(): constant.TunnelMode {
    return currentSnapshot().mode()
}

// Mode return current mode
public func Mode(): constant.TunnelMode {
    return currentMode()
}

// SetMode change the mode of tunnel
public func SetMode(m: constant.TunnelMode): Unit {
    configMux.lock()
    state.mode = m
    let snap = snapNowLocked(state)
    configMux.unlock()
    publishSnapshot(snap)
}

public func FindProcessMode(): process.FindProcessMode {
    return findProcessModeEnum.Load()
}

// SetFindProcessMode replace SetAlwaysFindProcess
public func SetFindProcessMode(mode: process.FindProcessMode): Unit {
    findProcessModeEnum.Store(mode)
}

// NatTable return nat table
public func NatTable(): constant.NatTableT {
    return natTable
}

func isHandle(t: constant.Type): Bool {
    let st = statusEnum.Load()
    return st == TunnelStatus.Running || (st == TunnelStatus.Inner && t == constant.Type.INNER)
}

func currentDispatcher(): Option<sniffer.Dispatcher> {
    return currentSnapshot().dispatcher()
}

func sniffingActive(): Bool {
    // 与旧表达式同判据：开关位 + 有 dispatcher + 该 dispatcher 自己开着。
    let snap = currentSnapshot()
    return snap.sniffing() && snap.dispatcherEnabled()
}

// ---- Metadata 预处理 ----

// FixMetadata：先 unmap DstIP，再把 Host 中的 IP 字符串迁移到 DstIP
// （对照 Go fixMetadata；公开供 verify 测试）。
public func FixMetadata(metadata: constant.Metadata): Unit {
    // first unmap dstIP
    metadata.DstIP = metadata.DstIP.Unmap()
    // handle IP string on host
    match (netip.ParseAddr(metadata.Host)) {
        case Some(ip) =>
            metadata.DstIP = ip.Unmap()
            metadata.Host = ""
        case None =>
            ()
    }
}

func needLookupIP(metadata: constant.Metadata): Bool {
    return resolver.MappingEnabled() && metadata.Host == "" && metadata.DstIP.IsValid()
}

// PreHandleMetadata：enhanced-mode 预处理（fake-ip 回查 / redir-host hosts
// 回查 / 域名映射）（对照 Go preHandleMetadata；公开供 verify 测试）。
public func PreHandleMetadata(metadata: constant.Metadata): Option<Exception> {
    // preprocess enhanced-mode metadata
    if (needLookupIP(metadata)) {
        let (host, exist) = resolver.FindHostByIP(metadata.DstIP)
        if (exist) {
            metadata.Host = host
            metadata.DNSMode = constant.DNSMode.DNSMapping
            if (resolver.IsFakeIP(metadata.DstIP)) {
                // only clear dstIP if it is confirmed to be a fake IP
                metadata.DstIP = netip.Addr()
                metadata.DNSMode = constant.DNSMode.DNSFakeIP
            } else {
                let (node, ok) = resolver.DefaultHosts.Search(host, false)
                if (ok) {
                    // redir-host should lookup the hosts
                    let (dstIP, _) = resolver.RandIP(node.getOrThrow())
                    metadata.DstIP = dstIP
                } else if (node.isSome() && node.getOrThrow().IsDomain) {
                    metadata.Host = node.getOrThrow().Domain
                }
            }
        } else if (resolver.IsFakeIP(metadata.DstIP)) {
            return Some(Exception("fake DNS record ${metadata.DstIP.toString()} missing"))
        }
    } else {
        let (node, ok) = resolver.DefaultHosts.Search(metadata.Host, true)
        if (ok) {
            // try use domain mapping
            metadata.Host = node.getOrThrow().Domain
        }
    }
    return None
}

// ---- ResolveMetadata ----

// ResolveStateHolder：Go 闭包捕获的 resolved / attemptProcessLookup 可变局部
// （spawn 闭包不可捕获 var，pitfall #24/#56 → holder 类）。
class ResolveStateHolder {
    var resolved: Bool = false
    var attemptProcessLookup: Bool = true
}

// baseName：Go filepath.Base 语义（末段去尾斜杠；空串 "."，全斜杠 "/"）。
func baseName(p: String): String {
    if (p == "") {
        return "."
    }
    var end = p.size
    while (end > 0 && p[end - 1] == 0x2F) { // '/'
        end -= 1
    }
    if (end == 0) {
        return "/"
    }
    var start = end - 1
    while (start >= 0 && p[start] != 0x2F) {
        start -= 1
    }
    return p[(start + 1)..end]
}

// ResolveMetadata：SpecialProxy 直查 / Direct / Global / 规则匹配
// （对照 Go resolveMetadata；公开供 verify 测试）。
//
// Step3-② 读侧：整个操作只在入口取**一次** currentSnapshot()，其后的查表、判模式、
// 规则扫描全部吃这一代快照（snap 沿调用链下传，被调函数内不再 load）。改前这里是
// 五次取 configMux（SpecialProxy 查表 + checkPassRuleFn + currentMode + DIRECT/GLOBAL
// 查表 + matchRules 里 scanOnce 每轮一次），Rematch 重扫还会把取锁次数乘上轮数。
// 一致性收益顺带：一次选路不会跨代（旧路径中途 reload 会让 mode 与 proxies 来自不同代）。
public func ResolveMetadata(metadata: constant.Metadata): (Option<constant.Proxy>, Option<constant.Rule>, Option<Exception>) {
    let pinned = MRuleRegistry.PinAll()
    try {
        return resolveMetadataInner(metadata)
    } finally {
        MRuleRegistry.UnpinAll(pinned)
    }
}

func resolveMetadataInner(metadata: constant.Metadata): (Option<constant.Proxy>, Option<constant.Rule>, Option<Exception>) {
    let snap = currentSnapshot()
    if (metadata.SpecialProxy != "") {
        let pOpt = snap.lookupProxy(metadata.SpecialProxy)
        match (pOpt) {
            case Some(proxy) =>
                return (Some(proxy), None, None)
            case None =>
                return (None, None, Some(Exception("proxy ${metadata.SpecialProxy} not found")))
        }
    }

    let st = ResolveStateHolder()
    st.attemptProcessLookup = metadata.Type != constant.Type.INNER

    let (node, ok) = resolver.DefaultHosts.Search(metadata.Host, false)
    if (ok) {
        let (dstIP, _) = resolver.RandIP(node.getOrThrow())
        metadata.DstIP = dstIP
        st.resolved = true
    }

    let resolveIPFn = { =>
        if (!st.resolved && metadata.Host != "" && !metadata.Resolved()) {
            let (ctx, cancel) = context.WithTimeout(context.Background(), Duration.millisecond * resolver.DefaultDNSTimeout)
            let (ip, err) = resolver.ResolveIP(ctx, metadata.Host)
            if (err.isSome()) {
                Debugln("[DNS] resolve ${metadata.Host} error: ${err.getOrThrow().message}")
            } else {
                Debugln("[DNS] ${metadata.Host} --> ${ip.toString()}")
                metadata.DstIP = ip
            }
            cancel()
            st.resolved = true
        }
    }
    let findProcessFn = { =>
        if (st.attemptProcessLookup) {
            st.attemptProcessLookup = false
            if (!features.CMFA) {
                // normal check for process
                let (uid, path, err) = process.FindProcessName(metadata.NetWork.toString(), metadata.SrcIP, Int64(metadata.SrcPort))
                if (err.isSome()) {
                    Debugln("[Process] find process error for ${metadata.toString()}: ${err.getOrThrow().message}")
                } else {
                    // FindProcessName 降级实现 path 可能为空：Go Base("") == "."，
                    // 此处守卫保持 Process 为空串
                    if (path != "") {
                        metadata.Process = baseName(path)
                    }
                    metadata.ProcessPath = path
                    metadata.Uid = uid

                    let (pkg, pkgErr) = process.FindPackageName(metadata) // for android (not CMFA) package names
                    if (pkgErr.isNone()) {
                        metadata.Process = pkg
                    }
                }
            } else {
                // check package names
                let (pkg, pkgErr) = process.FindPackageName(metadata)
                if (pkgErr.isSome()) {
                    Debugln("[Process] find process error for ${metadata.toString()}: ${pkgErr.getOrThrow().message}")
                } else {
                    metadata.Process = pkg
                }
            }
        }
    }
    let checkPassRuleFn = { adapterName: String =>
        var hit = false
        let adapterOpt = snap.lookupProxy(adapterName)
        match (adapterOpt) {
            case Some(adapter) =>
                var aOpt: Option<constant.Proxy> = Some(adapter)
                while (aOpt.isSome() && !hit) {
                    let a = aOpt.getOrThrow()
                    if (a.Type() == constant.AdapterType.PassRule) {
                        hit = true
                    } else {
                        aOpt = a.Unwrap(metadata, false)
                    }
                }
            case None =>
                ()
        }
        hit
    }

    var helperFindProcess: Option<() -> Unit> = Some(findProcessFn)
    match (FindProcessMode()) {
        case process.FindProcessMode.FindProcessAlways =>
            findProcessFn()
            helperFindProcess = None
        case process.FindProcessMode.FindProcessOff =>
            helperFindProcess = None
        case _ =>
            ()
    }

    let helper = constant.RuleMatchHelper(Some(resolveIPFn), helperFindProcess, Some(checkPassRuleFn))

    match (snap.mode()) {
        case constant.TunnelMode.Direct =>
            let pOpt = snap.lookupProxy("DIRECT")
            match (pOpt) {
                case Some(p) =>
                    return (Some(p), None, None)
                case None =>
                    return (None, None, Some(Exception("proxy DIRECT not found")))
            }
        case constant.TunnelMode.Global =>
            let pOpt = snap.lookupProxy("GLOBAL")
            match (pOpt) {
                case Some(p) =>
                    return (Some(p), None, None)
                case None =>
                    return (None, None, Some(Exception("proxy GLOBAL not found")))
            }
        case _ =>
            return matchRules(snap, metadata, helper)
    }
    return (None, None, None) // 不可达
}

// ---- 规则匹配 ----

// ScanOutcome：Go match 的 labeled break/continue（GetRules 标签）重构为
// 单层扫描结果枚举。
enum ScanOutcome {
    Hit(constant.Proxy, constant.Rule) | Rematch(constant.Proxy, constant.Rule) | Miss
}

// matchRules：规则匹配主循环——Rematch 代理更新 metadata 后重扫，链上
// 同名环检测（对照 Go match；match 是关键字故改名，公开供 verify 测试）。
//
// #106（红线①「数据面不得持锁跨网络」）：Rematch 代理的 DialContext/Close 一律在扫描段之外做。
// 改前整个 while 循环连同拨号一起持锁，一台握手慢的 rematch 代理会把
// PUT /configs（UpdateRules/UpdateProxies）与所有并发连接的规则匹配全排在
// configMux 上——与 ssh.cj 的 #170 同族形状，母件 records/SSHLD-189-170.md。
// Step3-② 读侧接入后更强：扫描段本身也不再取锁，规则表/代理表都来自调用方下传的
// 这一代快照（每操作只在 ResolveMetadata 入口 load 一次），所以 Rematch 重扫的轮数
// 不再乘上取锁次数；带出快照的是 Proxy/Rule 的对象引用，reload 只整体换表不改这些对象。
public func matchRules(snap: RuntimeSnapshot, metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Option<constant.Proxy>, Option<constant.Rule>, Option<Exception>) {
    let rematchChain = ArrayList<String>() // 本轮调用的本地态，不跨线程，无须入锁
    while (true) {
        let step = scanOnce(snap, metadata, helper, rematchChain)
        match (step) {
            case MatchStep.Done(ret) =>
                return ret
            case MatchStep.MetaUpdate(rematchProxy, rematchRule) =>
                var connOpt: Option<constant.Conn> = None
                var dialErr: Option<Exception> = None
                try {
                    // not a real connection, just for metadata update
                    connOpt = Some(rematchProxy.DialContext(context.Background(), metadata))
                } catch (e: Exception) {
                    dialErr = Some(e)
                }
                if (connOpt.isSome()) {
                    connOpt.getOrThrow().Close()
                }
                if (dialErr.isSome()) {
                    Warnln("[Rule] rematch proxy ${rematchProxy.Name()} failed to update metadata: ${dialErr.getOrThrow().message}")
                    return (Some(rematchProxy), Some(rematchRule), None)
                }
                Debugln("[Rule] rematch proxy ${rematchProxy.Name()} update metadata to rematch-name=${metadata.RematchName} sub-rule=${metadata.SpecialRules}")
                // continue → 重扫（Rematch 代理已更新 metadata）
        }
    }
    return (None, None, None) // 不可达
}

// MatchStep：scanOnce 一轮扫描的产出。Done 表示结果已定（含 miss 的 DIRECT 兜底）；
// MetaUpdate 表示命中 Rematch 代理，**必须由调用方在锁外**拨号更新 metadata（#106）。
// 臂名刻意避开 `Dial`：S_lockdial 的 RE_DIAL 第一条腿是 `\bDial[A-Za-z_]*\s*\(`，
// 写成 `MatchStep.Dial(...)` 会被当成一个"持锁拨号站点"（批 187 实测，坑 639）。
enum MatchStep {
    Done((Option<constant.Proxy>, Option<constant.Rule>, Option<Exception>)) | MetaUpdate(constant.Proxy, constant.Rule)
}

// scanOnce：单轮扫描 + 环检测。读侧无锁（Step3-②）：所有查表都走下传的 snap。
func scanOnce(snap: RuntimeSnapshot, metadata: constant.Metadata, helper: constant.RuleMatchHelper, rematchChain: ArrayList<String>): MatchStep {
    return match (scanRules(snap, metadata, helper)) {
        case ScanOutcome.Miss =>
            MatchStep.Done(directOrError(snap))
        case ScanOutcome.Hit(proxy, rule) =>
            MatchStep.Done((Some(proxy), Some(rule), None))
        case ScanOutcome.Rematch(rematchProxy, rematchRule) =>
            if (rematchChain.contains(rematchProxy.Name())) {
                Warnln("[Rule] rematch cycle detected on ${rematchProxy.Name()}")
                MatchStep.Done((Some(rematchProxy), Some(rematchRule), None))
            } else {
                rematchChain.add(rematchProxy.Name())
                MatchStep.MetaUpdate(rematchProxy, rematchRule)
            }
    }
}

// directOrError：规则全部 miss 时的 DIRECT 兜底（Go 依赖 hub 预置 DIRECT，
// 缺失时返回错误防 None 解包）。
func directOrError(snap: RuntimeSnapshot): (Option<constant.Proxy>, Option<constant.Rule>, Option<Exception>) {
    let pOpt = snap.lookupProxy("DIRECT")
    match (pOpt) {
        case Some(p) =>
            return (Some(p), None, None)
        case None =>
            return (None, None, Some(Exception("proxy DIRECT not found")))
    }
}

// scanRules：单轮规则扫描（对照 Go match 的 GetRules 标签循环体）。Pass → 下一规则
// （Go continue GetRules）；Rematch 元素 → 上抛 Rematch；UDP 且原始 adapter 不支持 →
// 下一规则。规则表来源与旧 getRulesLocked 同判据：SpecialRules 命中子表即用子表，
// 否则用默认表；两张表都是快照里的只读载体，取值走索引以免逐元素查哈希。
func scanRules(snap: RuntimeSnapshot, metadata: constant.Metadata, helper: constant.RuleMatchHelper): ScanOutcome {
    let sub = snap.subRuleList(metadata.SpecialRules)
    match (sub) {
        case Some(_) =>
            Debugln("[Rule] use ${metadata.SpecialRules} rules")
        case None =>
            Debugln("[Rule] use default rules")
    }
    let total = match (sub) {
        case Some(v) => v.size
        case None => snap.ruleCount()
    }
    for (i in 0..total) {
        let rule = match (sub) {
            case Some(v) => v[i]
            case None => snap.ruleAt(i).getOrThrow()
        }
        let (matched, ada) = rule.Match(metadata, helper)
        if (!matched) {
            continue
        }
        let adapterOpt = snap.lookupProxy(ada)
        if (adapterOpt.isNone()) {
            continue
        }
        let adapter = adapterOpt.getOrThrow()

        // parse multi-layer nesting
        var passHit = false
        var rematchHit: Option<constant.Proxy> = None
        var aOpt: Option<constant.Proxy> = Some(adapter)
        while (aOpt.isSome() && !passHit && rematchHit.isNone()) {
            let a = aOpt.getOrThrow()
            if (a.Type() == constant.AdapterType.Pass) {
                Debugln("${a.Name()} match Pass rule")
                passHit = true
            } else if (a.Type() == constant.AdapterType.Rematch) {
                Debugln("${a.Name()} match Rematch rule")
                rematchHit = Some(a)
            } else {
                aOpt = a.Unwrap(metadata, false)
            }
        }
        if (passHit) {
            continue // Go: continue GetRules
        }
        if (rematchHit.isSome()) {
            return ScanOutcome.Rematch(rematchHit.getOrThrow(), rule)
        }

        if (metadata.NetWork == constant.NetWork.UDP && !adapter.SupportUDP()) {
            Debugln("${adapter.Name()} UDP is not supported")
            continue
        }

        return ScanOutcome.Hit(adapter, rule)
    }
    return ScanOutcome.Miss
}

// ---- retry ----

// ShouldStopRetry：解析类错误与 loopback 拒绝不重试
// （对照 Go shouldStopRetry；loopback.ErrReject 包装后身份丢失，
// 按消息前缀判定，公开供 verify 测试）。
public func ShouldStopRetry(err: Exception): Bool {
    if (err is resolver.ErrIPNotFound) {
        return true
    }
    if (err is resolver.ErrIPVersion) {
        return true
    }
    if (err is resolver.ErrIPv6Disabled) {
        return true
    }
    if (err.message.contains(loopback.ErrReject.message)) {
        return true
    }
    return false
}

// Retry：10 次退避重试（对照 Go retry；Cangjie 无零值 → Option 契约；
// 公开供 verify 测试）。
public func Retry<T>(ctx: context.Context, ft: (context.Context) -> (Option<T>, Option<Exception>),
    fe: Option<(Exception) -> Unit>): (Option<T>, Option<Exception>) {
    let s = slowdown.New()
    var t: Option<T> = None
    var err: Option<Exception> = None
    var i: Int64 = 0
    while (i < 10) {
        i += 1
        let (tt, e) = ft(ctx)
        t = tt
        err = e
        if (err.isSome()) {
            match (fe) {
                case Some(f) =>
                    f(err.getOrThrow())
                case None =>
                    ()
            }
            if (ShouldStopRetry(err.getOrThrow())) {
                return (t, err)
            }
            match (s.Wait(ctx)) {
                case Some(_) =>
                    return (t, err)
                case None =>
                    continue
            }
        } else {
            break
        }
    }
    return (t, err)
}

// ---- UDP ----

func initUDP(): Unit {
    let numUDPWorkers: Int64 = 4 // Go: max(4, GOMAXPROCS)；Cangjie 无 GOMAXPROCS 取 4
    let queues = Array<packetQueue>(numUDPWorkers, { _ => packetQueue(queueCapacity) })
    udpQueues = queues
    for (q in queues) {
        spawn {
            processUDP(q)
        }
    }
}

// processUDP starts a loop to handle udp packet
func processUDP(queue: packetQueue): Unit {
    while (true) {
        match (queue.pop()) {
            case Some(conn) =>
                handleUDPConn(conn)
            case None =>
                return
        }
    }
}

// spawn 闭包按不可变持有对象捕获（避免跨调用栈参数串线，坑 298）
class udpDialCtx {
    let sender: constant.PacketSender
    let packet: constant.PacketAdapter
    let metadata: constant.Metadata
    let key: String

    init(sender: constant.PacketSender, packet: constant.PacketAdapter,
        metadata: constant.Metadata, key: String) {
        this.sender = sender
        this.packet = packet
        this.metadata = metadata
        this.key = key
    }
}

class udpLocalCtx {
    let wb: constant.WriteBackProxy
    let pc: constant.PacketConn
    let sender: constant.PacketSender
    let key: String
    let oAddrPort: netip.AddrPort

    init(wb: constant.WriteBackProxy, pc: constant.PacketConn,
        sender: constant.PacketSender, key: String, oAddrPort: netip.AddrPort) {
        this.wb = wb
        this.pc = pc
        this.sender = sender
        this.key = key
        this.oAddrPort = oAddrPort
    }
}

func runUdpDial(c: udpDialCtx): Unit {
    let (pcOpt, wbOpt, errOpt) = udpDialBody(c.sender, c.packet, c.metadata, c.key)
    if (errOpt.isNone()) {
        c.sender.Process(pcOpt.getOrThrow(), wbOpt.getOrThrow())
    } else {
        c.sender.Close()
        natTable.Delete(c.key)
    }
}

func runUdpLocal(c: udpLocalCtx): Unit {
    HandleUDPToLocal(c.wb, c.pc, c.sender, c.key, c.oAddrPort)
}

func handleUDPConn(packet: constant.PacketAdapter): Unit {
    if (!isHandle(packet.Metadata().Type)) {
        packet.Drop()
        return
    }

    let metadata = packet.Metadata()
    if (!metadata.Valid()) {
        packet.Drop()
        Warnln("[Metadata] not valid: ${metadata.toString()}")
        return
    }
    FixMetadata(metadata) // fix some metadata not set via metadata.SetRemoteAddr or metadata.SetRemoteAddress

    match (PreHandleMetadata(metadata.Clone())) { // precheck without modify metadata
        case Some(e) =>
            packet.Drop()
            Debugln("[Metadata PreHandle] error: ${e.message}")
            return
        case None =>
            ()
    }

    let key = packet.Key()
    let se = sniffingActive()
    let disp = currentDispatcher()
    let maker = { =>
        let s = NewPacketSender()
        var wrapped: constant.PacketSender = s
        if (se && disp.isSome() && disp.getOrThrow().Enable()) {
            wrapped = disp.getOrThrow().UDPSniff(packet, s)
        }
        wrapped
    }
    let r = natTable.GetOrCreate(key, maker)
    let sender = r.Sender
    if (!r.Existed) {
        let dc = udpDialCtx(sender, packet, metadata, key)
        spawn {
            runUdpDial(dc)
        }
    }
    sender.Send(packet) // nonblocking
}

// udpDialBody：Go handleUDPConn 内 dial 闭包（Cangjie 闭包体不可 return，
// 提为具名函数）。
func udpDialBody(sender: constant.PacketSender, packet: constant.PacketAdapter, metadata: constant.Metadata,
    key: String): (Option<constant.PacketConn>, Option<constant.WriteBackProxy>, Option<Exception>) {
    let originMetadata = metadata // save origin metadata
    let m = metadata.Clone() // don't modify PacketAdapter's metadata

    sender.DoSniff(m)

    let _ = PreHandleMetadata(m) // error was pre-checked

    let (proxyOpt, ruleOpt, rerr) = ResolveMetadata(m)
    if (rerr.isSome()) {
        return (None, None, Some(rerr.getOrThrow()))
    }
    if (proxyOpt.isNone()) {
        return (None, None, Some(Exception("proxy not found")))
    }
    let proxy = proxyOpt.getOrThrow()

    let dialMetadata = m.Pure()
    let (ctx, cancel) = context.WithTimeout(context.Background(), constant.DefaultUDPTimeout)
    var rawPcOpt: Option<constant.PacketConn> = None
    var retryErr: Option<Exception> = None
    try {
        let (rp, re) = Retry<constant.PacketConn>(ctx, { ctx0: context.Context =>
            try {
                (Some(proxy.ListenPacketContext(ctx0, dialMetadata)), None)
            } catch (e: Exception) {
                (None, Some(e))
            }
        }, Some({ err: Exception =>
            logMetadataErr(m, ruleOpt, proxy, err)
        }))
        rawPcOpt = rp
        retryErr = re
    } finally {
        cancel()
    }
    if (retryErr.isSome()) {
        return (None, None, retryErr)
    }
    let rawPc = rawPcOpt.getOrThrow()
    logMetadata(m, ruleOpt, rawPc)

    let pc = statistic.NewUDPTracker(rawPc, statistic.DefaultManager, m, ruleOpt, 0, 0, true)

    sender.AddMapping(originMetadata, dialMetadata)
    let oAddrPort = dialMetadata.AddrPort()
    let writeBackProxy = nat.NewWriteBackProxy(packet)
    let lc = udpLocalCtx(writeBackProxy, pc, sender, key, oAddrPort)
    spawn {
        runUdpLocal(lc)
    }
    return (Some(pc), Some(writeBackProxy), None)
}

// ---- TCP ----

// PeekHandoff：Go peekMutex「主线程 lock、嗅探线程 defer unlock」的
// 交接原语替代（std.sync.Mutex 属主校验，跨线程 unlock 抛异常）。
// Arm 后 Release 前的 Acquire 阻塞；未 Arm 时 Acquire 直通。
class PeekHandoff {
    private let mon = Mutex()
    private let cid: Condition
    private var released = true

    init() {
        this.mon.lock()
        this.cid = this.mon.condition()
        this.mon.unlock()
    }

    func Arm(): Unit {
        this.mon.lock()
        this.released = false
        this.mon.unlock()
    }

    func Release(): Unit {
        this.mon.lock()
        this.released = true
        this.cid.notifyAll()
        this.mon.unlock()
    }

    func Acquire(): Unit {
        this.mon.lock()
        while (!this.released) {
            this.cid.wait(timeout: Duration.millisecond * 200)
        }
        this.mon.unlock()
    }
}

// PeekLenHolder：Go handleTCPConn 闭包捕获的 peekLen（holder 模式）。
class PeekLenHolder {
    var len: Int64 = 0
}

func handleTCPConn(connCtx: constant.ConnContext): Unit {
    if (!isHandle(connCtx.Metadata().Type)) {
        connCtx.Conn().Close()
        return
    }
    let conn = connCtx.Conn()
    try {
        let metadata = connCtx.Metadata()
        if (!metadata.Valid()) {
            Warnln("[Metadata] not valid: ${metadata.toString()}")
            return
        }
        FixMetadata(metadata) // fix some metadata not set via metadata.SetRemoteAddr or metadata.SetRemoteAddress

        var preHandleFailed = false
        match (PreHandleMetadata(metadata)) {
            case Some(e) =>
                Debugln("[Metadata PreHandle] error: ${e.message}")
                preHandleFailed = true
            case None =>
                ()
        }

        conn.ResetPeeked() // reset before sniffer
        if (sniffingActive()) {
            // preHandle 失败（通常为 fake-ip 模式的 "Fake DNS record missing"）
            // 时仍尝试嗅探域名
            match (currentDispatcher()) {
                case Some(d) =>
                    if (d.TCPSniff(conn, metadata)) {
                        // we now have a domain name
                        preHandleFailed = false
                    }
                case None =>
                    ()
            }
        }

        // If both trials have failed, we can do nothing but give up
        if (preHandleFailed) {
            Debugln("[Metadata PreHandle] failed to sniff a domain for connection ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()}, give up")
            return
        }

        let handoff = PeekHandoff()
        if (!conn.Peeked()) {
            handoff.Arm()
            spawn {
                try {
                    conn.SetReadDeadline(nowMs() + 200)
                    let _ = conn.Peek(1)
                    conn.SetReadDeadline(0)
                } finally {
                    handoff.Release()
                }
            }
        }

        let (proxyOpt, ruleOpt, rerr) = ResolveMetadata(metadata)
        if (rerr.isSome()) {
            Warnln("[Metadata] parse failed: ${rerr.getOrThrow().message}")
            return
        }
        if (proxyOpt.isNone()) {
            Warnln("[Metadata] parse failed: proxy not found")
            return
        }
        let proxy = proxyOpt.getOrThrow()

        var dialMetadata = metadata
        if (metadata.Host.size > 0) {
            let (node, ok) = resolver.DefaultHosts.Search(metadata.Host, false)
            if (ok) {
                let (dstIp, _) = resolver.RandIP(node.getOrThrow())
                if (!resolver.IsFakeIP(dstIp)) {
                    // Go：dialMetadata 即 metadata 别名，先改后 Pure
                    metadata.DstIP = dstIp
                    metadata.DNSMode = constant.DNSMode.DNSHosts
                    dialMetadata = metadata.Pure()
                }
            }
        }

        let peekLenHolder = PeekLenHolder()

        let (ctx, cancel) = context.WithTimeout(context.Background(), constant.DefaultTCPTimeout)
        // var 局部不可被 lambda 捕获（"lambda capturing mutable variables
        // needs to be called directly"）→ let 快照
        let dialMetadataFinal = dialMetadata
        try {
            let (remoteConnOpt, retryErr) = Retry<constant.Conn>(ctx, { ctx0: context.Context =>
                tcpDialFtBody(ctx0, proxy, dialMetadataFinal, conn, handoff, peekLenHolder)
            }, Some({ err: Exception =>
                logMetadataErr(metadata, ruleOpt, proxy, err)
            }))
            if (retryErr.isSome()) {
                return
            }
            let remoteConn = remoteConnOpt.getOrThrow()
            logMetadata(metadata, ruleOpt, remoteConn)

            let tracker = statistic.NewTCPTracker(remoteConn, statistic.DefaultManager, metadata, ruleOpt, peekLenHolder.len, 0, true)
            try {
                conn.SetReadDeadline(nowMs()) // stop unfinished peek
                handoff.Acquire()
                conn.SetReadDeadline(0) // reset
                handleSocket(conn, tracker)
            } finally {
                try {
                    tracker.Close()
                } catch (_: Exception) {
                }
            }
        } finally {
            cancel()
        }
    } finally {
        try {
            conn.Close()
        } catch (_: Exception) {
        }
    }
}

// tcpDialFtBody：Go handleTCPConn 内 retry ft 闭包（Cangjie 闭包体不可
// return，提为具名函数）。NeedHandshake 分支的 defer（写失败关闭 + REJECT
// 链吞错）展开为显式分支。
func tcpDialFtBody(ctx0: context.Context, proxy: constant.Proxy, dm: constant.Metadata, conn: net.BufferedConn,
    handoff: PeekHandoff, peekLenHolder: PeekLenHolder): (Option<constant.Conn>, Option<Exception>) {
    let rc: constant.Conn
    try {
        rc = proxy.DialContext(ctx0, dm)
    } catch (e: Exception) {
        return (None, Some(e))
    }

    if (net.NeedHandshake(rc)) {
        handoff.Acquire()
        let (peekBytes, _) = conn.Peek(conn.Buffered())
        let (_, werr) = rc.Write(peekBytes, 0, peekBytes.size)
        if (werr.isSome()) {
            // 对照 Go defer：写失败关闭远端；REJECT 链吞掉错误
            try {
                rc.Close()
            } catch (_: Exception) {
            }
            var isReject = false
            for (chainItem in rc.Chains().Items()) {
                if (chainItem == "REJECT") {
                    isReject = true
                    break
                }
            }
            if (isReject) {
                return (Some(rc), None)
            }
            return (None, werr)
        }
        if (peekBytes.size > 0) {
            let _ = conn.Discard(peekBytes.size)
        }
        peekLenHolder.len = peekBytes.size
    }
    return (Some(rc), None)
}

// ---- 日志 ----

func logMetadataErr(metadata: constant.Metadata, rule: Option<constant.Rule>, proxy: constant.ProxyAdapter, err: Exception): Unit {
    match (rule) {
        case Some(r) =>
            Warnln("[${utils.ToUpper(metadata.NetWork.toString())}] dial ${proxy.Name()} (match ${r.RuleType().toString()}/${r.Payload()}) ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()} error: ${err.message}")
        case None =>
            Warnln("[${utils.ToUpper(metadata.NetWork.toString())}] dial ${proxy.Name()} ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()} error: ${err.message}")
    }
}

func logMetadata(metadata: constant.Metadata, rule: Option<constant.Rule>, remoteConn: constant.Connection): Unit {
    let netw = utils.ToUpper(metadata.NetWork.toString())
    if (metadata.SpecialProxy != "") {
        Infoln("[${netw}] ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()} using ${remoteConn.Chains().toString()}")
        return
    }
    match (rule) {
        case Some(r) =>
            if (r.Payload() != "") {
                Infoln("[${netw}] ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()} match ${r.RuleType().toString()}(${r.Payload()}) using ${remoteConn.Chains().toString()}")
            } else {
                Infoln("[${netw}] ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()} match ${r.RuleType().toString()} using ${remoteConn.Chains().toString()}")
            }
        case None =>
            let curMode = currentMode()
            if (curMode == constant.TunnelMode.Global) {
                Infoln("[${netw}] ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()} using GLOBAL")
            } else if (curMode == constant.TunnelMode.Direct) {
                Infoln("[${netw}] ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()} using DIRECT")
            } else {
                Infoln("[${netw}] ${metadata.SourceDetail()} --> ${metadata.RemoteAddress()} doesn't match any rule using ${remoteConn.Chains().toString()}")
            }
    }
}

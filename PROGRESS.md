# PROGRESS — 基于当前仓库实际文件的进度盘点

- 盘点时刻：2026-12-22（同日按业主决策改版；同日 M3 物理拆包入树 + M4 iptables 面移植 + M6 首格收面漂 + M6 第二格 WS 取消源 + 批次 A 控制面收尾 + 批次 B 并发 UDP 串话修复 + 批次 C 入站 EOF 泄漏修复 + 推前 L3 处置 CWE-636 后刷新）；分支 `mutsumi`，HEAD `4538482`
- 全仓规模（实测）：`find modules -name '*.cj' | wc -l` = **493 件 / 129,351 行**（M3 拆包落树时 492 件 / 128,603 行；M4 新增 `mortis_ctl/src/hub/executor/iptables.cj` 一件 / 255 行；M6 首格给 `tunnel.cj` 头注补一条代际 `[-]` 说明 +3 行；M6 第二格 `hub/route` 三件净 +16 行；批次 A `hub/route` 四件净 +259 行；批次 B hy2 三件净 +91 行；批次 C `listener/http/proxy.cj` 一件净 +34；推前 L3 处置 `executor.cj` 一件净 −1。**注**：上一条记录写 129,186，按批次 B 的 +91 推算应为 129,277，实测多 41 行——差在上一条盘点记录本身，不追改，仅记差）；`src/` 目录已不存在；`grep -rn '\[-\]' modules` = **265 条**移植差异声明（M4 后一度降到 265，M6 把"读侧快照代际"登记为新差异项又回到 266，推前 L3 处置把 `updateIPTables` 的 fail-open 差异项删除后再次回到 265）

## 零、验收锚点（2026-12-22 业主决策，覆盖此前所有流程口径）

**唯一验收锚点 = ① `cjpm build` 通过 + ② 本地 `git commit` + ③ 本文件更新。**

- **已废除的流程包袱**（本阶段不再维护，文件留在盘上不动、不删）：`tools/refactor-gate/` 链件、
  `records/treeNNN.manifest` 哈希校验、`snap*/art*` 日志腿、批号审计与收盘自证、反证腿（teeth/NC）、
  判定行计数与尺名口径、`AGENTS.md` 的批号锚。
- **编译纪律**：开发期间**只编当前改动的工程**。`mihomo-cli` / `harbor-core-cj` / `verify` 均以
  `path = "../miaomeng"` 依赖内核，只有在我**改动它们的自有源码**时才编它们；改 `src/` 只编 `miaomeng`。
- **测试纪律**：禁跑测试（`cjpm test`、`VERIFY_ONLY=*`、扫测/反证脚本一律不跑）。逻辑 Bug 与契约测试
  留到微内核主干全部编通后统一处理。
- 一模块一节奏：改完 → 一次 `cjpm build` → 只修编译/类型错误 → `git commit` → 更新本文件 → 进下一模块。

## 一、编译状态（2026-12-22 实测基线；M4 后只重编内核）

| 工程 | 结果 |
|---|---|
| `miaomeng`（内核 = 9 模块 workspace） | **通过** — M4 iptables 移植后重编实测 rc=0、`cjpm build success` 恰 1 次、**error 0**、warning 末条 `13 warnings generated`（与 M3 基线同数）、产出 **153** 枚 `.a`（同数） |
| `mihomo-cli` | **通过**（M3 拆包基线）— rc=0、success=1、error 0；warning 取日志末条 `13 warnings generated`（是依赖模块的计数，非本工程自有源码）；`target/release/bin/main` 25,984,096 B |
| `harbor-core-cj` | **通过**（M3 拆包基线）— rc=0、success=1、error 0；warning 末条 `2 warnings generated`；`target/release/bin/main` 25,817,792 B |
| `verify`（回归面） | **通过**（M3 拆包基线）— rc=0、success=1、error 0；warning 末条 `389 warnings generated`（回归面自身）；**只编不跑** |

（M3 四工程均在拆包树上从零 `rm -rf target cjpm.lock` 重编。M4 只动 `mortis_ctl` 自有源码，
按 §零 编译纪律**只编内核**，三个兄弟工程未重编（未改它们的自有源码）。运行期旁证：
`mihomo-cli/target/release/bin/main --help` 能走到 `mortis_ctl.hub.entry.parseFlags(entry.cj:133)`
才抛 `Unknown option` ⇒ 跨 9 模块的符号解析与链接成立，且异常栈里的包名已是新名。）

⇒ **基线没有任何模块处于 [编译报错]。**

## 一之二、cjpm 1.0.6 `[workspace]` 实测五条硬规则（M3 定案依据，探针 `/tmp/wsm`、`/tmp/ws2`）

1. **`members` 不支持 glob**：`members = ["modules/*"]` → `Error: the path 'modules/*' of members field does not exist`。
   ⇒ 计划 §目标架构 的写法不成立，必须显式列出每条成员路径（本树列 9 条）。
2. **`name` 必须是标识符**：`mihomo.common`（点）与 `mutsumi-base`（连字符）都报
   `Error: the 'name' field ... is wrong, the example is 'cjDemo'`；带点的 `[dependencies]` 键另报
   `one of 'git' or 'path' fields must exist`。⇒ 计划里的 `mutsumi-base` / `mortis-ctl` 落树名为 `mutsumi_base` / `mortis_ctl`。
3. **包路径被强制为「模块名 + 相对 src 的目录」**：`modules/x/src/pa/a.cj` 写 `package foo.pa` →
   `Error: the package name in .../src/pa is wrong, the right name should be 'x.pa'`。
   ⇒ **物理拆包必然连带全量改名**，"只搬目录、保留 `mihomo.*`"这条路在 1.0.6 上不存在。
4. **目录自身必须含 `.cj` 才会扫描其子目录**，且**逐级生效**：src 根无件 →
   `Warning: there is no '.cj' file in directory .../src, and its subdirectories will not be scanned` +
   `Error: can not find the following dependencies`。⇒ 本树补 9 个模块根占位 + 3 个中间目录占位
   （`mutsumi_contract/src/common`、`mutsumi_inbound/src/adapter`、`mutsumi_schema/src/common`）。
5. **非成员的外部工程可以 `path` 依赖某个成员并链接出可执行件**（探针实跑输出正常）⇒ 三个兄弟工程不必并入 workspace，
   只把 `mihomo = { path = "../miaomeng" }` 换成 9 条模块 path 即可。

## 一之三、Cangjie 1.0.6 语言/标准库实测（M4 撞上的四条，写码前先看）

1. **没有 C 式三元运算符**：`x = c ? a : b` 报 `expected '.', '(', '[', '{' or '?' after '?'`；要条件取值写 `if (c) { a } else { b }`。
2. **函数体里不能写匿名 `func`**：`let f = func(a: String): Unit { ... }` 报
   `expected expression after '=', found keyword 'func'`；且 `match` 臂写成 `case Some(x) => { let y = ...; ... }`
   时那个 `{` 被解析成 lambda 字面量 ⇒ `expected '=>' in lambda expression, found keyword 'let'`。
   处置：多语句体提为顶层具名函数，臂里只留单表达式。
3. **顶层 `func` 一旦漏闭合，后续顶层函数会被当成函数体内嵌套声明**，报错形如
   `unexpected modifier 'public' on function declaration in function body` + 文件末 `unclosed delimiter: '{'`
   ⇒ 看到这两条一起出现，先修上面那条解析错，别去动 `public`。
4. **标准库口径**：`std.process` 的 `Process.start` 已 deprecated，取退出码用
   `executeWithOutput(cmd, args): (Int64, Array<Byte>, Array<Byte>)`（命令不存在时**抛 `ProcessException`**，必须 `try/catch`）；
   字符串去空白本仓一律 `trimAscii()`（无 `trim()`）；`Exception` 取文本用属性 `e.message` 而非 `e.message()`；
   `UInt16` 无 `toInt64()`，跨位宽转换写 `Int64(x)`；元组字段不能写在插值里（`${r.0}` 的 `.0` 被当浮点），先解构。

## 二、主线模块（本阶段唯一允许改动的部分）

状态定义：**[过编译/已完成]** / **[仅骨架/含TODO]** / **[未开始]** / **[编译报错]** / **[已挂起]**。

| 序 | 模块 | 现状 | 状态 | 说明 |
|---|---|---|---|---|
| **M1** | `mortis_ctl/src/hub/route` 推流取消位（#110） | 16 条`[-]` | **[过编译/已完成]** | commit `6100ed6`（4 件 / +119 −1）。`Request` 立取消位（`Ctx`/`AttachCancel`/`CancelRequest`/`IsCancelled`/`WaitCancelled`）+ `EnableDisconnectProbe` 只读探针；`handleConn` 每请求 `WithCancel`+`BindReader`，`WriteError` 分支先置取消位再关连接，keep-alive 加 `IsCancelled` 退出；`/traffic`+`/memory` 每拍查取消；`/logs` 新增 `Subscription.Interrupt()` + `WaitCancelled` 唤醒腿。**留 TODO 一处**：② HTTP pipelining 下探针会抢下一个请求体（面板客户端不用 pipelining，按最小实现放行）。① 已于 M6 第二格收掉（WS 接管连接改由 `wsWatchDisconnect` 自带只读丢弃腿当取消源，见 §二 M6 行）。**批次 A（`0b82ce7`）把探针本体换成短读截止轮询 + 停止标记**：原实现是裸阻塞读，服务端主动收流时探针永久滞留（cjnative 阻塞读不被同进程 `Close`/`SetDeadline` 唤醒）；现按仓内 `StlsTickReader` 模式每 250ms 设一次读截止、退出前清截止，`Request` 新增 `BindConn`/`StopProbe`，`handleConn` 在 handler 返回、`WriteError`、panic 兜底三处调 `StopProbe`（有界等探针真正退出后才把读取器交回 `parseRequest`，读超时不再算断连）。一次 build 通过，告警 8↔8 与基线逐条同数 |
| **M2** | `mutsumi_core/src/tunnel` RuntimeSnapshot **读侧**（Step3-②） | 1,396 行 / 1 件 | **[过编译/已完成]** | `configMux.lock()` **20 → 6 处**（commit `bdda5f3`），余下 6 处全是写侧（`UpdateRules`/`UpdateProxies`/`UpdateListeners`/`UpdateSniffer`/`SetMode`/`SetSniffing`，各配一次 `snapNowLocked` + 出锁 `publishSnapshot`，共 6 站点）——写侧必须继续持锁，它保证的是"换表 + 拍快照"这一代拼装不撕裂。14 处读侧全改 `currentSnapshot()`（现取调用点 10 处）：选路链在 `ResolveMetadata` 入口 **load 一次**、`snap` 沿 `matchRules → scanOnce → scanRules → directOrError` 下传（Rematch 重扫不再逐轮取锁），注册表访问器 `Rules`/`ProxiesFn`/`ProvidersFn`/`RuleProvidersFn`/`Listeners`/`currentMode`/`currentDispatcher`/`sniffingActive`/`IsSniffing` 也走快照。快照新增读侧出口 `dispatcher()`/`subRuleList()`/`proxiesMap()`/`providersMap()`/`ruleProvidersMap()`/`listenersMap()`/`rulesArray()`；容器面交**键值拷贝**（依据：`state.*` 映射的就地写现账 0 处，写侧一律整体换表）⇒ 顺带斩断 §三 记的"取到数组就地改⇒污染全局"。删 `getRulesLocked`/`scanRulesLocked` 改名 `scanRules`。`state.` 读写审计：6 处写全在锁内、锁外零读。一次 build 通过（rc=0、error 0），`tunnel.cj` 只剩两条既有 deprecated 告警（`connection.cj` 同族），零新告警。**面漂已于 M6 首格收口（2026-12-22）**：`tunnel.cj` 现 **1,396 行**，`configMux.lock()` 现取仍是 **6 处**。三处旧形按新语义改写并复验 —— `t_snapshot190.cj` 的「锁内 getter 共享调用方 Array」改钉「getter 读快照拷贝」、`t_snapshot190.cj` 的「扫描窗口内探针拿不到锁」翻向为「拿得到」（并把初值 `true` 改 `false` 防恒真）、`t_matchlock189.cj` §3 的「拨号途中重载本轮可见」改钉「本轮看同一代、下一条连接可见」（新增 3 条下一代表证，面 26→29）。复跑 `VERIFY_ONLY=190A` **35/0 ×2**、`VERIFY_ONLY=189A` **29/0 ×2** |
| **M3** | **R1 物理拆包** `modules/*` | 9 模块 / 492 件 / 128,603 行 | **[过编译/已完成]** | commit `4c8fbc6`。落树划分（零代码改动、模块级无环，括号为包数/件数）：`mutsumi_base`(31/94) `mutsumi_log`(1/4) `mutsumi_schema`(4/11) `mutsumi_contract`(6/22) `mutsumi_core`(48/156) `mutsumi_proto`(21/63) `mutsumi_outbound`(4/38) `mutsumi_inbound`(22/76) `mortis_ctl`(5/28)（件数含占位件）。层序：base < log/contract < schema < core < proto < outbound < inbound < ctl。⚠ 与原计划的偏离与理由见 §一之二（glob / 命名 / 强制改名 / 目录占位）与下方"偏离说明"。**兄弟工程同批改写**：`mihomo-cli` 1 件、`harbor-core-cj` 1 件、`verify` 136 件（640 条 import + 4 处反射 FQN 字面量），三者依赖由 `mihomo = { path = "../miaomeng" }` 换成 9 条模块 path；未改写的 `mihomo.` 只剩 `verify/src/t_fakeip.cj` 的域名字面量 `"mihomo.test"`×4 与 `t_reality150c.cj:971` 的用例名前缀（不是包引用）。改写器：`/tmp/recut/apply.py`（内核）+ `/tmp/recut/sibling.py`（兄弟），尺子同源 `/tmp/recut/split-plan.json`；兄弟工程不在版本控制下，改写前已 `tar` 备份到 `/tmp/recut/siblings.bak.tar` |
| **M4** | **C4 `mortis-ctl`** 独立控制面（含 netfilter/iptables 配置面） | 29 件 / 9,695 行已在 `modules/mortis_ctl/` | **[过编译/已完成]** | **拆包侧已落位**：`mortis_ctl` 作为 workspace 成员编通（5 包：`config`/`hub`/`hub.entry`/`hub.executor`/`hub.route`）。**iptables 面已移植**（commit `3f08bcf`）：新增 `mortis_ctl/src/hub/executor/iptables.cj`（255 行）按上游 `listener/tproxy/tproxy_iptables.go` 逐条同序落 `setTProxyIPTables` / `cleanupTProxyIPTables`（ip rule+route、sysctl 与 4 条 FORWARD、`mihomo_divert`/`mihomo_prerouting`/`mihomo_output`/`mihomo_dns_output` 四条链、nat PREROUTING REDIRECT 与 POSTROUTING MASQUERADE、15 条保留网段 RETURN）；`executor.cj:560` 的 `updateIPTables` 由「未移植」桩改为真实调用链（先清理 → `Enable`/`Tun.Enable`/`tproxy-port>0`/`DNS.Enable`/`ParseAddrPort(DNS.Listen)` 前置判定 → `DefaultRoutingMark` 0→2158 → 装规则），`Shutdown()` 补摘规则。两处有意偏离写进文件头：① 命令逐参数传 `execvp` 不过 shell（配置串不先进 shell）；② `-m mark --mark` 用十进制而非 `%#x`。**第三处偏离（fail-open）已于推前 L3 处置中删除**：原实现上游失败 `os.Exit(2)`、此处只记 `Errorln` 继续跑（L3 判 CWE-636「失败仍继续服务、netfilter 规则未生效」）；现 `iptablesFailed` 恢复为记 `Errorln` 后 `exit(2)`，与上游同形，`executor.cj` 头注的该差异项一并删除（全仓 `[-]` 266→265）。**未做的部分**：`#111` `PUT /configs` 异步化顺序（挂 M5，仅在硬阻塞时才插队） |
| M5 | `mortis_ctl/src/hub/entry` + `hub/executor`（#111） | 1,192 行 / 2 件 / 26 条`[-]` | **[条件前置]** | **仅当**它硬阻塞控制面接口拆分时才做（`PUT /configs` 异步化顺序 #111），否则后置 |
| M6 | 关键契约测试与 Bug 统一修尾 | 两格已收 + 批次 A 已收 | **[仅骨架/含TODO]** | 主干编通后统一做。**首格（2026-12-22）＝收 M2 造成的三处面漂**：`t_snapshot190.cj` 两条（getter 拷贝语义 / 扫描窗口不持锁）+ `t_matchlock189.cj` §3（重载代际可见性，改钉"本轮同一代、下一条可见"并加 3 条下代表证 ⇒ 面 26→29 条），`tunnel.cj` 头注同步登记代际 `[-]`（⇒ 全仓 `[-]` 回 266）。复验 `VERIFY_ONLY=190A` **35/0 ×2**、`189A` **29/0 ×2**；**全量 verify 连 3 轮 `pass=15803 fail=0`／`RESULT: PASS`**（日志 `/tmp/full-m6-{1,2,3}.log`，三轮逐字同数）。**这个 15803 不与 `AGENTS.md` 的「批 196 起 15777」比大小**——中间批次的面增减无凭据（§五 已记批 197 锚不可用），此处只作本树现盘读数。**第二格（2026-12-22）＝给 WS 分支补取消源，收 #117 的 WS 侧订阅泄漏**（commit `db4939d`，3 件 / +27 −11）：`common.cj` 新增 `wsWatchDisconnect(r, c)`——`wsUpgrade` 接管后本层只写不读，起一条只读丢弃腿（512B 缓冲循环 `Read`，EOF/错误即 `r.CancelRequest()`；服务端不消费客户端帧故丢弃安全，也不与写侧抢字节）；`traffic`/`memoryHandler`/`getLogs`/`getConnections` 四条腿的 WS 分支各接一处；`getLogs` 的 `WaitCancelled → sub.Interrupt()` 唤醒腿去掉 `if (wsConn.isNone())` 门（两支现在置同一个取消位）⇒ WS 静默期断连不再滞留订阅者、也不再白挂一条永久等待的纤程。一次 build 通过（rc=0、`cjpm build success`、`error` 0、13 warnings 与 M4 基线同数）。本格未跑 verify：改动落在 hub/route 控制面，现有面无 WS 腿覆盖（`connections.cj` 原 TODO 与 `route.cj:736` 原 TODO 已随之删改）。**批次 A（2026-12-22，commit `0b82ce7`，4 件 / +290 −31）＝控制面收尾，合并修四条**：① `connections.cj` 把 `interval` 校验整体前移到 `wsUpgrade` 之前（101 接管后再写 400 既写不出去、又把连接与读腿漏在手里），并加 `interval <= 0 → 400`（非正间隔会让 `sleep` 抛异常，那时连接已被 Hijack，异常路径会漏 fd）；首次快照失败与循环退出两处均补 `wsStop.store(true)` + `c.Close()`。② `wsWatchDisconnect` 改为短读截止轮询 + 停止标记，返回 `AtomicBool`，四条腿收尾一律先置标记再 `Close()`——**原第二格的裸阻塞读在服务端主动收流时永久滞留**（cjnative 阻塞读不被同进程 `Close`/`SetDeadline` 唤醒，见 `mutsumi_proto/.../shadowtls/server.cj:44-47`）。③ 同一条读腿补最小 RFC6455 控制帧处理（`WsClientFrames`：Ping `0x9`→Pong `0xA`、Close `0x8`→回 Close 并让读腿退出，其余帧只数长度丢弃 ⇒ 内存有界）；**原第二格"服务端不消费客户端帧故丢弃安全"这句注释是错的**——丢弃会让 Ping 永不被回、Close 永不被回。④ M1 `EnableDisconnectProbe` 换同一模式（`BindConn`/`StopProbe`/`probeTickMs=250`），见 §二 M1 行。一次 build 通过（rc=0、`cjpm build success`、`error` 0、13 warnings 与基线同数）；按业主口径**不跑 15803 全量套**，本批无定向面（hub/route 控制面无 WS 覆盖）。**残项**：M1 的 pipelining TODO ② 维持最小实现不动。**批次 B（2026-12-22，commit `4020c73`，3 件 / +104 −13）＝修 #77 并发 UDP 串话，两条并存根因**：① 客户端 `mutsumi_proto/.../hysteria2/client.cj`——`OpenUDP()` 的 sessionId 原由 `now_ms ^ 0x9e3779b9` 派生，同毫秒并发的两个会话拿到同一个号；且 `Hysteria2UDPConn.Receive()` 直接 `TakeDatagrams()` 抽干**共用**队列、非本会话 id 静默丢弃（先到的 Receive 会把别的会话回包一并销毁）。改为每客户端单调唯一 `nextSessionId` + 每会话收件箱注册表 `udpInboxes: HashMap<UInt32, Hy2UdpInbox>`（Push/Pop 带锁，对齐仓内 TUIC `TuicUdpInbox` 模式），`pumpUDP()` 按 sessionId **归位**而不销毁，`Hy2PacketConn.Close()` 调 `inner.Close()` 注销收件箱；锁序恒为 `connMux → udpMux`。② 入站 `mutsumi_inbound/.../hysteria2/server.cj`——原 udpHandler 拿**对端地址**当 NAT 键，同一条 QUIC 连接上的并发会话被并成一条出站连接，回包全写回最后处理的那个会话；改为 `net.NewCustomAddr(Type.HYSTERIA2, "${peer}:${sid}", Hy2ServerAddrV(peer))` 按会话造键（对齐 Go `listener/sing/sing.go` 的 `N.NewCustomAddr(Type, handlerId:key, src)`，与仓内 vless/vmess/trojan/snell 同形）。**定向用例** `tools/refactor-gate/gate/udpdiag.py` 六臂（direct-1/4、via-1/4、via-4-each、via-4-split，`--n 300 --size 512`）：只修客户端时 via-4 丢 94.33%（串话 272/超时 11）、via-4-each 丢 65.67%（串话 187）、via-4-split 丢 70.67%（串话 201），echo 侧收到=1800 回出=1800 证去程无误；两条根因都修后**六臂全 0%**（串话 0 / 超时 0，p50 约 33–34ms）。一次 build 通过（rc=0、`cjpm build success`、`error` 0、13 warnings 与基线同数）。**注**：`udpdiag.py` 的 VERDICT 文案是修复前写的（仍在讲"基线 50% 来自共用 ASSOCIATE"），与真实根因不符，只引六臂原始读数、不引该判定串。**批次 C（2026-12-22，commit `4538482`，1 件 / +37 −3）＝修 #69 入站 EOF 半侧 fd 泄漏**：根因在明文 HTTP 入站 `handlePlainHTTP`——它把隧道入站换成 `net.Pipe()` 内存管道，真实客户端 socket 由 listener 自己持有并阻塞在 `readResponseHead` 等上游响应，**等响应期间没有任何腿读客户端连接** ⇒ 客户端整条 close 后管道不 EOF，relay 两腿都收不到结束信号，入站/出站 fd 与面板条目全挂（上游 Go 靠 `startBackgroundRead` 的 `conn.Peek(1)` 出错即 cancel 收尾）。修复按上游同形补客户端 EOF 看门狗：请求体转发完成后起一条 `spawn` 腿在 `peekLock` 内 `conn.Peek(1)`（不消费字节，流水线请求不受影响），出错即 `left.Close()` 关管道；主腿读管道被唤醒后按既有错误路径收尾（看门狗不关 socket，避免双 close）；`ReadRequest(conn)` 读下一个请求前取同一把 `peekLock`（对齐上游 `peekMutex`），函数签名由 `net.Conn` 收窄为 `net.BufferedConn`（调用点本就传 `NewBufferedConn` 的结果）。**定向用例** `gload_mini.py`（G11 同口径：HTTP 入站 → DIRECT → 黑洞，200 条长连接后整条 close，脚本在 `/home/zen/cjtmp/eof69` 不入树）：修前 空载 fd=8 / 满载 fd=408（每连接 2.00）/ 拆连后 +5s 与 +25s 仍 fd=408、面板自报 200 ⇒ 残留比 1.0 RED；修后连跑两轮逐字同读数 空载 fd=8 / 满载 fd=408 / 拆连后 fd=8、面板自报 0 ⇒ 残留比 **0.0** GREEN（上游 Go 口径约放一半 0.5）。**正常路径回归** `regress.py` 六臂全绿（单请求 / keep-alive 两条复用 / 带请求体 / 慢响应 1.5s / 慢响应后再复用 / 客户端断开后进程存活）⇒ 看门狗未伤响应回写与连接复用。一次 build 通过（rc=0、`cjpm build success`、`error` 0、13 warnings 与基线同数）。**三批（A/B/C）全部收口 ⇒ 具备实机冒烟条件** |

### M3 偏离说明：为什么是 9 模块而不是计划的 11 个

计划 §目标架构 要 11 个模块（含独立的 `mutsumi-resolve` / `mutsumi-geo`）。按包级 import 图（142 包 / 793 边，
任务 #108 已证是 DAG）实算模块级划分：**保持 `resolve`/`geo` 独立时模块级出现非平凡 SCC**，而业主决策要求
"本阶段严禁修改非主线内容"⇒ 只能用**零代码改动**的划分。用 `/tmp/recut/eval.py` 逐个候选判定（下表 8 行；候选集里的 `C6` 键值与 `C0` 同为空映射，判定时同值故不重复列）：

| 候选 | 模块级非平凡 SCC |
|---|---|
| 现图（计划 11 模块） | 1 个环 / 7 节点 |
| transport 合入 core | 1 个环 / 6 节点 |
| resolve 合入 core | 1 个环 / 6 节点 |
| geo 合入 core | 1 个环 / 6 节点 |
| resolve+geo 合入 core | 1 个环 / 5 节点 |
| profile 入 core | 1 个环 / 3 节点 |
| **resolve+geo+profile 入 core（C7）** | **0（无环）** |
| C7 + transport 入 core（C8） | 0，但只剩 8 模块 |

取 **C7**，另加七项包归属改判来断开剩下的边（下表逐条注明它断的是哪条）：
`common.callback → contract`（断 base→contract 环）、`common.convert → schema`（断 base→schema 环）、
`adapter.inbound → inbound`、`listener.config → inbound`（撤销计划"listener/config 上移 ctl"）、
`component.resource → core`（撤销计划"resource 上移 ctl"）、`adapter 工厂 → outbound`（撤销计划"adapter → ctl"）、
`common.dnsmsg → base`（并入后 resolve 只剩 1 包，不单独立模块）。
⇒ 代价：`mutsumi-resolve` / `mutsumi-geo` 两个模块**本批不独立**。要让它们分离，需反向 4 条包边
（`component.dialer → component.resolver`、`component.tls → ntp`、`tunnel → component.resolver`、
`component.geodata → component.resource`）——那是代码改动，挂到 M6 之后再议。

## 三、已挂起项（本阶段严禁修改）

以下全部标为 **[已挂起/微内核拆包后再议]**，不动代码、不追缺口、不再计入进度分母：

- **265 条 `[-]` 行为对齐**中除 M1/M2/M4 落点以外的全部条目。
- 原路线的 ② D5（**#22** HTTP 入站响应头结构化重写；**#69** 入站 EOF 半侧 fd 已由 M6 批次 C `4538482` 修复，本条不再含它）、
  ③ 对齐小项（**#35** PASS id 全零 UUID、**#26** `/memory` inuse 对齐、**#28** geodata `IsNotExist`/ASCII `EqualsFold`、**#30** `TESTDATA_DIR` 烤死路径）、
  ④ D4（**#58** 客户端对端流控视图、**#62** `sendPending` O(n²)、**#54/#57** 多流公平与 FIN 门控）、
  ⑤ 拥塞族（**#37** HY2 服务端 Brutal、**#39** 自适应腿 BBRv2、**#38** QUIC 握手期 PTO/探针）、
  ⑥ D8（**#21** TLS 会话复用）。
- 其余功能模块保持盘点原状（**[过编译/已完成]**：D6 `rules`、C3 `config`、B1 `common`、B3 契约层、B4 `ntp`；
  **[已挂起]**：D2 `adapter/outbound`、D3 `group+provider`、D4 `transport/*`、D5 `listener/*`、D7 DNS 栈、D8 TLS、B2 `component/*` 其余）。
- 数据面无害提醒（M2 已闭，仅留档）：`Array<T>` 赋值/切片**共享元素存储不拷贝** ⇒ 旧 `Rules()` 返回 live 数组时，
  "取数组就地改"是全局污染。M2 后 `Rules()` 与四个注册表 getter 都交快照的**拷贝**，这条污染面从接口上消失了；
  代价是 `verify/src/t_snapshot190.cj:248` 那条"旧 getter 共享调用方 Array"的哨兵断言作废（M6 收口）。

## 四、主线推进顺序

1. **M1 #110**：✅ 完成（`6100ed6`）。WS 残项已由 M6 第二格收掉，pipelining 残项留 TODO，见 §二 M1 行。
2. **M2 D1 读侧**：✅ 完成（`bdda5f3`）。`configMux.lock()` 20 → 6（余 6 处皆写侧），读侧 14 处全走快照。
3. **M3 R1 物理拆包** → **M4 C4 `mortis-ctl`**：✅ M3 完成（`4c8fbc6`，落 9 模块而非 11，理由见 §二 M3 偏离说明）；
   ✅ M4 的 iptables/netfilter 面完成（`3f08bcf`）。**`#111` `PUT /configs` 异步化（M5）已由业主永久取消**
   （与上游一致；不做不阻塞代理启动、也不影响热重载生效，代价只在控制面）。
4. **M6**：主干编通后统一修 Bug + 补关键契约测试。✅ 首格已收（M2 的三处面漂按新语义改写并复跑绿）；
   ✅ 第二格已收（WS 分支补取消源 `wsWatchDisconnect`，`db4939d`，收 #117 的 WS 侧订阅泄漏）；
   ✅ **批次 A 已收**（控制面收尾 `0b82ce7`：两条读腿改短截止轮询 + 停止标记、WS 补最小控制帧、
   `/connections` 校验前移与早退关连接）；**主干已编通**（rc=0 / error 0）。
   ✅ **批次 B 已收**（`4020c73`：#77 并发 UDP 串话——客户端会话分诊收件箱 + 入站 NAT 键按会话分开，
   定向六臂全绿）。
   ✅ **批次 C 已收**（`4538482`：#69 入站 EOF 半侧 fd——明文 HTTP 补客户端 EOF 看门狗，
   定向残留比 1.0 → 0.0、正常路径六臂回归全绿）。
   ⇒ **三批收完，具备实机冒烟条件**；按业主口径不再往 M6 追加新工单。

## 五、遗留不确定项（不再作为事实引用）

1. `AGENTS.md` 批 197 收盘锚（`tree200.manifest` 114 条 / `9d83f6724131`、`close200` 定稿轮 14 件、`art200`/`snap200` 终值、台账 71→73）与现盘实测不符：现盘 **113 行 / `aea15e0607aa`**、`close200.log` 实印 **13 件**、`$O` 里**无** `art200.log`/`snap200.log`、`9d83f6724131` 全盘零命中。⇒ 属无凭据读数。**按 §零 已废除该口径，不再补跑**；`AGENTS.md` 的批号锚视为历史存档。
2. `#22` / `#69` 的具体改写点当时未定位；`#22` 现仍 **[已挂起]**，无需再定位；`#69` 已由业主解冻，
   归入 M6 批次 C 并已于 `4538482` 修复（改写点＝明文 HTTP 入站的 `net.Pipe()` 隧道入站，
   只跑定向用例确认 fd 回收，残留比 1.0 → 0.0）。

# mutsumi — 模块化仓颉（Cangjie）代理微内核

`mutsumi` 是一个用 **Cangjie（仓颉）1.0.6** 编写的模块化代理微内核，基于 [mihomo](https://github.com/MetaCubeX/mihomo)（Clash Meta）逐协议移植并对齐行为。项目采用 9 模块 `cjpm` workspace 架构，拆分为核心数据面 **`mutsumi_*`** 与独立控制面 **`mortis_ctl`**。

> **License / 许可**：本项目是 mihomo 的衍生作品（derivative work），上游以 **GPL-3.0** 发布，因此本仓库同样以 **GPL-3.0** 授权，详见 [`LICENSE`](LICENSE)。上游版权：Copyright (C) MetaCubeX and mihomo contributors.

---

## 核心特性

- **微内核模块化分层**：从单体 `src/` 拆分为 9 个无环静态库模块（**493 个 `.cj` 文件 / 129,428 行**），数据面与控制面解耦，可被外部 CLI 或宿主程序按 `path` 依赖集成。
- **无锁读侧快照（RuntimeSnapshot）**：`mutsumi_core.tunnel` 的 `ResolveMetadata` 与注册表访问器走不可变快照读取，写侧（`UpdateRules` / `UpdateProxies` / `UpdateListeners` / `UpdateSniffer` / `SetMode` / `SetSniffing`）仍持锁原子换表，容器 getter 返回拷贝，避免就地修改污染全局态。
- **完整传输与安全栈（仓颉协议层 + QuicTLS 底层）**：内置 TLS 1.2/1.3、ECH、uTLS 指纹表、REALITY 双向、QUIC/H3、HTTP/2、WebSocket、smux/sing-mux 等组件。
- **完整控制面（`mortis_ctl`）**：提供与 Clash/mihomo 兼容的 REST API 与 WebSocket 推流（含断连取消探针与 RFC6455 Ping/Pong/Close 控制帧处理）、配置热重载、信号泵（`SIGHUP` / `SIGINT` / `SIGTERM`）及 Linux `iptables` TProxy 配置面。

---

## 模块架构

本仓库是纯静态库 workspace（各模块均为 `output-type = "static"`），依赖严格无环（DAG）：

```mermaid
flowchart TD
    mortis_ctl["mortis_ctl (控制面: config / hub / entry / executor / route)"]
    mutsumi_inbound["mutsumi_inbound (入站适配与监听)"]
    mutsumi_outbound["mutsumi_outbound (出站适配 / 代理组 / Provider)"]
    mutsumi_proto["mutsumi_proto (协议传输层)"]
    mutsumi_core["mutsumi_core (tunnel / dns / rules / component / ntp)"]
    mutsumi_schema["mutsumi_schema (yaml / json / structure / convert)"]
    mutsumi_contract["mutsumi_contract (constant / context / callback)"]
    mutsumi_log["mutsumi_log (log)"]
    mutsumi_base["mutsumi_base (common 工具 / crypto / net / signal / sync)"]

    mortis_ctl --> mutsumi_inbound
    mortis_ctl --> mutsumi_outbound
    mortis_ctl --> mutsumi_core
    mortis_ctl --> mutsumi_schema
    mortis_ctl --> mutsumi_contract
    mortis_ctl --> mutsumi_log
    mortis_ctl --> mutsumi_base

    mutsumi_inbound --> mutsumi_proto
    mutsumi_outbound --> mutsumi_proto
    mutsumi_inbound --> mutsumi_core
    mutsumi_outbound --> mutsumi_core
    mutsumi_inbound --> mutsumi_schema
    mutsumi_outbound --> mutsumi_schema

    mutsumi_proto --> mutsumi_core
    mutsumi_proto --> mutsumi_contract
    mutsumi_proto --> mutsumi_log
    mutsumi_proto --> mutsumi_base

    mutsumi_core --> mutsumi_schema
    mutsumi_core --> mutsumi_contract
    mutsumi_core --> mutsumi_log
    mutsumi_core --> mutsumi_base

    mutsumi_schema --> mutsumi_log
    mutsumi_schema --> mutsumi_base
    mutsumi_contract --> mutsumi_base
    mutsumi_log --> mutsumi_base
```

| 模块 | 文件数 | 体积 | 主要职责 | 直接依赖 |
|---|---:|---:|---|---|
| `mutsumi_base` | 94 | 710.5 KB | 底层基础设施：`arc` / `atomic` / `buf` / `crypto` / `dnsmsg` / `hpack` / `net` / `netip` / `lru` / `pool` / `signal` / `singleflight` / `sockopt` 等 | 无 |
| `mutsumi_log` | 4 | 14.1 KB | 日志接口与订阅分发 | `mutsumi_base` |
| `mutsumi_contract` | 22 | 68.3 KB | 跨层契约：`constant`、`constant.provider`、`constant.sniffer`、`context`、`common.callback` | `mutsumi_base` |
| `mutsumi_schema` | 11 | 251.0 KB | `yaml`、`json`、`structure` 编解码与订阅/配置 `convert` | `mutsumi_base`, `mutsumi_log` |
| `mutsumi_core` | 156 | 1,457.4 KB | `tunnel`（含 `statistic`）、`dns`、`rules`（含 `provider`/`logic`）、`ntp`、`component`（`tls`/`ech`/`quic`/`http2`/`tun`/`sniffer`/`fakeip`/`geodata`/`mmdb`/`resolver`/`dialer`/`profile` 等） | `base`, `contract`, `log`, `schema` |
| `mutsumi_proto` | 63 | 805.5 KB | 协议传输实现（`shadowsocks`/`ssr`/`vmess`/`vless`/`trojan`/`hysteria2`/`tuic`/`anytls`/`snell`/`trusttunnel`/`ssh`/`gost`/`shadowtls`/`simpleobfs`/`v2rayplugin`/`smux`/`uot`/`socks4`/`socks5`/`gun`） | `base`, `contract`, `core`, `log` |
| `mutsumi_outbound` | 38 | 363.3 KB | 出站适配器、代理组（`selector`/`urltest`/`fallback`/`loadbalance`）与 Proxy Provider | `base`, `contract`, `core`, `log`, `proto`, `schema` |
| `mutsumi_inbound` | 76 | 421.7 KB | 入站适配器、监听配置与各类 Inbound Listener | `base`, `contract`, `core`, `log`, `proto`, `schema` |
| `mortis_ctl` | 29 | 369.7 KB | 控制面：配置解析（`config`）、运行装配与 `iptables`（`hub.executor`）、CLI 入口与信号泵（`hub.entry`）、REST/WS 控制接口（`hub.route`） | 除 `mutsumi_proto` 外的全部 7 个模块 |

> **命名与布局说明**：受 `cjpm 1.0.6` 约束，workspace 成员需在根 [`cjpm.toml`](cjpm.toml) 中显式列出（不支持 glob），模块名不能含 `.` 或 `-`（故采用下划线 `mutsumi_base` / `mortis_ctl`），且每个包含子包的目录必须有占位 `.cj` 文件。

---

## 协议与能力覆盖

| 类别 | 已实现模块/协议 |
|---|---|
| **出站（Outbound）** | `direct` · `reject` · `dns` · `http` · `socks5` · `shadowsocks` · `shadowsocksr` · `vmess` · `vless` · `trojan` · `hysteria2` · `tuic` · `anytls` · `snell` · `ssh` · `trusttunnel` · `gost_relay` · `rematch` · `singmux`（另含 `reality_opts` / `tls_client`） |
| **入站（Inbound）** | `http` · `socks` · `mixed` · `redir` · `tunnel` · `shadowsocks` · `vmess` · `vless` · `trojan` · `hysteria2` · `tuic` · `anytls` · `snell` · `reality` · `trusttunnel` · `auth`（另含 `listener.inner` / `listener.shadowtls` / `component.tun`） |
| **代理组与调度** | `selector` · `urltest` · `fallback` · `loadbalance` · Proxy Provider · Rule Provider |
| **传输与安全** | TLS 1.2/1.3 · ECH · uTLS · REALITY · QUIC/H3 · HTTP/2 · WebSocket · `smux` · `uot` · `shadowtls` · `simpleobfs` · `v2rayplugin` · `gun` |
| **规则引擎** | `domain` · `ip` · `geoip` · `geosite` · `ipasn` · `process` · `simple` · `logic` · `provider` · `wrapper` |
| **DNS 与网络组件** | `dns` 栈 · `fakeip` · `hosts` · `sniffer` · `mmdb` · `geodata` · `dhcp` · `ntp` · `nat` · `ratelimit` · `mptcp` |

---

## 构建与集成

### 环境要求

- **Cangjie SDK 1.0.6**（所有模块 `cjpm.toml` 均固定 `cjc-version = "1.0.6"`）
- **验证目标：Linux x86_64**。当前全部编译基线、协议回归与下方的性能基准均在该目标上取得；其他平台（含 OHOS）未做等价验证，OHOS 的 TLS 绑定层仍需改为运行时装载（见 `component/tls/openssl.cj` 头部说明）。
- **推荐运行时设置 `cjHeapSize=2gb`**。高并发大流量场景的堆占用会到 GB 级——8 流 × 128 MiB 的 Shadowsocks 上行实测单实例峰值 RSS 约 1.3 GiB；下节所有基准数据均在显式设置 `cjHeapSize=2gb` 下取得。

### 构建内核静态库

```sh
source <cangjie-sdk>/envsetup.sh
cjpm build
```

产物位于 `target/release/`（静态库 `.a` 文件）。

### 在外部宿主工程中接入

本仓库不包含 `main()`，需要由外部可执行工程通过 `path` 依赖引入 9 个模块（按需引用），并在 `main()` 中调用 `mortis_ctl.hub.entry`：

```cangjie
import mortis_ctl.hub.entry

main(argv: Array<String>): Int64 {
    // 必须在 main 的第一条语句调用，确保信号掩码贴在线程组组长上
    entry.ArmSignals()
    return Int64(entry.Main(argv))
}
```

链接阶段宿主工程还需自备两项外部依赖（本仓库以纯静态库 workspace 发布，不内置）：

- **QuicTLS 桥**：`mutsumi_core/component/quic/tls_bridge.cj` 声明的是 `@C` 外部函数，C 侧实现（`third_party/quictls/quic_tls_bridge.c`）需由宿主工程一并编译进可执行文件；
- **OpenSSL 运行时库路径**：TLS / ECH / REALITY 后端在 Linux 上直链系统 `libssl` / `libcrypto`（实测口径 `-l:libssl.so.4 -l:libcrypto.so.4`），需在宿主 `cjpm.toml` 的 `[target.x86_64-unknown-linux-gnu]` 段配置 `link-option` 与库搜索路径，并保证运行期动态链接器能找到这些库（rpath 或 `LD_LIBRARY_PATH`）。

### CLI 参数与环境变量（`mortis_ctl.hub.entry`）

支持与 mihomo 一致的常用参数与 `CLASH_*` 环境变量覆盖：

- `-d <dir>` / `CLASH_HOME_DIR`：工作目录
- `-f <file>` / `CLASH_CONFIG_FILE`：配置文件路径
- `-config <base64>` / `CLASH_CONFIG_STRING`：内联配置字符串
- `-age-secret-key <key>` / `CLASH_AGE_SECRET_KEY`：age 解密密钥参数
- `-ext-ui <dir>` / `CLASH_OVERRIDE_EXTERNAL_UI_DIR`：外部面板静态目录
- `-ext-ctl <addr>` / `CLASH_OVERRIDE_EXTERNAL_CONTROLLER`：REST/WS 控制监听地址
- `-ext-ctl-tls <addr>` / `CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS`：TLS 控制监听地址
- `-ext-ctl-unix <path>` / `CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX`：Unix Socket 控制地址
- `-ext-ctl-pipe <path>` / `CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE`：Windows Named Pipe 参数（**未移植**）
- `-ext-ctl-routing-mark <n>` / `CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK`：控制面 routing mark
- `-secret <token>` / `CLASH_OVERRIDE_SECRET`：API 鉴权密钥
- `-post-up <cmd>` / `-post-down <cmd>`：启动/退出钩子参数（**未移植，仅告警**）
- `-m`：启用 geodata 模式
- `-v`：输出版本信息
- `-t`：仅校验配置文件

---

## 性能基准（Linux Loopback）

单位 **MB/s**，Wave 1–2D 收口成绩单：

| 协议 | 单流下行 | 单流上行 | 8 流下行 | 8 流上行 | 单流 / 8 流载荷档位 |
|---|---:|---:|---:|---:|---|
| `direct` | 2933 | 2886 | 7254 | 6956 | 512 MiB / 128 MiB |
| `trojan` | 1398 | 1430 | 3902 | 3880 | 512 MiB / 128 MiB |
| `shadowsocks` | 728 | 724 | 1591 | 1502 | 512 MiB / 128 MiB |
| `reality` | 148 | 145 | 405 | 394 | 64 MiB / 16 MiB |
| `hysteria2` | 137 | 72 | 135 | 72 | 64 MiB 下 · 8 MiB 上 / 16 MiB 下 · 2 MiB 上 |

- **测试口径**：loopback 三级拓扑（客户端 → 出站实例 → 入站实例 → 靶机），收发双端各绑 4 核（入站 `4-7`、出站 `8-11`，压测客户端 `2-3,14-15`、靶机 `0-1,12-13`），`cjHeapSize=2gb`，每档 3 轮取**中位**。
- **完整性**：TCP 8 流 × 16 MiB 双端逐流 SHA256 一致、`bad=0`；UDP `udp_integrity2`（按序号匹配、对乱序不敏感）`2000/2000`、`corrupt=0 / missing=0`，且在 256 在飞窗口的突发丢包之后**复用同一实例**仍然全通（无僵死）。
- **Hysteria2 / QUIC 侧的关键修复**：ACK 处理改为与 `sent` 键求交（此前成本随已发包数平方增长）、补齐 RFC 9002 §6.2 PTO（尾包丢包或反向 ACK 全丢不再把在途永久占死）、服务端 `up/down` 配置同时落到 Brutal 拥塞窗口、自适应默认 `ssthresh` 抬到慢启动直到首次丢包、UDP 分片上限按对端通告的 `max_datagram_frame_size` 现算（1280 B 包络）。

---

## 控制面 REST / WS 接口（`mortis_ctl.hub.route`）

- 基础与监控：`GET /` · `GET /version` · `GET /logs`（支持 WS 与 `?format=structured`）· `GET /traffic`（支持 WS）· `GET /memory`（支持 WS）
- 配置与控制：`/configs` · `/restart` · `/upgrade` · `/cache` · `/storage` · `/dns`
- 代理与规则：`/proxies` · `/group` · `/rules` · `/connections`（支持 WS）· `/providers/proxies` · `/providers/rules`
- 静态面板：`GET /ui` · `GET /ui/*`
- 可选：`dohRouter()`（DoH 路由挂载）
- **支持监听方式**：HTTP、HTTPS/TLS、Unix Socket；支持 CORS 与 Bearer/WS `token` 鉴权。

---

## 已知差异与待办

全仓目前保留 **265 处 `[-]` 移植差异声明**（详见各文件头部注释与 [`PROGRESS.md`](PROGRESS.md)），主要包括：

- **控制面未移植项**：Windows Named Pipe 控制器、`/debug`（`pprof` / `FreeOSMemory`）、子命令 `convert-ruleset` / `generate` / `age`、`post-up` / `post-down` 脚本、`maxprocs`、GeoAutoUpdate 定时器。
- **HTTP pipelining**：`httpserver.cj` 中断连探针在 HTTP pipelining 场景下可能抢读下一个请求体（当前面板客户端不使用 pipelining）。
- **UDP 阻塞风险**：`mutsumi_core/src/tunnel/connection.cj` 中 `ResolveUDP` 可能长时间阻塞 `Process` 循环（代码内已有 `TODO` 标注）。
- **快照代际语义**：`tunnel.ResolveMetadata` 入口单次 load 快照，`Rematch` 重扫使用同一代规则表，配置重载对**下一条连接**生效。
- **模块拆分留白**：`resolve` / `geo` / `profile` 暂合入 `mutsumi_core`，后续若需独立拆包，需反向 4 条包级依赖边。

---

## 相关项目

- [`CLASHIC`](https://github.com/ZEN24426/CLASHIC)：`Clash In Cangjie`，独立客户端。

## 相关文档

- [`PROGRESS.md`](PROGRESS.md)：微内核拆包、编译基线、缺陷修复批次（M1–M6）与 `cjpm` / Cangjie 1.0.6 踩坑记录。
- [`LICENSE`](LICENSE)：GNU General Public License v3.0。

# mutsumi v1.0.0

`mutsumi` 是一个用 **Cangjie（仓颉）1.2.1** 编写的模块化代理微内核，配合控制面 **`mortis_ctl`** 使用。协议栈与配置/API 语义对齐 [mihomo](https://github.com/MetaCubeX/mihomo)（Clash Meta），适用于需要把代理内核嵌入宿主程序或独立部署控制面的场景。

> License：GPL-3.0（衍生自 mihomo，上游版权归 MetaCubeX 与 mihomo contributors；见 [`LICENSE`](LICENSE)）。

## 定位与架构

- **静态库微内核**：9 个 `cjpm` 模块，依赖无环；本仓库不包含 `main()`，由宿主工程按 `path` 依赖接入。
- **数据面/控制面分离**：`mutsumi_*` 提供传输、规则、DNS、TUN 与生命周期能力；`mortis_ctl` 提供配置解析、REST/WS 控制面、信号泵与 TProxy 配置面。
- **规模**：当前 `modules/` 共 529 个 `.cj` 文件、142,306 行（含仓内测试）。

| 模块 | 主要职责 |
|---|---|
| `mutsumi_base` | 基础工具、crypto、net、signal、sync、dnsmsg 等 |
| `mutsumi_log` | 日志接口与订阅分发 |
| `mutsumi_contract` | 跨层常量、context 与回调契约 |
| `mutsumi_schema` | YAML / JSON / structure / convert |
| `mutsumi_core` | tunnel、dns、rules、quic/tls/tun/sniffer/fakeip 等组件 |
| `mutsumi_proto` | 代理协议与传输实现 |
| `mutsumi_outbound` | 出站适配器、代理组、Proxy Provider |
| `mutsumi_inbound` | 入站适配器与监听器 |
| `mortis_ctl` | 控制面（config / hub / executor / route / entry） |

## 支持范围

| 类别 | 能力 |
|---|---|
| 出站 | `direct`、`reject`、`dns`、`http`、`socks5`、`shadowsocks`、`shadowsocksr`、`vmess`、`vless`、`trojan`、`hysteria2`、`tuic`、`anytls`、`snell`、`ssh`、`trusttunnel`、`gost_relay`、`rematch`、`singmux` |
| 入站 | `http`、`socks`、`mixed`、`redir`、`tunnel`、`shadowsocks`、`vmess`、`vless`、`trojan`、`hysteria2`、`tuic`、`anytls`、`snell`、`reality`、`trusttunnel`、`auth` |
| 传输与安全 | TLS 1.2/1.3、ECH、uTLS、REALITY、QUIC/H3、HTTP/2、WebSocket、smux、uot、shadowtls、simpleobfs、v2rayplugin |
| 代理组与规则 | selector / urltest / fallback / loadbalance、Proxy Provider、Rule Provider；domain / ip / geoip / geosite / ipasn / process / simple / logic |
| 嵌入式能力 | `EmbedController` 幂等 Start/Stop/Reload 状态机、`FdTun` 的 `poll + pipe` 唤醒与退出、TUN/iptables 命令总闸（`SetTunAutoSetup` / `SetNetfilterAllowed` / `SetIptablesFatal`）、无锁读侧快照（`RuntimeSnapshot`） |
| 控制面 | `/version`、`/configs`、`/proxies`、`/rules`、`/connections`、`/providers/*`、`/logs`、`/traffic`、`/memory`、`/dns`、`/ui` 等 REST/WS 接口 |

## 构建与单测

要求 Cangjie SDK 1.2.1，验证目标 Linux x86_64。

```sh
source <cangjie-sdk>/envsetup.sh
flock /tmp/cjpm-build.lock cjpm build
flock /tmp/cjpm-build.lock cjpm test -j 4 --no-color --no-progress
```

仓内单测当前为 **42 个用例 / 0 failed**（`cryptoRand` 与 EVP AEAD、Shadowsocks 密码族、QUIC AES 头保护与帧/令牌桶、`FdTun`、`EmbedController`、TUN/iptables 总闸、监听器异常对端回归），不访问外部网络、不占用固定端口。

链接宿主可执行工程时还需要：

- **QuicTLS bridge**：编译 `third_party/quictls/quic_tls_bridge.c` 并链接 `libquictlsbridge.so`；
- **OpenSSL 运行时库**：Linux 宿主默认直链系统 OpenSSL 4.1.1 的 `libssl` / `libcrypto`（本机实测 `-l:libssl.so.4 -l:libcrypto.so.4`），并在 `[target.x86_64-unknown-linux-gnu]` 配置 `link-option` 与 rpath / `LD_LIBRARY_PATH`；
- **瘦身构建参数**：模块默认 `compile-option = "-O2 --lto=thin -s"`，`link-option` 带 `--gc-sections`；宿主可执行工程需同步使用相同的 `-O2 --lto=thin -s` 与 `--gc-sections`（Cangjie 1.2.1 中 `-Os/-Oz` 与 LTO 互斥）。`.cjmetadata -22.71%` 来自 `thin LTO + --gc-sections`；**`--disable-reflection` 未启用**——在 Cangjie 1.2.1 下它会清空 `TypeInfo` 元数据，导致真实 YAML 配置解析字段全空、启动挂起；
- **lean OpenSSL**：`scripts/build-lean-openssl.sh` 基于 OpenSSL 4.0.0 源码验证可移除 zlib/brotli/zstd 共 5 个压缩库依赖，在隔离目录构建同 SONAME（`.so.4`）库，通过 `LD_LIBRARY_PATH`/rpath 接入，不覆盖系统库、不提交 `.so`；Linux 宿主默认仍链接系统 OpenSSL 4.1.1，lean 产物不保证更低 RSS；
- **端到端烟测**：`MIAOMENGCLI_BIN=<release miaomengcli> scripts/smoke-config-boot.sh` 用真实 YAML 配置启动，校验 http/socks5 环回请求、控制面鉴权与 `/rules`、以及 SIGTERM 优雅退出，避免仅靠单测空转的假绿。

## 运行方式

本仓库只产出静态库；宿主最小入口：

```cangjie
import mortis_ctl.hub.entry

main(argv: Array<String>): Int64 {
    // 必须作为 main 的第一条语句，确保信号掩码作用在线程组组长上
    entry.ArmSignals()
    return Int64(entry.Main(argv))
}
```

常用 CLI 参数 / 环境变量：

- `-d <dir>` / `CLASH_HOME_DIR`：工作目录
- `-f <file>` / `CLASH_CONFIG_FILE`：配置文件
- `-config <base64>` / `CLASH_CONFIG_STRING`：内联配置
- `-ext-ui <dir>` / `CLASH_OVERRIDE_EXTERNAL_UI_DIR`：外部面板目录
- `-ext-ctl <addr>`、`-ext-ctl-tls <addr>`、`-ext-ctl-unix <path>`：控制面监听（覆盖 `CLASH_OVERRIDE_EXTERNAL_CONTROLLER*`）
- `-secret <token>`：API/WS 鉴权
- `-t`：仅校验配置；`-v`：输出版本；`-m`：启用 geodata 模式

## 性能基准（v1.0.0 vs mihomo v1.19.35）

测试平台：AMD Ryzen Z1 Extreme（8C16T），Arch Linux，Linux `7.3.8-arch1-1`，`cjHeapSize=2gb`，全回路 `127.0.0.1`。绑核口径：入站侧 A = `4-7`，出站侧 B = `8-11`，压测客户端 C = `2-3,14-15`，靶机 T = `0-1,12-13`；TCP 每档 3 轮取中位。数据实读自 `/tmp/mm-bench/out-wave4-final/compare.md`（Wave4 即 v1.0.0）。空载内存（`smaps_rollup`）受文件系统影响：`/tmp`（tmpfs）的文件映射页计入 `Pss_Shmem`/`Private_Dirty`，`/home`（btrfs）计入 `Pss_File`，两种口径需分别记录、不可混用。

### TCP 吞吐（MB/s）

| 协议 | 用例 | v1.0.0 | mihomo | v1.0.0/mihomo |
|---|---|---:|---:|---:|
| direct | 1x-down | 3006.1 | 7055.5 | 0.43 |
| direct | 1x-up | 2709.0 | 5897.9 | 0.46 |
| direct | 8x-down | 6848.6 | 20127.2 | 0.34 |
| direct | 8x-up | 7177.9 | 17872.9 | 0.40 |
| ss | 1x-down | 1033.1 | 1038.6 | 0.99 |
| ss | 1x-up | 1029.2 | 1347.6 | 0.76 |
| ss | 8x-down | 2686.1 | 2723.0 | 0.99 |
| ss | 8x-up | 2642.8 | 3695.3 | 0.72 |
| trojan | 1x-down | 1453.9 | 1525.8 | 0.95 |
| trojan | 1x-up | 1412.8 | 1553.6 | 0.91 |
| trojan | 8x-down | 3968.5 | 4082.0 | 0.97 |
| trojan | 8x-up | 3893.4 | 4178.3 | 0.93 |
| reality | 1x-down | 1493.1 | 1542.6 | 0.97 |
| reality | 1x-up | 1505.1 | 1546.1 | 0.97 |
| reality | 8x-down | 3813.2 | 3873.8 | 0.98 |
| reality | 8x-up | 3721.9 | 4007.2 | 0.93 |
| hy2 | 1x-down | 156.7 | 880.5 | 0.18 |
| hy2 | 1x-up | 140.6 | 890.1 | 0.16 |
| hy2 | 8x-down | 235.6 | 829.9 | 0.28 |
| hy2 | 8x-up | 143.8 | 849.3 | 0.17 |
| hy2bw | 1x-down | 113.1 | 117.1 | 0.97 |
| hy2bw | 1x-up | 118.6 | 116.8 | 1.02 |
| hy2bw | 8x-down | 118.1 | 117.0 | 1.01 |
| hy2bw | 8x-up | 118.3 | 116.7 | 1.01 |

`hy2bw` 为 hysteria2 的 1000 Mbps 限速档；无限速 `hy2` 吞吐仍受仓颉 QUIC 栈约束。

### TCP 8 流峰值内存 HWM（B 侧，MB）

| 协议 | v1.0.0 | mihomo |
|---|---:|---:|
| direct | 34 | 49 |
| ss | 58 | 53 |
| trojan | 43 | 55 |
| reality | 50 | 57 |
| hy2 | 132 | 61 |
| hy2bw | 174 | 58 |

### UDP 关键档位（MB/s loss% p50 ms）

| 协议 | 用例 | v1.0.0 | mihomo |
|---|---|---|---|
| direct | 1200B-w64 | 349.42 / 0 / 0.115 | 341.22 / 0 / 0.150 |
| direct | 1200B-w256 | 43.59 / 0.78 / 0.221 | 45.02 / 0.82 / 0.179 |
| ss | 1200B-w64 | 50.12 / 0 / 1.347 | 90.23 / 0 / 0.749 |
| ss | 1200B-w256 | 44.54 / 0.96 / 1.464 | 44.46 / 0.955 / 0.825 |
| hy2 | 1200B-w64 | 25.82 / 0 / 1.858 | 97.88 / 0 / 0.709 |
| hy2 | 1200B-w256 | 18.22 / 1.92 / 1.910 | 37.06 / 0.825 / 1.198 |

### 延迟、单实例内存与冷启动

| 用例 | 指标 | v1.0.0 | mihomo |
|---|---|---:|---:|
| socks5-keep | p50 / p99 ms | 0.028 / 0.066 | 0.027 / 0.049 |
| socks5-short | p50 / p99 ms | 0.109 / 0.204 | 0.08 / 0.194 |
| http-keep | p50 / p99 ms | 0.026 / 0.072 | 0.03 / 0.072 |
| http-short | p50 / p99 ms | 0.102 / 0.21 | 0.072 / 0.175 |
| 单实例 | HWM kB | 94992 | 54996 |
| 冷启动 | 中位 ms | 61 | 67 |

### 完整性

`ss` / `reality` / `hy2` 8 流 × 16 MiB（总 128 MiB/协议）双端逐流 SHA256 一致，`bad=0`；畸形配置、TCP RST、截断/随机 UDP/QUIC 噪声轰炸后主进程存活且后续正常连接不受影响。

## 已知边界

- **TCP 半关闭**：仓颉标准库 `TcpSocket` 暂不支持 `shutdownWrite`，当前代理链路不做写半关闭的精确映射。
- **Linux 定时地板**：运行时 `schmon` 存在 10 ms 定时粒度；QUIC 热路径已通过 `poll + pipe` 唤醒绕过该地板，其余普通定时循环仍受其约束。
- 其他协议/控制面移植差异见 [`PROGRESS.md`](PROGRESS.md) 与各源码文件头部说明。

## 相关文档

- [`CHANGELOG.md`](CHANGELOG.md)：版本演进摘要
- [`PROGRESS.md`](PROGRESS.md)：拆包、缺陷批次与实现说明
- [`LICENSE`](LICENSE)：GNU GPL v3.0

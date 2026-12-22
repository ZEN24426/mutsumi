# miaomeng — mihomo 内核的仓颉（Cangjie）实现

A Cangjie-language implementation of the [mihomo](https://github.com/MetaCubeX/mihomo)
(Clash Meta) proxy kernel.

> **License / 许可**：本项目按 mihomo 的行为逐协议移植（derivative work），
> 上游以 **GPL-3.0** 发布，因此本仓库同样以 **GPL-3.0** 授权，版权与许可证声明见
> [`LICENSE`](LICENSE)。上游：Copyright (C) MetaCubeX and mihomo contributors.

## 目标 / Goal

不是"照着写一个代理"，而是**与上游逐字节对齐**：同一个配置、同一段流量，
在真实上游进程面前互通，错误文案逐字一致。每条协议都以 Go 侧为 oracle 做
字节级对拍，并保留可复跑的回归。

## 已覆盖的协议 / Protocol coverage

| 方向 | 已实现 |
|---|---|
| 出站 | shadowsocks(2022-blake3 / AEAD / classic) · vless · vmess · trojan · hysteria2 · tuic v5 · anytls · snell v1–v6 · gost-relay(over WS) · simple-obfs · v2ray-plugin · shadow-tls v1/v2/v3 |
| 入站 | http · socks · mixed · redir · tproxy · tun · shadowsocks(2022 + 多用户) · vless · vmess · trojan · hysteria2(含 realm) · tuic · anytls · snell · reality · shadow-tls |
| 传输/安全 | TLS 1.2/1.3 纯仓颉记录层与握手状态机 · uTLS 指纹表（17 个 ClientHelloID 字节级复现）· REALITY 双向 · QUIC/H3 · WebSocket(含 0-RTT 早期数据) · mux |
| 规则/内核 | 配置解析 · 地理数据(远端下载 + ETag) · 嗅探 · fake-ip DNS 池 ·  provider/代理组调度 · REST API(control panel) · 信号热重载 · TUN |

## 结构 / Layout

```
src/
  adapter/{inbound,outbound}/   出入站适配层与协议选项解析
  transport/                    各协议传输层（shadowtls / snell / hysteria2 / gost / …）
  listener/                     入站监听与配置
  component/tls/                纯仓颉 TLS：记录层、1.3 状态机、指纹表、REALITY
  common/{crypto,net}/          算法（BLAKE2b/3、Argon2id…）与连接抽象
  hub/                          REST 控制接口
  dns/  rule/  profile/  …      解析、规则、订阅
cjpm.toml                       包定义（output-type = static）
```

## 构建 / Build

需要 [Cangjie SDK](https://github.com/cang-lang)（本项目在 1.2.1 / SDK 26.0 上开发）。

```sh
source <cangjie-sdk>/envsetup.sh
cjpm build                       # 产物在 target/release/
```

Linux x86_64 之外的目标（如 `aarch64-linux-ohos`）用
`cjpm build --target aarch64-linux-ohos`，需设置 `DEVECO_OH_NATIVE_HOME`。

## 验证方式 / How it is verified

回归工程与内核源码分开维护：数百个用例直接对拍 Go 侧生成的向量、
在真上游进程（mihomo / uTLS / gost / hysteria 等）双向打流量，并把
"上游会打印什么日志、返回什么错误串"也写成断言。任何改动都要跑过
同一构建的连续三轮全量才算完成。

## 状态 / Status

仍在按批次推进，逐条对齐上游 post-v1.19.35 的变更；
未尽项（ECH 客户端、Mieru/Sudoku 入站、WireGuard/SSH 等长尾出站、
v3 数据面吞吐、无根证书库下的严格校验等）尚未在这里逐条列出，
后续会补一份 parity 清单。

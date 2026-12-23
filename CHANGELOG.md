# Changelog

## v1.0.0

首个正式版，基于 `v1.0.0-rc3` 收口。

### 测试与稳定性

- 新增仓内确定性单元测试（`cjpm test` 一键运行，26 个用例 / 0 failed）：`cryptoRand` 多线程唯一性、EVP AEAD 加解密与池并发、Shadowsocks 5 族密码与流密码、QUIC 原生 AES 头保护与帧/varint/令牌桶、`FdTun` 唤醒退出、`EmbedController` 生命周期、TUN/iptables 沙箱命令总闸。
- 修复监听器 accept 循环在恶意连接被 accept 后立即 RST 时因 `RemoteAddr()` 抛异常而退出的问题；覆盖 `mixed`、`http`、`socks` 三个入站监听器，并加入回归测试。
- 完成 20 轮 `EmbedController` 启停 fd/内存长稳检查、`SIGINT`/`SIGTERM` 亚秒级退出门禁、畸形 YAML 与 TCP/UDP/QUIC 噪声容错验证。

### 性能（Wave4 收口）

- QUIC 热路径引入 `poll + pipe` 唤醒替代短超时轮询、原生 AES 头保护、批量流分片与发送速率令牌桶。
- Shadowsocks UDP 复用 EVP 上下文并加速 HKDF-SHA1；`cryptoRand` 复用进程级只读熵句柄，移出全局锁。
- 8 流×16 MiB 的 `ss` / `reality` / `hy2` 逐流 SHA256 一致性 `bad=0`，畸形输入后正常连接不受影响。

### 版本与卫生

- 9 个模块 `cjpm.toml`、`constant.Version`、CLI 版本输出与 TrustTunnel UA 统一为 `1.0.0`。
- 清理未使用的导入、变量、私有辅助函数与安全可改写的语法警告；`cjpm build` 全量警告由 482 条降至 113 条，剩余为仓颉 1.0.6 SDK deprecated API、有意保留的特性开关常量及 `@C` struct 必需初始化函数。
- 核对根目录 `LICENSE` 为完整 GPL-3.0 文本。

## 早期版本

- `v1.0.0-rc1` / `rc2` / `rc3`：完成 9 模块微内核拆包、协议栈移植、控制面 REST/WS 与 Wave 1–4 性能收口。

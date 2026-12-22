package mutsumi_core.component.mptcp

// 对照 mihomo component/mptcp/mptcp_go121.go / mptcp_go120.go（46 行）。
//
// 【批 42 破案：Linux MPTCP 用户态 API 真相】
// Linux 内核没有 setsockopt(TCP_MULTIPATH_TCP)——不存在该选项（曾误记 29 号，
// 实为 TCP_REPAIR_WINDOW：误设会 EPERM，有 CAP_NET_ADMIN 时会真设 repair
// window，属错误操作，必须清除）。Linux 启用 MPTCP 的唯一路径是创建 socket
// 时指定协议号：socket(AF_INET, SOCK_STREAM, IPPROTO_MPTCP=262)（Go
// net.Dialer.SetMultipathTCP 即此实现，创建失败回退 IPPROTO_TCP）。std.net
// TcpSocket/TcpServerSocket 构造无 protocol 参数注入点 → Cangjie 版无法在
// std.net 体系内创建 MPTCP socket → 全功能 [-]（诚实降级，对照上游 go1.20
// 构建 mptcp_go120.go 的 MultipathTCPAvailable=false 先例）。
//
// 本包保留：常量语义、选项全链（config mp-tcp → 出站 → dialer.WithMPTCP →
// 全局开关 SetMPTCP）与唯一真实可用的查询 API TCP_IS_MPTCP(43)。
// 未来若引入 FFI socket(2)/connect(2) 全套（IPPROTO_MPTCP 创建），在此包
// 替换实现即可，消费方接线无需变动。

import std.net.{TcpServerSocket, TcpSocket}

// MultipathTCPAvailable 对照 mptcp_go120.go（恒 false）——Cangjie std.net 无
// protocol 参数注入点，无法创建 IPPROTO_MPTCP socket。
public const MultipathTCPAvailable: Bool = false

// std.net SocketOptions 无下列 TCP 级常量（仅 SOL_SOCKET/IPPROTO_TCP 本身）——自定义。
public const IPPROTO_TCP: Int32 = 6
// TCP_IS_MPTCP：查询 socket 是否为 MPTCP 连接（内核 uapi/linux/tcp.h，唯一
// 真实可用的 MPTCP 查询 API；std.net 创建的 socket 恒 TCP，查询恒 false）。
public const TCP_IS_MPTCP: Int32 = 43

// IsSocketMPTCP 查询 TCP 客户端 socket 是否为 MPTCP 连接。
// std.net socket 恒普通 TCP → 恒 false；API 保留供未来 FFI 路径对拍验证。
public func IsSocketMPTCP(sock: TcpSocket): Bool {
    try {
        return sock.getSocketOptionIntNative(IPPROTO_TCP, TCP_IS_MPTCP) != 0
    } catch (e: Exception) {
        return false
    }
}

// IsServerMPTCP 查询 TCP 监听 socket 是否为 MPTCP。
public func IsServerMPTCP(svr: TcpServerSocket): Bool {
    try {
        return svr.getSocketOptionIntNative(IPPROTO_TCP, TCP_IS_MPTCP) != 0
    } catch (e: Exception) {
        return false
    }
}

// DHCP 客户端（对照 mihomo component/dhcp/{dhcp.go,conn.go}）
// 差异：
//   - 上游依赖 insomniacslk/dhcp 的 DHCPv4 报文构造/解析，此处按 RFC 2131/2132 手写子集
//     （DISCOVER 构造 + OFFER 解析，仅取 Domain Name Server option 6）；
//   - 上游 Linux 监听 255.255.255.255:68 + SO_BINDTODEVICE（Cangjie std.net 无 UdpSocket
//     bindToDevice），此处监听 0.0.0.0:clientPort（同样可收广播）+ xid 过滤，接口绑定弱化；
//   - 特权端口（68/67 < 1024）与测试高位端口并存：公共 API 沿用上游固定 68/67，
//     Ex 变体开放 clientPort/serverAddr/timeoutMs 供测试注入。
package mutsumi_core.component.dhcp

import mutsumi_base.common.netip
import mutsumi_core.component.iface
import std.collection.ArrayList
import std.net.{IPAddress, IPSocketAddress, SocketAddress, SocketTimeoutException, UdpSocket}
import std.random.Random
import std.sync.{MultiConditionMonitor, ConditionID}
import std.time.DateTime

func dhcpNowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// DHCP 报文固定头长度（RFC 2131 Section 2：op..file 共 236 字节）。
public const DHCP_HEADER_LEN: Int64 = 236

// Magic cookie（RFC 2131：99.130.83.99）。
let DHCP_MAGIC: Array<UInt8> = [0x63, 0x82, 0x53, 0x63]

// DHCP option 码（RFC 2132）。
let OPT_PAD: UInt8 = 0
let OPT_END: UInt8 = 255
let OPT_SUBNET_MASK: UInt8 = 1
let OPT_ROUTER: UInt8 = 3
let OPT_DNS: UInt8 = 6
let OPT_DHCP_MESSAGE_TYPE: UInt8 = 53
let OPT_PARAMETER_REQUEST_LIST: UInt8 = 55

// DHCP 消息类型（option 53 取值）。
let MSG_DISCOVER: UInt8 = 1
let MSG_OFFER: UInt8 = 2

// SOL_SOCKET/SO_BROADCAST（Linux 通用套接字层，发送受限广播需要）。
let SOL_SOCKET_OPT: Int32 = 1
let SO_BROADCAST_OPT: Int32 = 6

// 生产端口（上游 conn.go：Linux 客户端 68、服务器 67）。
public const DHCP_CLIENT_PORT: UInt16 = 68
public const DHCP_SERVER_PORT: UInt16 = 67
public const DHCP_BROADCAST_SERVER: String = "255.255.255.255"

// 随机 xid（事务 ID，非机密用途；std.random 无硬件熵源，对照 uuid.cj 折中说明）。
func randomXid(): Array<UInt8> {
    let r = Random()
    return [UInt8(r.nextUInt64() & 0xff), UInt8((r.nextUInt64() >> 8) & 0xff), UInt8((r.nextUInt64() >> 16) & 0xff), UInt8((r.nextUInt64() >> 24) & 0xff)]
}

// BuildDiscoverPacket 构造 DHCPDISCOVER 报文（对照 dhcpv4.NewDiscovery(WithBroadcast,
// WithRequestedOptions(OptionDomainNameServer)) + ToBytes）。
// 全 public 供 verify 报文向量测试。
public func BuildDiscoverPacket(mac: Array<UInt8>, xid: Array<UInt8>): Array<UInt8> {
    // 头 236 + cookie 4 + [53,1,DISCOVER] 3 + [55,1,DomainNameServer] 3 + [END] 1 = 247
    let pkt = Array<UInt8>(247, repeat: 0)
    pkt[0] = 1 // op: BOOTREQUEST
    pkt[1] = 1 // htype: Ethernet
    pkt[2] = 6 // hlen
    pkt[3] = 0 // hops
    pkt[4] = xid[0]
    pkt[5] = xid[1]
    pkt[6] = xid[2]
    pkt[7] = xid[3]
    pkt[10] = 0x80 // flags: 广播位（WithBroadcast(true)）
    pkt[11] = 0x00
    for (i in 0..6) {
        pkt[28 + i] = mac[i] // chaddr
    }
    pkt[236] = DHCP_MAGIC[0]
    pkt[237] = DHCP_MAGIC[1]
    pkt[238] = DHCP_MAGIC[2]
    pkt[239] = DHCP_MAGIC[3]
    // option 53: DHCP Message Type = DISCOVER
    pkt[240] = OPT_DHCP_MESSAGE_TYPE
    pkt[241] = 1
    pkt[242] = MSG_DISCOVER
    // option 55: Parameter Request List = Domain Name Server(6)
    pkt[243] = OPT_PARAMETER_REQUEST_LIST
    pkt[244] = 1
    pkt[245] = OPT_DNS
    // end
    pkt[246] = OPT_END
    return pkt
}

// BuildOfferPacket 构造 DHCPOFFER 应答（供测试假 DHCP 服务器；上游无此导出，
// 测试基础设施专用）。
public func BuildOfferPacket(xid: Array<UInt8>, yiaddr: Array<UInt8>, dnsServers: Array<Array<UInt8>>): Array<UInt8> {
    // 头 236 + cookie 4 + [53,1,OFFER] 3 + [6,4N,IPs] + [END] 1
    let dnsLen = dnsServers.size * 4
    let total = 240 + 3 + (2 + dnsLen) + 1
    let pkt = Array<UInt8>(total, repeat: 0)
    pkt[0] = 2 // op: BOOTREPLY
    pkt[1] = 1
    pkt[2] = 6
    pkt[3] = 0
    pkt[4] = xid[0]
    pkt[5] = xid[1]
    pkt[6] = xid[2]
    pkt[7] = xid[3]
    pkt[10] = 0x80
    pkt[11] = 0x00
    for (i in 0..4) {
        pkt[16 + i] = yiaddr[i] // yiaddr
    }
    pkt[236] = DHCP_MAGIC[0]
    pkt[237] = DHCP_MAGIC[1]
    pkt[238] = DHCP_MAGIC[2]
    pkt[239] = DHCP_MAGIC[3]
    // option 53: DHCP Message Type = OFFER
    pkt[240] = OPT_DHCP_MESSAGE_TYPE
    pkt[241] = 1
    pkt[242] = MSG_OFFER
    // option 6: Domain Name Server
    var off = 243
    pkt[off] = OPT_DNS
    pkt[off + 1] = UInt8(dnsLen)
    off += 2
    for (i in 0..dnsServers.size) {
        for (j in 0..4) {
            pkt[off + i * 4 + j] = dnsServers[i][j]
        }
    }
    off += dnsLen
    pkt[off] = OPT_END
    return pkt
}

// ParseOfferPacket 解析 DHCPOFFER 并提取 DNS 服务器列表（对照 receiveOffer 的
// MessageType/xid/DNS() 过滤链）。
// 返回 None = 不匹配（MessageType 非 OFFER / xid 不匹配 / 报文损坏），调用方继续收包；
// 返回 Some(addrs) = 匹配成功。差异：上游 DNS 空时立即放弃等待（return nil），
// 此处并入 None 继续等超时（报文级过滤无法区分"跳过"与"终止"，行为差异仅为
// 错误返回时机，最终错误一致为超时）。
public func ParseOfferPacket(pkt: Array<UInt8>, xid: Array<UInt8>): Option<Array<netip.Addr>> {
    if (pkt.size < 241) {
        return None // 头 + cookie 不完整
    }
    if (pkt[0] != 2) {
        return None // 非 BOOTREPLY
    }
    if (pkt[4] != xid[0] || pkt[5] != xid[1] || pkt[6] != xid[2] || pkt[7] != xid[3]) {
        return None // 事务 ID 不匹配
    }
    if (pkt[236] != DHCP_MAGIC[0] || pkt[237] != DHCP_MAGIC[1] || pkt[238] != DHCP_MAGIC[2] || pkt[239] != DHCP_MAGIC[3]) {
        return None // magic cookie 不符
    }
    var msgType: UInt8 = 0
    var dnsBytes: Option<Array<UInt8>> = None
    var i = 240
    while (i < pkt.size) {
        let code = pkt[i]
        if (code == OPT_PAD) {
            i += 1
            continue
        }
        if (code == OPT_END) {
            break
        }
        if (i + 1 >= pkt.size) {
            break // 截断的 option 头
        }
        let len = Int64(pkt[i + 1])
        if (i + 2 + len > pkt.size) {
            break // 截断的 option 数据
        }
        if (code == OPT_DHCP_MESSAGE_TYPE && len >= 1) {
            msgType = pkt[i + 2]
        }
        if (code == OPT_DNS && len > 0) {
            let data = Array<UInt8>(len, repeat: 0)
            for (j in 0..len) {
                data[j] = pkt[i + 2 + j]
            }
            dnsBytes = Some(data)
        }
        i += 2 + len
    }
    if (msgType != MSG_OFFER) {
        return None
    }
    match (dnsBytes) {
        case Some(data) =>
            if (data.size % 4 != 0 || data.size == 0) {
                return None
            }
            let addrs = ArrayList<netip.Addr>()
            var k = 0
            while (k + 4 <= data.size) {
                addrs.add(netip.AddrFrom4([data[k], data[k + 1], data[k + 2], data[k + 3]]))
                k += 4
            }
            return Some(addrs.toArray())
        case None =>
            return None
    }
}

// listenDHCPClient 监听 DHCP 客户端端口（对照 conn.go ListenDHCPClient）。
// 差异：上游经 dialer.ListenPacket + WithInterface + WithAddrReuse；Cangjie std.net
// UdpSocket 无 bindToDevice，fallbackBind 会把广播监听地址替换成接口 IP（破坏收广播
// 语义），故此处直接 UdpSocket(bindAt) + SO_BROADCAST + xid 应用层过滤，不走 dialer。
func listenDHCPClient(clientPort: UInt16): (Option<UdpSocket>, Option<Exception>) {
    let sock = UdpSocket(bindAt: IPSocketAddress(IPAddress.parse("0.0.0.0"), clientPort))
    sock.reuseAddress = true // 对照 WithAddrReuse
    try {
        // 发送受限广播（255.255.255.255）需要 SO_BROADCAST；测试单播场景设置无害
        sock.setSocketOptionIntNative(SOL_SOCKET_OPT, SO_BROADCAST_OPT, 1)
    } catch (e: Exception) {
        sock.close()
        return (None, Some(e))
    }
    try {
        sock.bind()
    } catch (e: Exception) {
        sock.close()
        return (None, Some(e))
    }
    return (Some(sock), None)
}

// receiveOffer 异步收 OFFER（对照 dhcp.go receiveOffer：MessageType/xid 过滤 + DNS 提取）。
// 并发纪律（第四十一批 run3 SIGSEGV 教训）：
//   - close 由收线程独占——主线程跨线程 close 一个正阻塞 receiveFrom 的 socket
//     与收线程构成 use-after-free 竞态，可破坏堆并在进程任意后续点随机段错误
//     （实测崩在 tConfig String.split，与 DHCP 代码毫无调用关系）；
//   - 收线程 receiveTimeout=200ms 周期唤醒检查 abort 标志，主线程超时/发送失败
//     仅置 abort + fut.get() 等收线程自行 close，全路径无跨线程 close。
class OfferHolder {
    private let mcm: MultiConditionMonitor = MultiConditionMonitor()
    private let cid: ConditionID
    private var v: Option<Array<netip.Addr>> = None
    private var err: Option<Exception> = None
    private var done: Bool = false
    private var aborted: Bool = false

    init() {
        mcm.lock()
        cid = mcm.newCondition()
        mcm.unlock()
    }

    func setResult(addrs: Array<netip.Addr>): Unit {
        mcm.lock()
        if (!done) {
            v = Some(addrs)
            done = true
            mcm.notifyAll(cid)
        }
        mcm.unlock()
    }

    // abort 主线程通知收线程退出（不直接 close socket——close 由收线程独占）。
    func abort(): Unit {
        mcm.lock()
        aborted = true
        mcm.notifyAll(cid)
        mcm.unlock()
    }

    // isAborted 收线程 receiveFrom 超时唤醒后的退出检查。
    func isAborted(): Bool {
        mcm.lock()
        let a = aborted
        mcm.unlock()
        return a
    }

    func waitTimeout(ms: Int64): (Option<Array<netip.Addr>>, Option<Exception>) {
        let deadline = dhcpNowMs() + ms
        mcm.lock()
        while (!done) {
            let remain = deadline - dhcpNowMs()
            if (remain <= 0) {
                mcm.unlock()
                return (None, Some(Exception("dhcp: not responding")))
            }
            mcm.wait(cid, timeout: Duration.millisecond * remain)
        }
        let rv = v
        let re = err
        mcm.unlock()
        return (rv, re)
    }
}

// ResolveDNSFromDHCPEx 从 DHCP 获取 DNS 服务器（对照 dhcp.go ResolveDNSFromDHCP，
// 端口/目标/超时可注入供测试）。
public func ResolveDNSFromDHCPEx(ifaceName: String, clientPort: UInt16, serverAddr: String, serverPort: UInt16, timeoutMs: Int64): (Option<Array<netip.Addr>>, Option<Exception>) {
    // 接口存在性 + MAC（对照 iface.ResolveInterface → HardwareAddr）
    let (ifaceObj, ierr) = iface.ResolveInterface(ifaceName)
    if (ierr.isSome()) {
        return (None, ierr)
    }
    let mac = ifaceObj.getOrThrow().HardwareAddr

    let (sockOpt, lerr) = listenDHCPClient(clientPort)
    if (lerr.isSome()) {
        return (None, lerr)
    }
    let sock = sockOpt.getOrThrow()

    let xid = randomXid()
    let discovery = BuildDiscoverPacket(mac, xid)

    let holder = OfferHolder()
    // 收包线程（对照 go receiveOffer；close 由本线程独占——见 OfferHolder 并发纪律注释）
    let fut = spawn {
        try {
            sock.receiveTimeout = Duration.millisecond * 200 // 周期唤醒检查 abort
            let buf = Array<UInt8>(1500, repeat: 0)
            while (true) {
                if (holder.isAborted()) {
                    break
                }
                var n: Int64 = 0
                try {
                    let (_, rn) = sock.receiveFrom(buf)
                    n = rn
                } catch (te: SocketTimeoutException) {
                    continue // 200ms 唤醒：回环顶重查 abort
                }
                if (n > 0) {
                    let pkt = Array<UInt8>(n, repeat: 0)
                    for (i in 0..n) {
                        pkt[i] = buf[i]
                    }
                    match (ParseOfferPacket(pkt, xid)) {
                        case Some(addrs) =>
                            holder.setResult(addrs)
                            break
                        case None =>
                            () // 继续收
                    }
                }
            }
        } catch (e: Exception) {
            // 读取异常：静默退出，等待方按超时收场（对照上游 err return）
            ()
        }
        sock.close() // close 唯一属主：收包线程
    }

    // 发送 DISCOVER（对照 WriteTo 255.255.255.255:67）
    try {
        sock.sendTo(IPSocketAddress(IPAddress.parse(serverAddr), serverPort), discovery)
    } catch (e: Exception) {
        holder.abort()
        fut.get() // 等收线程退出并完成 close
        return (None, Some(e))
    }

    let (addrs, err) = holder.waitTimeout(timeoutMs)
    if (addrs.isNone()) {
        // 超时（或异常收场）：通知收线程退出并等其 close 完成后返回
        holder.abort()
    }
    fut.get()
    return (addrs, err)
}

// ResolveDNSFromDHCP 生产入口（上游签名：固定 68/67 广播 + 60s 超时）。
public func ResolveDNSFromDHCP(ifaceName: String): (Option<Array<netip.Addr>>, Option<Exception>) {
    return ResolveDNSFromDHCPEx(ifaceName, DHCP_CLIENT_PORT, DHCP_BROADCAST_SERVER, DHCP_SERVER_PORT, 60_000)
}

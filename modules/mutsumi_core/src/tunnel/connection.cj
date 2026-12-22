package mutsumi_core.tunnel

// 对照 mihomo tunnel/connection.go。
// 差异：
//   - Go chan C.PacketAdapter → packetQueue（std.sync MultiConditionMonitor
//     有界队列：tryPush 满即 false、close 清空并唤醒 pop 等待者）；
//   - Go packetSender.targetToOrigin 以 netip.Addr 为键；Cangjie netip.Addr
//     无 Hashable 保证，改以 addr.toString() 为键（4in6 与 v4 字符串可区分，
//     键区分性与 Go netip.Addr 可比键一致）；
//   - pc.ResolveUDP 无 err 通道（constant.PacketConn 契约）：失败经随后的
//     DstIP.IsValid() 兜底（[-] Go 的 ResolveUDP 错误日志分支）；
//   - Go ctx/cancel（sender 生命周期）由队列 closed 状态承载：Close 即
//     pop 返回 None 退出 Process、tryPush 拒绝并 Drop。

import std.collection.{ArrayList, HashMap}
import std.sync.{MultiConditionMonitor, ConditionID, Mutex}
import std.time.DateTime

import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_log.log.{Debugln, Warnln}

// packetQueue：有界包队列（对照 Go chan C.PacketAdapter）。
// 单 MultiConditionMonitor 守护 items + closed；pop 阻塞至有数据或关闭。
class packetQueue {
    private let mon = MultiConditionMonitor()
    private let cid: ConditionID
    private let capacity: Int64
    private var items = ArrayList<constant.PacketAdapter>()
    private var closed = false

    init(capacity: Int64) {
        this.capacity = capacity
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    // tryPush：非阻塞入队；已关闭或已满返回 false（对齐 Go select default）。
    func tryPush(item: constant.PacketAdapter): Bool {
        this.mon.lock()
        if (this.closed || this.items.size >= this.capacity) {
            this.mon.unlock()
            return false
        }
        this.items.add(item)
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        return true
    }

    // pop：阻塞出队；队列关闭且清空后返回 None。
    func pop(): Option<constant.PacketAdapter> {
        this.mon.lock()
        while (true) {
            if (this.items.size > 0) {
                let item = this.items.remove(at: 0)
                this.mon.unlock()
                return Some(item)
            }
            if (this.closed) {
                this.mon.unlock()
                return None
            }
            this.mon.wait(this.cid, timeout: Duration.second)
        }
        return None
    }

    // close：标记关闭、清空并 Drop 残留包、唤醒所有 pop 等待者。
    func close(): Unit {
        this.mon.lock()
        this.closed = true
        let remaining = this.items.toArray()
        this.items.clear()
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        for (item in remaining) {
            item.Drop()
        }
    }
}

// packetSender：chan 版 C.PacketSender（对照 Go connection.go packetSender）。
// 保证包按序且非阻塞地发送；NAT 目的地址映射双向表。
class packetSender <: constant.PacketSender {
    let q = packetQueue(senderCapacity)
    let mappingMutex = Mutex()
    let originToTarget = HashMap<String, netip.Addr>()
    let targetToOrigin = HashMap<String, netip.Addr>()

    public func AddMapping(originMetadata: constant.Metadata, metadata: constant.Metadata): Unit {
        this.mappingMutex.lock()
        let originKey = originMetadata.toString()
        let originAddr = originMetadata.DstIP
        let targetAddr = metadata.DstIP
        // 仅在记录非法时覆写（对齐 Go !addr.IsValid() 分支；HashMap.add 覆盖旧值）
        match (this.originToTarget.get(originKey)) {
            case Some(addr) =>
                if (!addr.IsValid()) {
                    this.originToTarget.add(originKey, targetAddr)
                }
            case None =>
                this.originToTarget.add(originKey, targetAddr)
        }
        let targetKey = targetAddr.toString()
        match (this.targetToOrigin.get(targetKey)) {
            case Some(addr) =>
                if (!addr.IsValid()) {
                    this.targetToOrigin.add(targetKey, originAddr)
                }
            case None =>
                this.targetToOrigin.add(targetKey, originAddr)
        }
        this.mappingMutex.unlock()
    }

    public func RestoreReadFrom(addr: netip.Addr): netip.Addr {
        this.mappingMutex.lock()
        let originOpt = this.targetToOrigin.get(addr.toString())
        this.mappingMutex.unlock()
        match (originOpt) {
            case Some(originAddr) =>
                if (originAddr.IsValid()) {
                    return originAddr
                }
            case None =>
                ()
        }
        return addr
    }

    // processPacket：单包出站处理——映射命中直接构造目的地址；
    // 未命中走 PreHandleMetadata + Pure + ResolveUDP + 建立映射。
    func processPacket(pc: constant.PacketConn, packet: constant.PacketAdapter): Unit {
        let metadata = packet.Metadata()

        var addrOpt: Option<net.UDPAddr> = None

        this.mappingMutex.lock()
        let targetAddrOpt = this.originToTarget.get(metadata.toString())
        this.mappingMutex.unlock()

        match (targetAddrOpt) {
            case Some(targetAddr) =>
                if (targetAddr.IsValid()) {
                    addrOpt = Some(net.UDPAddrFromAddrPort(netip.AddrPortFrom(targetAddr, metadata.DstPort)))
                }
            case None =>
                ()
        }

        if (addrOpt.isNone()) {
            let originMetadata = metadata
            let m = metadata.Clone() // 不修改 PacketAdapter 的 metadata

            let _ = PreHandleMetadata(m) // 错误已在 handleUDPConn 预检
            let mPure = m.Pure()
            if (mPure.Host != "") {
                // TODO: ResolveUDP 可能长时间阻塞 Process 循环，
                //       但需保持顺序发送故不能开新线程（对齐 Go 注释）
                pc.ResolveUDP(context.Background(), mPure)
            }

            if (!mPure.DstIP.IsValid()) {
                Warnln("[UDP] Destination ip not valid: ${mPure.toString()}")
                return
            }
            this.AddMapping(originMetadata, mPure)
            addrOpt = mPure.UDPAddr()
        }
        let _ = handleUDPToRemote(packet, pc, addrOpt)
    }

    public func Process(pc: constant.PacketConn, wb: constant.WriteBackProxy): Unit {
        while (true) {
            match (this.q.pop()) {
                case Some(packet) =>
                    wb.UpdateWriteBack(packet)
                    this.processPacket(pc, packet)
                case None =>
                    return // sender closed
            }
        }
    }

    public func Send(packet: constant.PacketAdapter): Unit {
        // 关闭后或队列满均 Drop（对齐 Go select default 分支）
        if (!this.q.tryPush(packet)) {
            packet.Drop()
        }
    }

    public func Close(): Unit {
        this.q.close()
    }

    public func DoSniff(metadata: constant.Metadata): Unit {
        return
    }
}

// NewPacketSender：chan 版 C.PacketSender（对齐 Go newPacketSender）。
public func NewPacketSender(): constant.PacketSender {
    return packetSender()
}

// handleUDPToRemote：向远端写一个包并重置读超时（对齐 Go connection.go）。
func handleUDPToRemote(packet: constant.UDPPacket, pc: constant.PacketConn, addr: Option<net.UDPAddr>): Option<Exception> {
    match (addr) {
        case None =>
            return Some(Exception("udp addr invalid"))
        case Some(a) =>
            let data = packet.Data()
            let (_, err) = pc.WriteTo(data, 0, data.size, a)
            if (err.isSome()) {
                return err
            }
            // reset timeout
            pc.SetReadDeadline(nowMs() + udpTimeoutMs)
            return None
    }
}

// HandleUDPToLocal：远端回包写回本地的常驻循环。
// finally：sender.Close / pc.Close / CloseAllLocalConn / natTable.Delete
// （对齐 Go defer 链；公开供 verify 测试直查）。
public func HandleUDPToLocal(writeBack: constant.WriteBack, pc: constant.PacketConn, sender: constant.PacketSender,
    key: String, oAddrPort: netip.AddrPort): Unit {
    var warnedUnknownAddr = false
    try {
        while (true) {
            pc.SetReadDeadline(nowMs() + udpTimeoutMs)
            let r = pc.WaitReadFrom()
            if (r.Err.isSome()) {
                return
            }
            let data = r.Data

            // from 非 UDPAddr 时强制替换为 oAddrPort（对齐 Go 类型断言失败分支）
            let fromUDPAddr: net.UDPAddr
            match (r.Addr as net.UDPAddr) {
                case Some(ua) =>
                    fromUDPAddr = ua
                case None =>
                    fromUDPAddr = net.UDPAddrFromAddrPort(oAddrPort)
                    // 代理出站的自定义地址（hysteria2/tuic）是协议层的正常回包地址，
                    // 逐包告警会打出十万行日志；只有真不认识的地址才告警，且每连接至多一次。
                    if (!warnedUnknownAddr && !(r.Addr is net.ProxyAddr)) {
                        warnedUnknownAddr = true
                        Warnln("server return a [${r.Addr.toString()}](${r.Addr.toString()}) which isn't a UDPAddr, force replace to (${oAddrPort.toString()}), this may be caused by a wrongly implemented server")
                    }
            }

            var fromAddrPort = netip.AddrPortFrom(fromUDPAddr.IP, fromUDPAddr.Port)
            let fromAddr = sender.RestoreReadFrom(fromAddrPort.addr.Unmap()).Unmap()

            // restore DestinationNAT
            fromAddrPort = netip.AddrPortFrom(fromAddr, fromAddrPort.Port())

            let (_, err) = writeBack.WriteBack(data, net.UDPAddrFromAddrPort(fromAddrPort))
            r.Put()
            if (err.isSome()) {
                return
            }
        }
    } finally {
        sender.Close()
        try {
            pc.Close()
        } catch (_: Exception) {
        }
        CloseAllLocalConn(key)
        natTable.Delete(key)
    }
}

// CloseAllLocalConn：关闭该 lAddr 下全部 TProxy 本地 UDP 连接
// （对齐 Go closeAllLocalCoon，修正上游 typo Coon→Conn）。
public func CloseAllLocalConn(lAddr: String): Unit {
    natTable.RangeForLocalConn(lAddr, { key: String, value: net.PacketConn =>
        try {
            value.Close()
        } catch (_: Exception) {
        }
        Debugln("Closing TProxy local conn... lAddr=${lAddr} rAddr=${key}")
        true
    })
}

func handleSocket(inbound: net.Conn, outbound: net.Conn): Unit {
    net.Relay(inbound, outbound)
}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

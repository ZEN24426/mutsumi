package mutsumi_inbound.listener.inner

// 对齐 mihomo listener/inner/inner.go + tcp.go + udp.go（单文件整合）。
// 差异：
//   - Go channel（容量 128 的 readChan + done）→ MultiConditionMonitor 有界队列
//     （模式同 common/net/pipe.cj）；
//   - deadline.PipeDeadline → 绝对 Unix 毫秒时间戳（0 清除，项目惯例）；
//   - HandleTcp 的 tunnel 参数非可空（Go 检查 nil 参数此处无意义），保留。

import std.collection.ArrayList
import std.sync.{MultiConditionMonitor, ConditionID}
import std.time.DateTime

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.pool
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

const innerUDPQueueSize: Int64 = 128

var tunnelRef: Option<constant.Tunnel> = None

public func New(t: constant.Tunnel): Unit {
    tunnelRef = Some(t)
}

public func GetTunnel(): Option<constant.Tunnel> {
    return tunnelRef
}

// HandleTcp：内存 Pipe 走 tunnel 的 TCP 入站（executor/dns 等内部使用）。
public func HandleTcp(tunnel: constant.Tunnel, address: String,
    proxy: String): (Option<net.Conn>, Option<Exception>) {
    // executor Parsed
    let (conn1, conn2) = net.Pipe()

    let metadata = constant.Metadata()
    metadata.NetWork = constant.NetWork.TCP
    metadata.Type = constant.Type.INNER
    metadata.DNSMode = constant.DNSMode.DNSNormal
    metadata.Process = constant.MihomoName
    if (proxy != "") {
        metadata.SpecialProxy = proxy
    }
    try {
        metadata.SetRemoteAddress(address)
    } catch (e: Exception) {
        return (None, Some(e))
    }

    spawn {
        tunnel.HandleTCPConn(conn2, metadata)
    }
    return (Some(conn1), None)
}

// ---- inner.go 之上：udp.go ----

class innerUDPAddr <: net.Addr {
    private let networkStr: String
    private let addressStr: String

    init(network: String, address: String) {
        this.networkStr = network
        this.addressStr = address
    }

    public func Network(): String {
        return this.networkStr
    }

    public func toString(): String {
        return this.addressStr
    }
}

struct innerUDPDatagram {
    let data: Array<Byte>
    let addr: net.Addr

    init(data: Array<Byte>, addr: net.Addr) {
        this.data = data
        this.addr = addr
    }
}

// innerUDPPacketConn：把 UDP 写入转成 tunnel 入站包、回包进内部队列的虚拟 PacketConn。
class innerUDPPacketConn <: net.PacketConn {
    private let tunnel: constant.Tunnel
    private let proxy: String
    private let localAddrV: net.Addr
    private let mon = MultiConditionMonitor()
    private let readCid: ConditionID
    // readChan（容量 innerUDPQueueSize）→ 有界 ArrayList 队列
    private var queue = ArrayList<innerUDPDatagram>()
    private var closed = false
    private var readDeadline: Int64 = 0
    private var writeDeadline: Int64 = 0

    init(tunnel: constant.Tunnel, proxy: String, localAddr: net.Addr) {
        this.tunnel = tunnel
        this.proxy = proxy
        this.localAddrV = localAddr
        this.mon.lock()
        this.readCid = this.mon.newCondition()
        this.mon.unlock()
    }

    private func nowMs(): Int64 {
        return DateTime.now().toUnixTimeStamp().toMilliseconds()
    }

    public func ReadFrom(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        this.mon.lock()
        while (true) {
            if (this.queue.size > 0) {
                let dg = (this.queue.get(0)).getOrThrow()
                let _ = this.queue.remove(at: 0)
                let n = if (length < dg.data.size) {
                    length
                } else {
                    dg.data.size
                }
                var i: Int64 = 0
                while (i < n) {
                    buffer[offset + i] = dg.data[i]
                    i += 1
                }
                let _ = pool.Put(dg.data)
                if (n < dg.data.size) {
                    this.mon.notifyAll(this.readCid)
                    this.mon.unlock()
                    return (n, dg.addr, Some(io.ErrShortBufferException()))
                }
                this.mon.notifyAll(this.readCid)
                this.mon.unlock()
                return (n, dg.addr, None)
            }
            if (this.closed) {
                this.mon.unlock()
                return (0, this.localAddrV, Some(net.ErrClosedException()))
            }
            if (this.readDeadline > 0) {
                let remain = this.readDeadline - this.nowMs()
                if (remain <= 0) {
                    this.mon.unlock()
                    return (0, this.localAddrV, Some(net.NetTimeoutException("i/o timeout")))
                }
                this.mon.wait(this.readCid, timeout: Duration.millisecond * remain)
            } else {
                this.mon.wait(this.readCid, timeout: Duration.millisecond * 1000)
            }
        }
        throw IllegalStateException("unreachable")
    }

    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        let target = socks5.ParseAddr(addr.toString())
        if (target.isNone()) {
            return (0, Some(Exception("invalid target address ${addr}")))
        }
        if (this.writeDeadline > 0 && this.nowMs() > this.writeDeadline) {
            return (0, Some(net.NetTimeoutException("i/o timeout")))
        }

        let data = pool.Get(length)
        var i: Int64 = 0
        while (i < length) {
            data[i] = buffer[offset + i]
            i += 1
        }
        let udpPacket = innerUDPPacket(this, data)
        let (packet, metadata) = inbound.NewPacket(target.getOrThrow(), udpPacket, constant.Type.INNER,
            Array<inbound.Addition>(0, repeat: inbound.Placeholder))
        metadata.DNSMode = constant.DNSMode.DNSNormal
        metadata.Process = constant.MihomoName
        metadata.SpecialProxy = this.proxy
        this.tunnel.HandleUDPPacket(packet, metadata)
        return (length, None)
    }

    public func Close(): Unit {
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            return
        }
        this.closed = true
        this.queue.clear()
        this.mon.notifyAll(this.readCid)
        this.mon.unlock()
    }

    public func LocalAddr(): net.Addr {
        return this.localAddrV
    }

    public func SetDeadline(t: Int64): Unit {
        this.mon.lock()
        this.readDeadline = t
        this.writeDeadline = t
        this.mon.notifyAll(this.readCid)
        this.mon.unlock()
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.mon.lock()
        this.readDeadline = t
        this.mon.notifyAll(this.readCid)
        this.mon.unlock()
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.mon.lock()
        this.writeDeadline = t
        this.mon.unlock()
    }

    // writeBack：回包入队（队列满则丢弃，对齐上游 select-default 语义）。
    public func writeBack(data: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        let payload = Array<Byte>(data.size, { i => data[i] })
        this.mon.lock()
        if (this.closed) {
            this.mon.unlock()
            let _ = pool.Put(payload)
            return (0, Some(net.ErrClosedException()))
        }
        if (this.queue.size < innerUDPQueueSize) {
            this.queue.add(innerUDPDatagram(payload, addr))
            this.mon.notifyAll(this.readCid)
        } else {
            let _ = pool.Put(payload)
        }
        this.mon.unlock()
        return (data.size, None)
    }
}

// HandleUdp：内部 UDP 虚拟入站（回包经 writeBack 队列）。
public func HandleUdp(tunnel: constant.Tunnel, network: String, address: String,
    proxy: String): (Option<net.PacketConn>, Option<net.Addr>, Option<Exception>) {
    match (network) {
        case "udp" | "udp4" | "udp6" =>
            ()
        case _ =>
            return (None, None, Some(Exception("unsupported network ${network}")))
    }
    if (socks5.ParseAddr(address).isNone()) {
        return (None, None, Some(Exception("invalid target address ${address}")))
    }

    let conn = innerUDPPacketConn(tunnel, proxy, innerUDPAddr(network, "inner-udp"))
    return (Some(conn), Some(innerUDPAddr(network, address)), None)
}

// innerUDPPacket：WriteBack → conn.writeBack 的 UDP 包。
class innerUDPPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let conn: innerUDPPacketConn
    private var data: Array<Byte>

    init(conn: innerUDPPacketConn, data: Array<Byte>) {
        this.conn = conn
        this.data = data
    }

    public func Data(): Array<Byte> {
        return this.data
    }

    public func WriteBack(data: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        return this.conn.writeBack(data, addr)
    }

    public func LocalAddr(): net.Addr {
        return this.conn.LocalAddr()
    }

    public func InAddr(): net.Addr {
        return this.conn.LocalAddr()
    }

    public func Drop(): Unit {
        let _ = pool.Put(this.data)
        this.data = Array<Byte>(0, repeat: 0)
    }
}

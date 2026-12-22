package mutsumi_core.component.tun

// M2e：TUN ↔ MiaoMeng tunnel 路由的 handler 代理。
// TcpRouteProxy：SYN 后把流交给外部 handler（listener 调 tunnel.HandleTCPConn）。
// UdpRouteProxy：每个数据报交给外部 handler（listener 调 tunnel.HandleUDPPacket），
//   响应通过 send 闭包回写 TUN。组件层不依赖 constant/tunnel，便于单测。

import std.collection.{ArrayList, HashMap}
import std.random.Random
import std.sync.{ConditionID, MultiConditionMonitor, Mutex}
import std.time.*

import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip

public type TunTcpRouteHandler = (net.Conn, Array<Byte>, Int64, Array<Byte>, Int64) -> Unit

public type TunUdpRouteHandler = (Array<Byte>, Array<Byte>, Int64, Array<Byte>, Int64,
    (Array<Byte>) -> Unit) -> Unit

class RouteTcpFlow {
    let proxy: TcpRouteProxy
    let key: String
    let version: Int64
    let srcIP: Array<Byte>
    let dstIP: Array<Byte>
    let srcPort: Int64
    let dstPort: Int64
    let mux = Mutex()
    let mon = MultiConditionMonitor()
    let cid: ConditionID
    var closed = false
    var eof = false
    var clientNext: Int64
    var serverNext: Int64
    var window: Int64 = 65535
    let recv = ArrayList<Array<Byte>>()
    var recvOff: Int64 = 0
    let retx = ArrayList<RetxEntry>()
    var readDeadline: Int64 = 0

    init(proxy: TcpRouteProxy, seg: TcpSegment, isn: Int64) {
        this.proxy = proxy
        this.key = flowKey(seg.SrcIP, seg.DstIP, seg.SrcPort, seg.DstPort)
        this.version = seg.Version
        this.srcIP = seg.SrcIP
        this.dstIP = seg.DstIP
        this.srcPort = seg.SrcPort
        this.dstPort = seg.DstPort
        this.clientNext = seg.Seq + 1
        this.serverNext = isn + 1
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    func build(seq: Int64, ack: Int64, flags: Int64, payload: Array<Byte>): Array<Byte> {
        if (this.version == 4) {
            return BuildIPv4Tcp(this.dstIP, this.srcIP, this.dstPort, this.srcPort,
                seq, ack, flags, this.window, payload)
        }
        return BuildIPv6Tcp(this.dstIP, this.srcIP, this.dstPort, this.srcPort,
            seq, ack, flags, this.window, payload)
    }

    func send(seq: Int64, ack: Int64, flags: Int64, payload: Array<Byte>, track: Bool): Unit {
        let pkt = this.build(seq, ack, flags, payload)
        if (track && payload.size > 0) {
            this.retx.add(RetxEntry(seq, payload.size, pkt, nowMs()))
        }
        this.proxy.write(pkt)
    }

    func handle(seg: TcpSegment): Unit {
        if ((seg.Flags & TcpFlagRST) != 0) {
            this.closeFlow()
            return
        }
        if ((seg.Flags & TcpFlagACK) != 0) {
            var i: Int64 = 0
            while (i < this.retx.size) {
                let e = this.retx[i]
                if (e.seq + e.len <= seg.Ack) {
                    this.retx.remove(at: i)
                } else {
                    i += 1
                }
            }
        }
        if (seg.Payload.size > 0) {
            if (seg.Seq == this.clientNext) {
                this.clientNext += seg.Payload.size
                this.recv.add(seg.Payload)
                this.mon.lock()
                this.mon.notifyAll(this.cid)
                this.mon.unlock()
            }
            this.send(this.serverNext, this.clientNext, TcpFlagACK,
                Array<Byte>(0, repeat: 0), false)
        }
        if ((seg.Flags & TcpFlagFIN) != 0) {
            this.clientNext = seg.Seq + 1
            this.eof = true
            this.send(this.serverNext, this.clientNext, TcpFlagACK,
                Array<Byte>(0, repeat: 0), false)
            this.mon.lock()
            this.mon.notifyAll(this.cid)
            this.mon.unlock()
        }
    }

    func readBuf(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        this.mon.lock()
        try {
            while (true) {
                if (this.recv.size > 0) {
                    let head = this.recv[0]
                    if (this.recvOff >= head.size) {
                        this.recv.remove(at: 0)
                        this.recvOff = 0
                        continue
                    }
                    let avail = head.size - this.recvOff
                    let n = if (length < avail) { length } else { avail }
                    for (i in 0..n) {
                        b[offset + i] = head[this.recvOff + i]
                    }
                    this.recvOff += n
                    return (n, None)
                }
                if (this.eof || this.closed) {
                    return (0, Some(io.EOFException()))
                }
                if (this.readDeadline > 0 && nowMs() >= this.readDeadline) {
                    return (0, Some(Exception("tun: tcp read timeout")))
                }
                this.mon.wait(this.cid, timeout: Duration.millisecond * 100)
            }
        } finally {
            this.mon.unlock()
        }
        return (0, Some(io.EOFException()))
    }

    func writeBuf(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        let payload = Array<Byte>(length, repeat: 0)
        for (i in 0..length) {
            payload[i] = b[offset + i]
        }
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return (0, Some(Exception("tun: tcp stream closed")))
        }
        let seq = this.serverNext
        this.serverNext += length
        this.send(seq, this.clientNext, TcpFlagPSH | TcpFlagACK, payload, true)
        this.mux.unlock()
        return (length, None)
    }

    func closeFlow(): Unit {
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return
        }
        this.closed = true
        this.eof = true
        this.mux.unlock()
        this.mon.lock()
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        this.proxy.remove(this.key)
    }

    func retxLoop(): Unit {
        while (true) {
            sleep(Duration.millisecond * 200)
            this.mux.lock()
            if (this.closed) {
                this.mux.unlock()
                return
            }
            let now = nowMs()
            let resend = ArrayList<Array<Byte>>()
            var drop = false
            var i: Int64 = 0
            while (i < this.retx.size) {
                let e = this.retx[i]
                let timeout = 500 * (Int64(1) << Int64(e.tries))
                if (now - e.lastMs >= timeout) {
                    if (e.tries >= 8) {
                        drop = true
                        break
                    }
                    e.tries += 1
                    e.lastMs = now
                    resend.add(e.packet)
                }
                i += 1
            }
            this.mux.unlock()
            if (drop) {
                this.closeFlow()
                return
            }
            for (p in resend) {
                this.proxy.write(p)
            }
        }
    }

    func sendFin(): Unit {
        this.mux.lock()
        if (!this.closed) {
            let seq = this.serverNext
            this.serverNext += 1
            this.send(seq, this.clientNext, TcpFlagFIN | TcpFlagACK,
                Array<Byte>(0, repeat: 0), false)
            this.closed = true
        }
        this.mux.unlock()
        this.mon.lock()
        this.mon.notifyAll(this.cid)
        this.mon.unlock()
        this.proxy.remove(this.key)
    }
}

class RouteTcpStream <: net.Conn {
    let flow: RouteTcpFlow
    init(flow: RouteTcpFlow) { this.flow = flow }
    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return flow.readBuf(b, offset, length)
    }
    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return flow.writeBuf(b, offset, length)
    }
    public func Close(): Unit { flow.sendFin() }
    public func LocalAddr(): net.Addr {
        return net.NewCustomAddr("tun", "tun", net.UDPAddrFromAddrPort(netipZeroPort()))
    }
    public func RemoteAddr(): net.Addr {
        return net.NewCustomAddr("tun", "tun", net.UDPAddrFromAddrPort(netipZeroPort()))
    }
    public func SetDeadline(t: Int64): Unit { flow.readDeadline = t }
    public func SetReadDeadline(t: Int64): Unit { flow.readDeadline = t }
    public func SetWriteDeadline(t: Int64): Unit {}
}

func netipZeroPort(): netip.AddrPort {
    return netip.MustParseAddrPort("0.0.0.0:0")
}

public class TcpRouteProxy {
    private let handler: TunTcpRouteHandler
    private let writer: TunPacketWriter
    private let mux = Mutex()
    private let flows = HashMap<String, RouteTcpFlow>()
    private let isn = Random()
    private var closed = false

    public init(handler: TunTcpRouteHandler, writer: TunPacketWriter) {
        this.handler = handler
        this.writer = writer
    }

    func write(pkt: Array<Byte>): Unit { this.writer(pkt) }

    func remove(key: String): Unit {
        this.mux.lock()
        this.flows.remove(key)
        this.mux.unlock()
    }

    public func FlowCount(): Int64 {
        this.mux.lock()
        let n = this.flows.size
        this.mux.unlock()
        return n
    }

    public func OnSegment(seg: TcpSegment): Unit {
        let key = flowKey(seg.SrcIP, seg.DstIP, seg.SrcPort, seg.DstPort)
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return
        }
        let existing = this.flows.get(key)
        this.mux.unlock()
        if (let Some(f) <- existing) {
            f.mux.lock()
            if (!f.closed) {
                f.handle(seg)
            }
            f.mux.unlock()
            return
        }
        if ((seg.Flags & TcpFlagSYN) != 0 && (seg.Flags & TcpFlagACK) == 0) {
            let srvIsn = Int64(this.isn.nextUInt64() & 0xFFFFFFFF)
            let flow = RouteTcpFlow(this, seg, srvIsn)
            this.mux.lock()
            this.flows.add(key, flow)
            this.mux.unlock()
            flow.mux.lock()
            flow.send(srvIsn, flow.clientNext, TcpFlagSYN | TcpFlagACK,
                Array<Byte>(0, repeat: 0), false)
            flow.mux.unlock()
            spawn {
                flow.retxLoop()
            }
            let st = RouteTcpStream(flow)
            let src = seg.SrcIP
            let dst = seg.DstIP
            let sp = seg.SrcPort
            let dp = seg.DstPort
            spawn {
                this.handler(st, src, sp, dst, dp)
            }
            return
        }
        let rst = BuildTcpResponse(seg, seg.Ack, seg.Seq + seg.Payload.size,
            TcpFlagRST | TcpFlagACK, 0, Array<Byte>(0, repeat: 0))
        this.writer(rst)
    }

    public func Close(): Unit {
        this.mux.lock()
        this.closed = true
        let all = ArrayList<RouteTcpFlow>()
        for (k in this.flows.keys()) {
            all.add(this.flows.get(k).getOrThrow())
        }
        this.flows.clear()
        this.mux.unlock()
        for (f in all) {
            f.closeFlow()
        }
    }
}

// UdpRouteProxy：每个 TUN UDP 数据报交给 handler；send(payload) 回写。
public class UdpRouteProxy {
    private let handler: TunUdpRouteHandler
    private let writer: TunPacketWriter
    private var closed = false

    public init(handler: TunUdpRouteHandler, writer: TunPacketWriter) {
        this.handler = handler
        this.writer = writer
    }

    public func OnDatagram(u: UdpDatagram): Unit {
        if (this.closed) {
            return
        }
        let send: (Array<Byte>) -> Unit = { payload: Array<Byte> =>
            this.writer(BuildUdpResponse(u, payload))
        }
        this.handler(u.Payload, u.SrcIP, u.SrcPort, u.DstIP, u.DstPort, send)
    }

    public func Close(): Unit {
        this.closed = true
    }
}
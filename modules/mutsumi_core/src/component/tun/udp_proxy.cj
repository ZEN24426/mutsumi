package mutsumi_core.component.tun

// UdpProxy（M2c）：TUN 内 UDP 流映射到上游 PacketConn，响应回写 TUN。
// 另提供 53/UDP DNS 劫持钩子（同步应答，不建上游流）。

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex

import mutsumi_base.common.net
import mutsumi_base.common.netip

public type TunUdpDialer = (Array<Byte>, Int64) -> (Option<net.PacketConn>, Option<Exception>)

func ipFromBytes(b: Array<Byte>): Option<netip.Addr> {
    if (b.size == 4) {
        return Some(netip.AddrFrom4(b))
    }
    if (b.size == 16) {
        return Some(netip.AddrFrom16(b))
    }
    return None
}

class UdpFlow {
    let proxy: UdpProxy
    let key: String
    let version: Int64
    let srcIP: Array<Byte>
    let dstIP: Array<Byte>
    let srcPort: Int64
    let dstPort: Int64
    let mux = Mutex()
    var closed = false
    var lastMs = nowMs()
    var conn: Option<net.PacketConn> = None
    var remote: Option<net.Addr> = None
    let pending = ArrayList<Array<Byte>>()

    init(proxy: UdpProxy, u: UdpDatagram) {
        this.proxy = proxy
        this.key = flowKey(u.SrcIP, u.DstIP, u.SrcPort, u.DstPort)
        this.version = u.Version
        this.srcIP = u.SrcIP
        this.dstIP = u.DstIP
        this.srcPort = u.SrcPort
        this.dstPort = u.DstPort
        this.lastMs = nowMs()
        let opt = ipFromBytes(u.DstIP)
        if (let Some(ip) <- opt) {
            this.remote = Some(net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, UInt16(u.DstPort))))
        }
    }

    func start(u: UdpDatagram): Unit {
        this.pending.add(u.Payload)
        spawn {
            let (cOpt, err) = this.proxy.dial(this.dstIP, this.dstPort)
            this.onDialed(cOpt, err)
        }
    }

    func onDialed(cOpt: Option<net.PacketConn>, err: Option<Exception>): Unit {
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            if (let Some(c) <- cOpt) {
                c.Close()
            }
            return
        }
        if (err.isSome()) {
            this.closed = true
            this.mux.unlock()
            this.proxy.remove(this.key)
            return
        }
        let c = cOpt.getOrThrow()
        this.conn = Some(c)
        let queued = ArrayList<Array<Byte>>()
        for (p in this.pending) {
            queued.add(p)
        }
        this.pending.clear()
        this.mux.unlock()
        if (let Some(ra) <- this.remote) {
            for (p in queued) {
                let (_, we) = c.WriteTo(p, 0, p.size, ra)
                if (we.isSome()) {
                    this.closeFlow()
                    return
                }
            }
        }
        spawn {
            this.readLoop(c)
        }
    }

    func sendPayload(p: Array<Byte>): Unit {
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return
        }
        this.lastMs = nowMs()
        if (let Some(c) <- this.conn) {
            let ra = this.remote
            this.mux.unlock()
            if (let Some(addr) <- ra) {
                let (_, we) = c.WriteTo(p, 0, p.size, addr)
                if (we.isSome()) {
                    this.closeFlow()
                }
            }
        } else {
            this.pending.add(p)
            this.mux.unlock()
        }
    }

    func readLoop(c: net.PacketConn): Unit {
        let buf = Array<Byte>(65535, repeat: 0)
        while (true) {
            let (n, _, re) = c.ReadFrom(buf, 0, buf.size)
            if (n > 0) {
                this.lastMs = nowMs()
                let payload = Array<Byte>(n, repeat: 0)
                for (i in 0..n) {
                    payload[i] = buf[i]
                }
                let pkt = if (this.version == 4) {
                    BuildIPv4Udp(this.dstIP, this.srcIP, this.dstPort, this.srcPort, payload)
                } else {
                    BuildIPv6Udp(this.dstIP, this.srcIP, this.dstPort, this.srcPort, payload)
                }
                this.proxy.write(pkt)
            }
            if (re.isSome()) {
                break
            }
        }
        this.closeFlow()
    }

    func closeFlow(): Unit {
        this.mux.lock()
        let c = this.conn
        this.closed = true
        this.mux.unlock()
        if (let Some(cc) <- c) {
            cc.Close()
        }
        this.proxy.remove(this.key)
    }
}

public class UdpProxy {
    private let dialer: TunUdpDialer
    private let writer: TunPacketWriter
    private let dnsHandler: Option<TunUdpHandler>
    private let mux = Mutex()
    private let flows = HashMap<String, UdpFlow>()
    private var closed = false
    // udp-timeout：会话空闲回收（上游 sing UDPTimeout 默认 5min）
    public var timeoutMs: Int64 = DefaultUdpTimeoutSec * 1000
    private var lastGcMs: Int64 = 0

    public init(dialer: TunUdpDialer, writer: TunPacketWriter,
        dnsHandler!: Option<TunUdpHandler> = None, timeoutMs!: Int64 = DefaultUdpTimeoutSec * 1000) {
        this.dialer = dialer
        this.writer = writer
        this.dnsHandler = dnsHandler
        this.timeoutMs = if (timeoutMs > 0) { timeoutMs } else { DefaultUdpTimeoutSec * 1000 }
    }

    func dial(ip: Array<Byte>, port: Int64): (Option<net.PacketConn>, Option<Exception>) {
        return this.dialer(ip, port)
    }

    func write(pkt: Array<Byte>): Unit {
        this.writer(pkt)
    }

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

    // GcIdle：关闭 now-lastMs 超过 timeoutMs 的流，返回回收数量（可注入 now 便于单测）。
    public func GcIdle(now: Int64): Int64 {
        let dead = ArrayList<UdpFlow>()
        this.mux.lock()
        for (k in this.flows.keys()) {
            if (let Some(f) <- this.flows.get(k)) {
                if (now - f.lastMs >= this.timeoutMs) {
                    dead.add(f)
                }
            }
        }
        this.mux.unlock()
        for (f in dead) {
            f.closeFlow()
        }
        return dead.size
    }

    func maybeGc(): Unit {
        let now = nowMs()
        if (now - this.lastGcMs < 5000) {
            return
        }
        this.lastGcMs = now
        let _ = this.GcIdle(now)
    }

    public func OnDatagram(u: UdpDatagram): Unit {
        // DNS 劫持：53/UDP 直接同步应答
        if (u.DstPort == 53) {
            if (let Some(h) <- this.dnsHandler) {
                if (let Some(ans) <- h(u)) {
                    this.writer(BuildUdpResponse(u, ans))
                }
                return
            }
        }
        let key = flowKey(u.SrcIP, u.DstIP, u.SrcPort, u.DstPort)
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return
        }
        let existing = this.flows.get(key)
        this.mux.unlock()
        if (let Some(f) <- existing) {
            f.lastMs = nowMs()
            this.maybeGc()
            f.sendPayload(u.Payload)
            return
        }
        this.maybeGc()
        let flow = UdpFlow(this, u)
        this.mux.lock()
        this.flows.add(key, flow)
        this.mux.unlock()
        flow.start(u)
    }

    public func Close(): Unit {
        this.mux.lock()
        this.closed = true
        let all = ArrayList<UdpFlow>()
        for (k in this.flows.keys()) {
            all.add(this.flows.get(k).getOrThrow())
        }
        this.flows.clear()
        this.mux.unlock()
        for (f in all) {
            f.mux.lock()
            f.closed = true
            let c = f.conn
            f.mux.unlock()
            if (let Some(cc) <- c) {
                cc.Close()
            }
        }
    }
}
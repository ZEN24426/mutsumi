package mutsumi_core.component.tun

// TcpProxy（M2b）：TUN 内 TCP 最小用户态代理。
// SYN→SYN+ACK、单流上游拨号、数据双向/累计 ACK/窗口、上游数据重传、FIN 收尾。
// 限制：无拥塞控制/SACK/时间戳/IP 分片；序号 32 位回绕按 Int64 近似。

import std.collection.{ArrayList, HashMap}
import std.random.Random
import std.sync.Mutex
import std.time.*

import mutsumi_base.common.net

// TunTcpDialer：目标地址拨号（由集成层接到 MiaoMeng Adapter）。
public type TunTcpDialer = (Array<Byte>, Int64) -> (Option<net.Conn>, Option<Exception>)

// TunPacketWriter：把完整 IP 包写回 TUN。
public type TunPacketWriter = (Array<Byte>) -> Unit

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func ipKey(ip: Array<Byte>): String {
    let sb = StringBuilder()
    for (i in 0..ip.size) {
        if (i > 0) {
            sb.append(".")
        }
        sb.append("${ip[i]}")
    }
    return sb.toString()
}

func flowKey(src: Array<Byte>, dst: Array<Byte>, sp: Int64, dp: Int64): String {
    return "${ipKey(src)}:${sp}>${ipKey(dst)}:${dp}"
}

class RetxEntry {
    let seq: Int64
    let len: Int64
    var packet: Array<Byte>
    var lastMs: Int64
    var tries: Int64

    init(seq: Int64, len: Int64, packet: Array<Byte>, now: Int64) {
        this.seq = seq
        this.len = len
        this.packet = packet
        this.lastMs = now
        this.tries = 0
    }
}

class TcpFlow {
    let proxy: TcpProxy
    let key: String
    let version: Int64
    let clientIP: Array<Byte>
    let serverIP: Array<Byte>
    let clientPort: Int64
    let serverPort: Int64
    let mux = Mutex()
    var closed = false
    var established = false
    var conn: Option<net.Conn> = None
    var clientNext: Int64
    var clientAcked: Int64
    var serverNext: Int64
    var serverUna: Int64
    var window: Int64 = 65535
    let pendingClient = ArrayList<Array<Byte>>()
    let retx = ArrayList<RetxEntry>()

    init(proxy: TcpProxy, seg: TcpSegment, isn: Int64) {
        this.proxy = proxy
        this.key = flowKey(seg.SrcIP, seg.DstIP, seg.SrcPort, seg.DstPort)
        this.version = seg.Version
        this.clientIP = seg.SrcIP
        this.serverIP = seg.DstIP
        this.clientPort = seg.SrcPort
        this.serverPort = seg.DstPort
        this.clientNext = seg.Seq + 1
        this.clientAcked = seg.Seq
        this.serverNext = isn + 1
        this.serverUna = isn
    }

    func build(seq: Int64, ack: Int64, flags: Int64, payload: Array<Byte>): Array<Byte> {
        if (this.version == 4) {
            return BuildIPv4Tcp(this.serverIP, this.clientIP, this.serverPort, this.clientPort,
                seq, ack, flags, this.window, payload)
        }
        return BuildIPv6Tcp(this.serverIP, this.clientIP, this.serverPort, this.clientPort,
            seq, ack, flags, this.window, payload)
    }

    func send(seq: Int64, ack: Int64, flags: Int64, payload: Array<Byte>, track: Bool): Unit {
        let pkt = this.build(seq, ack, flags, payload)
        if (track && payload.size > 0) {
            this.retx.add(RetxEntry(seq, payload.size, pkt, nowMs()))
        }
        this.proxy.write(pkt)
    }

    // onSynAck：初始 SYN 后发送 SYN+ACK 并异步拨号。
    func startDial(): Unit {
        this.send(this.serverNext - 1, this.clientNext, TcpFlagSYN | TcpFlagACK,
            Array<Byte>(0, repeat: 0), false)
        spawn {
            let (cOpt, err) = this.proxy.dial(this.serverIP, this.serverPort)
            this.onDialed(cOpt, err)
        }
    }

    func onDialed(cOpt: Option<net.Conn>, err: Option<Exception>): Unit {
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            if (let Some(c) <- cOpt) {
                try {
                    c.Close()
                } catch (_: Exception) {
                }
            }
            return
        }
        if (let Some(e) <- err) {
            this.send(this.serverNext, this.clientNext, TcpFlagRST | TcpFlagACK,
                Array<Byte>(0, repeat: 0), false)
            this.closed = true
            this.mux.unlock()
            this.proxy.remove(this.key, this)
            return
        }
        let c = cOpt.getOrThrow()
        this.conn = Some(c)
        this.established = true
        let queued = ArrayList<Array<Byte>>()
        for (p in this.pendingClient) {
            queued.add(p)
        }
        this.pendingClient.clear()
        this.mux.unlock()
        for (p in queued) {
            let (_, we) = c.Write(p, 0, p.size)
            if (we.isSome()) {
                this.closeFlow()
                return
            }
        }
        spawn {
            this.readLoop(c)
        }
        spawn {
            this.retxLoop()
        }
    }

    func readLoop(c: net.Conn): Unit {
        let buf = Array<Byte>(32768, repeat: 0)
        while (true) {
            let (n, re) = c.Read(buf, 0, buf.size)
            if (n > 0) {
                let chunk = Array<Byte>(n, repeat: 0)
                for (i in 0..n) {
                    chunk[i] = buf[i]
                }
                this.mux.lock()
                if (this.closed) {
                    this.mux.unlock()
                    return
                }
                let seq = this.serverNext
                this.serverNext += n
                let ack = this.clientNext
                this.send(seq, ack, TcpFlagPSH | TcpFlagACK, chunk, true)
                this.mux.unlock()
            }
            if (re.isSome()) {
                break
            }
        }
        this.mux.lock()
        if (!this.closed) {
            let seq = this.serverNext
            this.serverNext += 1
            this.send(seq, this.clientNext, TcpFlagFIN | TcpFlagACK,
                Array<Byte>(0, repeat: 0), false)
            this.closed = true
        }
        this.mux.unlock()
        this.proxy.remove(this.key, this)
        try {
            c.Close()
        } catch (_: Exception) {
        }
    }

    // retxLoop：上游→客户端数据未确认段重传（500ms 基/指数倍数上限 8 次）。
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

    func onAck(ack: Int64): Unit {
        this.clientAcked = ack
        var i: Int64 = 0
        while (i < this.retx.size) {
            let e = this.retx[i]
            if (e.seq + e.len <= ack) {
                this.retx.remove(at: i)
            } else {
                i += 1
            }
        }
    }

    func onData(seg: TcpSegment): Unit {
        let payload = seg.Payload
        if (payload.size == 0) {
            return
        }
        if (seg.Seq != this.clientNext) {
            // 乱序/重复：只回当前 ACK
            this.send(this.serverNext, this.clientNext, TcpFlagACK,
                Array<Byte>(0, repeat: 0), false)
            return
        }
        this.clientNext += payload.size
        if (let Some(c) <- this.conn) {
            let (_, we) = c.Write(payload, 0, payload.size)
            if (we.isSome()) {
                this.closeFlow()
                return
            }
        } else {
            this.pendingClient.add(payload)
        }
        this.send(this.serverNext, this.clientNext, TcpFlagACK,
            Array<Byte>(0, repeat: 0), false)
    }

    func onFin(seg: TcpSegment): Unit {
        this.clientNext = seg.Seq + 1
        this.send(this.serverNext, this.clientNext, TcpFlagFIN | TcpFlagACK,
            Array<Byte>(0, repeat: 0), false)
        this.closeFlow()
    }

    func closeFlow(): Unit {
        this.mux.lock()
        let c = this.conn
        this.closed = true
        this.mux.unlock()
        if (let Some(cc) <- c) {
            try {
                cc.Close()
            } catch (_: Exception) {
            }
        }
        this.proxy.remove(this.key, this)
    }
}

public class TcpProxy {
    private let dialer: TunTcpDialer
    private let writer: TunPacketWriter
    private let mux = Mutex()
    private let flows = HashMap<String, TcpFlow>()
    private var closed = false
    private let isnSeed = Random()

    public init(dialer: TunTcpDialer, writer: TunPacketWriter) {
        this.dialer = dialer
        this.writer = writer
    }

    func dial(ip: Array<Byte>, port: Int64): (Option<net.Conn>, Option<Exception>) {
        return this.dialer(ip, port)
    }

    func write(pkt: Array<Byte>): Unit {
        this.writer(pkt)
    }

    func remove(key: String, flow: TcpFlow): Unit {
        let _ = flow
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
        if (let Some(flow) <- existing) {
            flow.mux.lock()
            if (!flow.closed) {
                if ((seg.Flags & TcpFlagRST) != 0) {
                    flow.mux.unlock()
                    flow.closeFlow()
                    return
                }
                if ((seg.Flags & TcpFlagACK) != 0) {
                    flow.onAck(seg.Ack)
                }
                if (seg.Payload.size > 0) {
                    flow.onData(seg)
                }
                if ((seg.Flags & TcpFlagFIN) != 0) {
                    flow.onFin(seg)
                }
            }
            flow.mux.unlock()
            return
        }
        // 新流：仅 SYN（不带 ACK）
        if ((seg.Flags & TcpFlagSYN) != 0 && (seg.Flags & TcpFlagACK) == 0) {
            let isn = Int64(this.isnSeed.nextUInt64() & 0xFFFFFFFF)
            let flow = TcpFlow(this, seg, isn)
            this.mux.lock()
            this.flows.add(key, flow)
            this.mux.unlock()
            flow.startDial()
            return
        }
        // 其他无流包：回 RST
        let rst = BuildTcpResponse(seg, seg.Ack, seg.Seq + seg.Payload.size,
            TcpFlagRST | TcpFlagACK, 0, Array<Byte>(0, repeat: 0))
        this.writer(rst)
    }

    public func Close(): Unit {
        this.mux.lock()
        this.closed = true
        let all = ArrayList<TcpFlow>()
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
                try {
                    cc.Close()
                } catch (_: Exception) {
                }
            }
        }
    }
}
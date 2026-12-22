package mutsumi_proto.transport.tuic

// TUIC v5 服务端会话（对齐 mihomo transport/tuic/v5/server.go）：
// 单向流认证（TLS exporter token）、双向流 Connect（TCP）、DATAGRAM Packet（UDP）。
// UDP 目标拨号由 tunnel 处理；本层只把回包按 Packet 封装发回客户端。

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.net as cnet
import mutsumi_core.component.quic
import mutsumi_contract.constant

public class TuicServerOptions {
    // UUID(32 hex) -> password
    public var users: HashMap<String, String> = HashMap<String, String>()
    public var authTimeoutMs: Int64 = 5000
    public var udp: Bool = true
    public var maxDatagramPayload: Int64 = 1000

    public init() {
    }
}

public class TuicAddrV <: cnet.Addr {
    private let text: String

    public init(text: String) {
        this.text = text
    }

    public func Network(): String {
        return "tuic"
    }

    public override func toString(): String {
        return text
    }
}

public class TuicServerConn <: cnet.Conn {
    private let qc: quic.QuicServerConn
    private let id: Int64
    private let localV: cnet.Addr
    private let remoteV: cnet.Addr
    private var closed: Bool = false
    private var pending: Array<Byte> = Array<Byte>(0, repeat: 0)

    public init(qc: quic.QuicServerConn, id: Int64, local: String, remote: String,
        initial: Array<Byte>) {
        this.qc = qc
        this.id = id
        this.localV = TuicAddrV(local)
        this.remoteV = TuicAddrV(remote)
        this.pending = initial
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (this.pending.size > 0) {
            let n = min(this.pending.size, length)
            for (i in 0..n) { buffer[offset + i] = this.pending[i] }
            if (n < this.pending.size) {
                this.pending = this.pending[n..this.pending.size]
            } else {
                this.pending = Array<Byte>(0, repeat: 0)
            }
            return (n, None)
        }
        while (true) {
            if (this.closed || this.qc.IsClosed()) {
                return (0, Some(cnet.EOFException()))
            }
            match (this.qc.ReadStreamBlocking(this.id, 200)) {
                case Some(data) =>
                    if (data.size == 0) {
                        this.closed = true
                        return (0, Some(cnet.EOFException()))
                    }
                    let n = min(Int64(data.size), length)
                    for (i in 0..n) { buffer[offset + i] = data[i] }
                    if (n < data.size) {
                        this.pending = data[n..data.size]
                    }
                    return (n, None)
                case None =>
                    if (this.qc.StreamFin(this.id)) {
                        this.closed = true
                        return (0, Some(cnet.EOFException()))
                    }
            }
        }
        return (0, None)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (this.closed) {
            return (0, Some(Exception("tuic stream closed")))
        }
        let copy = Array<Byte>(length, repeat: 0)
        for (i in 0..length) { copy[i] = buffer[offset + i] }
        if (!this.qc.WriteStream(this.id, copy, false)) {
            return (0, Some(Exception("tuic stream write failed")))
        }
        return (length, None)
    }

    public func Close(): Unit {
        if (!this.closed) {
            this.closed = true
            this.qc.CloseStream(this.id)
        }
    }

    public func LocalAddr(): cnet.Addr {
        return this.localV
    }

    public func RemoteAddr(): cnet.Addr {
        return this.remoteV
    }

    public func SetDeadline(t: Int64): Unit {
    }

    public func SetReadDeadline(t: Int64): Unit {
    }

    public func SetWriteDeadline(t: Int64): Unit {
    }
}

public class TuicUdpPacket <: constant.UDPPacket {
    private let payload: Array<Byte>
    private let reply: (String, Array<Byte>) -> Unit
    private let src: cnet.Addr

    public init(payload: Array<Byte>, reply: (String, Array<Byte>) -> Unit, src: cnet.Addr) {
        this.payload = payload
        this.reply = reply
        this.src = src
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    public func WriteBack(b: Array<Byte>, addr: cnet.Addr): (Int64, Option<Exception>) {
        this.reply(addr.toString(), b)
        return (b.size, None)
    }

    public func Drop(): Unit {
    }

    public func LocalAddr(): cnet.Addr {
        return this.src
    }
}

// 每个 TUIC UDP 关联只需维护回包序号；目标拨号由 tunnel 完成。
class TuicUdpAssoc {
    private let conn: quic.QuicServerConn
    private let assocId: UInt16
    private let maxPayload: Int64
    private let lock: Mutex = Mutex()
    private var pktId: UInt16 = 0
    private var viaStream: Bool = false

    func MarkStreamMode(): Unit {
        lock.lock()
        try { viaStream = true } finally { lock.unlock() }
    }

    init(conn: quic.QuicServerConn, assocId: UInt16, maxPayload: Int64) {
        this.conn = conn
        this.assocId = assocId
        this.maxPayload = maxPayload
    }

    @OverflowWrapping
    func SendResponse(addr: String, data: Array<Byte>): Unit {
        lock.lock()
        let pid = pktId
        pktId += 1
        lock.unlock()
        let chunks = Int64((Int64(data.size) + maxPayload - 1) / maxPayload)
        if (chunks <= 1) {
            let p = TuicPacket()
            p.assocId = assocId
            p.pktId = pid
            p.fragTotal = 1
            p.fragId = 0
            p.addr = addr
            p.data = data
            if (let Some(raw) <- SerializeTuicPacket(p)) {
                sendWire(raw)
            }
            return
        }
        var i: Int64 = 0
        while (i < chunks) {
            let start = i * maxPayload
            var end = start + maxPayload
            if (end > data.size) { end = data.size }
            let frag = Array<Byte>(end - start, repeat: 0)
            for (j in start..end) { frag[j - start] = data[j] }
            let p = TuicPacket()
            p.assocId = assocId
            p.pktId = pid
            p.fragTotal = chunks
            p.fragId = i
            p.addr = addr
            p.data = frag
            if (let Some(raw) <- SerializeTuicPacket(p)) {
                sendWire(raw)
            }
            i += 1
        }
    }

    private func sendWire(raw: Array<Byte>): Unit {
        lock.lock()
        let streamMode = viaStream
        lock.unlock()
        if (streamMode) {
            let sid = conn.OpenUniStream()
            let _ = conn.WriteStream(sid, raw, true)
        } else {
            let _ = conn.SendDatagram(raw)
        }
    }
}

public class TuicServerSession {
    private let conn: quic.QuicServerConn
    private let options: TuicServerOptions
    private let onTcp: (cnet.Conn, String, String) -> Unit
    private let onUdp: (UInt16, String, Array<Byte>, (String, Array<Byte>) -> Unit) -> Unit
    private let lock: Mutex = Mutex()
    private var authOk: Bool = false
    private var authUser: String = ""
    private let assocs: HashMap<UInt16, TuicUdpAssoc> = HashMap<UInt16, TuicUdpAssoc>()
    private let defrag: TuicDefrag = TuicDefrag()
    private var lastDefragMs: Int64 = 0

    public init(conn: quic.QuicServerConn, options: TuicServerOptions,
        onTcp: (cnet.Conn, String, String) -> Unit,
        onUdp: (UInt16, String, Array<Byte>, (String, Array<Byte>) -> Unit) -> Unit) {
        this.conn = conn
        this.options = options
        this.onTcp = onTcp
        this.onUdp = onUdp
    }

    public func IsAuthenticated(): Bool {
        lock.lock()
        try { return authOk } finally { lock.unlock() }
    }

    public func User(): String {
        lock.lock()
        try { return authUser } finally { lock.unlock() }
    }

    public func Run(): Unit {
        while (!conn.IsClosed()) {
            var progressed = false
            if (let Some(id) <- conn.AcceptUniStream()) {
                progressed = true
                spawn { handleUni(id) }
            } else if (let Some(id) <- conn.AcceptBidiStream()) {
                progressed = true
                spawn { handleBidi(id) }
            } else if (let Some(dg) <- conn.TakeDatagram()) {
                progressed = true
                // 首批 DATA 可能先于认证流到达：未认证时异步等待，避免阻塞 Run 接受认证流。
                if (IsAuthenticated()) {
                    handleDatagram(dg)
                } else {
                    spawn { handleDatagram(dg) }
                }
            }
            let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
            if (now - lastDefragMs > 2000) {
                lastDefragMs = now
                defrag.DropOld()
            }
            if (!progressed) {
                sleep(Duration.millisecond * 2)
            }
        }
    }

    private func readStreamAll(id: Int64, timeoutMs: Int64): Array<Byte> {
        let buf = ArrayList<Byte>()
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + timeoutMs
        while (DateTime.now().toUnixTimeStamp().toMilliseconds() < deadline && !conn.IsClosed()) {
            if (let Some(d) <- conn.ReadStream(id)) {
                if (d.size == 0) { break }
                for (b in d) { buf.add(b) }
                if (buf.size >= 50) { break }
            } else if (conn.StreamFin(id)) {
                break
            } else {
                sleep(Duration.millisecond * 2)
            }
        }
        return buf.toArray()
    }

    private func readUniStream(id: Int64): Array<Byte> {
        let buf = ArrayList<Byte>()
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + options.authTimeoutMs
        var limit: Int64 = 65535
        var typed = false
        while (DateTime.now().toUnixTimeStamp().toMilliseconds() < deadline && !conn.IsClosed()) {
            if (let Some(d) <- conn.ReadStream(id)) {
                if (d.size == 0) { break }
                for (b in d) { buf.add(b) }
                if (!typed && buf.size >= 2) {
                    typed = true
                    if (buf[1] == 0x00) { limit = 50 }
                    else if (buf[1] == 0x03) { limit = 8 }
                }
                if (buf.size >= limit) { break }
            } else if (conn.StreamFin(id)) {
                break
            } else {
                sleep(Duration.millisecond * 2)
            }
        }
        return buf.toArray()
    }

    private func handleUni(id: Int64): Unit {
        let data = readUniStream(id)
        if (data.size < 2) { return }
        if (data[0] != TuicVersion) { return }
        if (data[1] == 0x00) {
            match (ParseTuicAuth(data)) {
                case Some(a) => authenticate(a)
                case None => ()
            }
        } else if (data[1] == 0x03) {
            match (ParseTuicDissociate(data)) {
                case Some(assocId) => dropAssoc(assocId)
                case None => ()
            }
        } else if (data[1] == 0x02) {
            match (ParseTuicPacket(data)) {
                case Some(p) => deliverUdpPacket(p, true)
                case None => ()
            }
        }
    }

    private func authenticate(a: TuicAuth): Unit {
        var hex = ""
        let chars = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
        for (b in a.uuid) {
            hex += chars[Int64(b >> 4)]
            hex += chars[Int64(b & 0x0f)]
        }
        let passOpt = options.users.get(hex)
        if (passOpt.isNone()) {
            return
        }
        let pass = passOpt.getOrThrow()
        let exported = conn.ExportKeyingMaterial(a.uuid, pass.toArray(), 32)
        if (exported.isNone()) {
            return
        }
        let want = exported.getOrThrow()
        if (want.size != a.token.size) {
            return
        }
        var diff: Int64 = 0
        for (i in 0..want.size) {
            diff |= Int64(want[i] ^ a.token[i])
        }
        if (diff != 0) {
            return
        }
        lock.lock()
        try {
            authOk = true
            authUser = hex
        } finally {
            lock.unlock()
        }
    }


    private func waitAuth(): Bool {
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + options.authTimeoutMs
        while (DateTime.now().toUnixTimeStamp().toMilliseconds() < deadline) {
            if (IsAuthenticated()) { return true }
            if (conn.IsClosed()) { return false }
            sleep(Duration.millisecond * 2)
        }
        return false
    }

    private func handleBidi(id: Int64): Unit {
        let buf = ArrayList<Byte>()
        var addr = ""
        var parsed = false
        var leftover: Array<Byte> = Array<Byte>(0, repeat: 0)
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + 5000
        while (DateTime.now().toUnixTimeStamp().toMilliseconds() < deadline && !conn.IsClosed()) {
            if (let Some(d) <- conn.ReadStream(id)) {
                if (d.size == 0) { break }
                for (b in d) { buf.add(b) }
                match (ParseTuicConnect(buf.toArray())) {
                    case Some((a, pos)) =>
                        addr = a
                        parsed = true
                        if (pos < buf.size) {
                            let rest = Array<Byte>(buf.size - pos, repeat: 0)
                            var ri: Int64 = 0
                            while (pos + ri < buf.size) {
                                rest[ri] = buf[pos + ri]
                                ri += 1
                            }
                            leftover = rest
                        }
                    case None => ()
                }
                if (parsed) { break }
            } else if (conn.StreamFin(id)) {
                break
            } else {
                sleep(Duration.millisecond * 2)
            }
        }
        if (!parsed || !waitAuth()) {
            conn.CloseStream(id)
            return
        }
        let user = User()
        let tc = TuicServerConn(conn, id, conn.RemoteAddress(), addr, leftover)
        onTcp(tc, addr, user)
    }

    private func dropAssoc(assocId: UInt16): Unit {
        lock.lock()
        try { assocs.remove(assocId) } finally { lock.unlock() }
    }

    private func assocFor(assocId: UInt16): TuicUdpAssoc {
        lock.lock()
        try {
            if (let Some(a) <- assocs.get(assocId)) {
                return a
            }
            let a = TuicUdpAssoc(conn, assocId, options.maxDatagramPayload)
            assocs.add(assocId, a)
            return a
        } finally {
            lock.unlock()
        }
    }

    private func deliverUdpPacket(p0: TuicPacket, streamMode: Bool): Unit {
        let pOpt = defrag.Accept(p0)
        if (pOpt.isNone()) { return }
        let p = pOpt.getOrThrow()
        let a = assocFor(p.assocId)
        if (streamMode) { a.MarkStreamMode() }
        let addr = p.addr
        let data = p.data
        let reply = { sink: String, out: Array<Byte> =>
            a.SendResponse(sink, out)
        }
        onUdp(p.assocId, addr, data, reply)
    }


    private func handleDatagram(raw: Array<Byte>): Unit {
        if (!options.udp) { return }
        if (!IsAuthenticated()) {
            // 客户端认证流与首批 DATA/Stream 可能同批到达：短暂等待认证线程完成。
            let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + 2000
            while (!IsAuthenticated() && !conn.IsClosed() &&
                DateTime.now().toUnixTimeStamp().toMilliseconds() < deadline) {
                sleep(Duration.millisecond * 2)
            }
            if (!IsAuthenticated()) { return }
        }
        match (ParseTuicPacket(raw)) {
            case Some(p0) =>
                deliverUdpPacket(p0, false)
            case None => ()
        }
    }
}

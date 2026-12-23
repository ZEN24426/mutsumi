package mutsumi_proto.transport.hysteria2

// Hysteria2 服务端会话：H3 认证 + TCP 流 + UDP DATAGRAM。
// 目标拨号/规则由监听器通过 onTcp/onUdp 回调接入隧道；本文件只负责协议。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.fs
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.net as cnet
import mutsumi_core.component.quic as quic

public class Hysteria2ServerOptions {
    // user -> password；客户端只发送 password，匹配任意用户即可
    public var users: HashMap<String, String> = HashMap<String, String>()
    public var udp: Bool = true
    public var upBps: UInt64 = 0
    public var downBps: UInt64 = 0
    public var ignoreClientBandwidth: Bool = false
    // masquerade：非 Hysteria2 的 H3 请求返回 302（http(s) URL）或静态页；
    // file:// 前缀按文件内容返回。
    public var masquerade: String = ""

    public init() {
    }
}

public class Hy2ServerAddrV <: cnet.Addr {
    private let text: String

    public init(text: String) {
        this.text = text
    }

    public func Network(): String {
        return "hysteria2"
    }

    public override func toString(): String {
        return text
    }
}

// 服务端 TCP 流上的 net.Conn 适配（TCPResponse 已由会话发出）。
public class Hysteria2ServerConn <: cnet.Conn {
    private let qc: quic.QuicServerConn
    private let id: Int64
    private var first: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var firstPos: Int64 = 0
    private var closed: Bool = false
    private let localV: cnet.Addr
    private let remoteV: cnet.Addr

    public init(qc: quic.QuicServerConn, id: Int64, first: Array<Byte>, local: String, remote: String) {
        this.qc = qc
        this.id = id
        this.first = first
        this.localV = Hy2ServerAddrV(local)
        this.remoteV = Hy2ServerAddrV(remote)
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (firstPos < first.size) {
            let n = min(first.size - firstPos, length)
            for (i in 0..n) { buffer[offset + i] = first[firstPos + i] }
            firstPos += n
            return (n, None)
        }
        while (true) {
            if (closed || qc.IsClosed()) {
                return (0, Some(cnet.EOFException()))
            }
            if (let Some(data) <- qc.ReadStreamBlocking(id, 200)) {
                if (data.size == 0) {
                    closed = true
                    return (0, Some(cnet.EOFException()))
                }
                let n = min(Int64(data.size), length)
                for (i in 0..n) { buffer[offset + i] = data[i] }
                if (n < data.size) {
                    // 保留整段缓冲并推进游标，避免把剩余大块再复制一份。
                    first = data
                    firstPos = n
                }
                return (n, None)
            }
        }
        return (0, None)
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (closed) {
            return (0, Some(Exception("hysteria2 stream closed")))
        }
        // WriteStream 在返回前已复制进 sendQueue，调用方缓冲在 Write 返回前保持有效。
        if (qc.WriteStream(id, buffer[offset..offset + length], false)) {
            return (length, None)
        }
        return (0, Some(Exception("hysteria2 write failed")))
    }

    public func Close(): Unit {
        if (!closed) {
            let _ = qc.WriteStream(id, Array<Byte>(0, repeat: 0), true)
            qc.CloseStream(id)
            closed = true
        }
    }

    public func LocalAddr(): cnet.Addr {
        return localV
    }

    public func RemoteAddr(): cnet.Addr {
        return remoteV
    }

    public func SetDeadline(t: Int64): Unit {}
    public func SetReadDeadline(t: Int64): Unit {}
    public func SetWriteDeadline(t: Int64): Unit {}
}

public class Hysteria2ServerSession {
    private let conn: quic.QuicServerConn
    private let options: Hysteria2ServerOptions
    private let onTcp: (cnet.Conn, String, String) -> Unit
    private let onUdp: (UInt32, UInt16, String, Array<Byte>, (Array<Byte>) -> Unit) -> Unit
    private var authed: Bool = false
    private var user: String = ""
    private var peerCcRx: UInt64 = 0
    private let reassembler: UDPReassembler = UDPReassembler()
    private let lock: Mutex = Mutex()

    public init(conn: quic.QuicServerConn, options: Hysteria2ServerOptions,
        onTcp: (cnet.Conn, String, String) -> Unit,
        onUdp: (UInt32, UInt16, String, Array<Byte>, (Array<Byte>) -> Unit) -> Unit) {
        this.conn = conn
        this.options = options
        this.onTcp = onTcp
        this.onUdp = onUdp
    }

    public func IsAuthenticated(): Bool {
        lock.lock()
        try { return authed } finally { lock.unlock() }
    }

    public func User(): String {
        lock.lock()
        try { return user } finally { lock.unlock() }
    }

    public func PeerCcRx(): UInt64 {
        lock.lock()
        try { return peerCcRx } finally { lock.unlock() }
    }

    public func Run(): Unit {
        // 服务端 H3 控制流 / QPACK encoder / decoder
        let ctrl = conn.OpenUniStream()
        let settings = ArrayList<Byte>()
        settings.add(0x00)
        for (b in quic.H3SettingsFrame(0)) { settings.add(b) }
        let _ = conn.WriteStream(ctrl, settings.toArray(), false)
        let enc = conn.OpenUniStream()
        let _ = conn.WriteStream(enc, [UInt8(0x02)], false)
        let dec = conn.OpenUniStream()
        let _ = conn.WriteStream(dec, [UInt8(0x03)], false)
        while (!conn.IsClosed()) {
            if (let Some(id) <- conn.AcceptBidiStream()) {
                spawn { handleStream(id) }
            } else if (let Some(dg) <- conn.TakeDatagram()) {
                handleDatagram(dg)
            } else {
                conn.WaitRecv(Duration.millisecond * 2)
            }
        }
    }

    private func handleStream(id: Int64): Unit {
        if (id == 0) {
            handleAuth(id)
            return
        }
        if (!IsAuthenticated()) {
            conn.CloseStream(id)
            return
        }
        handleTcp(id)
    }

    private func handleAuth(id: Int64): Unit {
        let buf = ArrayList<Byte>()
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + 5000
        while (!conn.IsClosed() && DateTime.now().toUnixTimeStamp().toMilliseconds() < deadline) {
            var progressed = false
            if (let Some(d) <- conn.ReadStream(id)) {
                if (d.size == 0) { break }
                for (b in d) { buf.add(b) }
                progressed = true
                var pos: Int64 = 0
                while (pos < buf.size) {
                    let fOpt = quic.readH3Frame(buf.toArray(), pos)
                    if (fOpt.isNone()) { break }
                    let (typ, ds, end) = fOpt.getOrThrow()
                    if (typ == 0x01) {
                        if (let Some(headers) <- quic.DecodeH3Headers(buf.toArray()[ds..end])) {
                            var pass = ""
                            var rx: UInt64 = 0
                            for (h in headers) {
                                if (h.name == "hysteria-auth") { pass = h.value }
                                if (h.name == "hysteria-cc-rx") {
                                    if (let Some(v) <- Int64.tryParse(h.value)) { rx = UInt64(v) }
                                }
                            }
                            if (rx > 0) {
                                lock.lock()
                                try { peerCcRx = rx } finally { lock.unlock() }
                            }
                            if (pass == "" && options.masquerade != "") {
                                respondMasquerade(id, headers)
                                return
                            }
                            if (authenticate(pass)) {
                                // 对齐 sing-quic：仅当客户端声明 rx 且未被 ignore 语义禁用时
                                // 使用 Brutal 速率（min(client rx, up)）；否则交给自适应。
                                let sendBps = Int64(options.upBps)
                                let recvBps = Int64(options.downBps)
                                var rate: Int64 = 0
                                if (!(recvBps == 0 && options.ignoreClientBandwidth) && rx > 0) {
                                    rate = Int64(rx)
                                    if (sendBps > 0 && rate > sendBps) { rate = sendBps }
                                }
                                conn.SetSendRateBps(rate)
                                respondAuth(id)
                                return
                            }
                        }
                        conn.CloseStream(id)
                        return
                    }
                    pos = end
                }
            }
            if (!progressed && conn.StreamFin(id)) { break }
            conn.WaitRecv(Duration.millisecond * 2)
        }
        conn.CloseStream(id)
    }

    private func authenticate(pass: String): Bool {
        if (pass == "") { return false }
        for ((u, p) in options.users) {
            if (p == pass) {
                lock.lock()
                try {
                    authed = true
                    user = u
                } finally {
                    lock.unlock()
                }
                return true
            }
        }
        return false
    }

    private func respondAuth(id: Int64): Unit {
        let hs = ArrayList<quic.H3Header>()
        hs.add(quic.H3Header(":status", "233"))
        hs.add(quic.H3Header("hysteria-udp", if (options.udp) { "true" } else { "false" }))
        let rxHdr = if (options.downBps == 0 && options.ignoreClientBandwidth) {
            "auto"
        } else {
            options.downBps.toString()
        }
        hs.add(quic.H3Header("hysteria-cc-rx", rxHdr))
        let block = quic.EncodeH3RequestHeaders(hs.toArray())
        let frame = quic.EncodeH3Frame(UInt64(0x01), block)
        let _ = conn.WriteStream(id, frame, true)
    }

    private func handleTcp(id: Int64): Unit {
        let buf = ArrayList<Byte>()
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + 10000
        var addr = ""
        var payload = Array<Byte>(0, repeat: 0)
        var parsed = false
        while (!conn.IsClosed() && DateTime.now().toUnixTimeStamp().toMilliseconds() < deadline) {
            if (let Some(d) <- conn.ReadStream(id)) {
                if (d.size == 0) { break }
                for (b in d) { buf.add(b) }
                if (let Some(pr) <- ReadTCPRequest(buf.toArray())) {
                    let (a, rest) = pr
                    addr = a
                    payload = rest
                    parsed = true
                    break
                }
            } else if (conn.StreamFin(id)) {
                break
            } else {
                conn.WaitRecv(Duration.millisecond * 2)
            }
        }
        if (!parsed) {
            if (options.masquerade != "" && masqueradeRaw(id, buf.toArray())) {
                return
            }
            conn.CloseStream(id)
            return
        }
        // TCPResponse 立即发送（payload 由后续流数据承载）
        let _ = conn.WriteStream(id, WriteTCPResponse(true, "", Array<Byte>(0, repeat: 0),
            Array<Byte>(0, repeat: 0)), false)
        let remote = conn.RemoteAddress()
        let tc = Hysteria2ServerConn(conn, id, payload, remote, addr)
        onTcp(tc, addr, User())
    }

    private func handleDatagram(raw: Array<Byte>): Unit {
        if (!IsAuthenticated() || !options.udp) { return }
        if (let Some(msg) <- ParseUDPMessage(raw)) {
            let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
            if (let Some(full) <- reassembler.Accept(msg, now)) {
                let (addr, data) = full
                let sid = msg.sessionId
                let pid = msg.packetId
                let reply = { data2: Array<Byte> =>
                    sendUdpResponse(sid, pid, addr, data2)
                }
                onUdp(sid, pid, addr, data, reply)
            }
        }
    }

    private func masqueradeRaw(id: Int64, data: Array<Byte>): Bool {
        if (data.size < 3) {
            return false
        }
        let fOpt = quic.readH3Frame(data, 0)
        if (fOpt.isNone()) {
            return false
        }
        let (typ, ds, end) = fOpt.getOrThrow()
        if (typ != UInt64(0x01)) {
            return false
        }
        let hsOpt = quic.DecodeH3Headers(data[ds..end])
        if (hsOpt.isNone()) {
            return false
        }
        respondMasquerade(id, hsOpt.getOrThrow())
        return true
    }

    private func respondMasquerade(id: Int64, reqHeaders: Array<quic.H3Header>): Unit {
        var path = "/"
        for (h in reqHeaders) {
            if (h.name == ":path") { path = h.value }
        }
        var status = "200"
        var location = ""
        var body = "<html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>"
        if (options.masquerade.startsWith("http://") || options.masquerade.startsWith("https://")) {
            status = "302"
            location = options.masquerade
        } else if (options.masquerade.startsWith("file://")) {
            var file = options.masquerade[7..options.masquerade.size]
            if (file.endsWith("/")) {
                file += "index.html"
            }
            let bytes = try { fs.File.readFrom(file) } catch (_: Exception) {
                Array<Byte>(0, repeat: 0)
            }
            if (bytes.size == 0) {
                status = "404"
                body = "<html><body>Not Found</body></html>"
            } else {
                body = String.fromUtf8(bytes)
            }
        }
        let hs = ArrayList<quic.H3Header>()
        hs.add(quic.H3Header(":status", status))
        hs.add(quic.H3Header("content-type", "text/html; charset=utf-8"))
        if (location != "") {
            hs.add(quic.H3Header("location", location))
        }
        let head = quic.EncodeH3Frame(quic.H3FrameHeaders,
            quic.EncodeH3RequestHeaders(hs.toArray()))
        let data = quic.EncodeH3Frame(quic.H3FrameData, body.toArray())
        let out = ArrayList<Byte>()
        for (b in head) { out.add(b) }
        for (b in data) { out.add(b) }
        let _ = conn.WriteStream(id, out.toArray(), true)
    }

    private func sendUdpResponse(sessionId: UInt32, packetId: UInt16, addr: String, data: Array<Byte>): Unit {
        let msg = UDPMessage()
        msg.sessionId = sessionId
        msg.packetId = packetId
        msg.fragmentId = 0
        msg.fragmentCount = 1
        msg.address = addr
        msg.data = data
        let maxFrag = MaxFragmentPayload(Int64(msg.address.toArray().size), conn.PeerMaxDatagramFrameSize())
        for (frag in FragmentUDPMessage(msg, maxFrag)) {
            let _ = conn.SendDatagram(SerializeUDPMessage(frag))
        }
    }
}
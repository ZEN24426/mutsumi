package mutsumi_proto.transport.gun

// 对照 mihomo transport/gun/gun.go（Qv2ray/gun-lite 协议）。
// 帧格式（每个 Write 一个 gRPC message）：
//   [0x00 flag][uint32 BE 长度][0x0A tag][uvarint payloadLen][payload]
//   其中 uint32 长度 = 1 + uvarintLen + payloadLen（protobuf field 1 bytes）。
// 传输层：每条连接一个 h2 POST 流（component.http2.StreamConn）。
// 差异（[-]）：连接池（max-connections/min-streams/max-streams 仅解码不消费）、
//   ping-interval 健康检查、utls 指纹/ECH/reality 等 vmess.TLSConfig 扩展。

import std.collection.ArrayList
import std.sync.Mutex

import mutsumi_base.common.context
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_core.component.http2
import mutsumi_core.component.tls

public class GunConfig {
    public var ServiceName: String = ""
    public var UserAgent: String = ""
    public var Host: String = ""
    public var PingInterval: Int64 = 0

    public init() {
    }
}

public func ServiceNameToPath(serviceName: String): String {
    if (serviceName.startsWith("/")) {
        return serviceName
    }
    return "/${serviceName}/Tun"
}

func uvarintLen(v: Int64): Int64 {
    var n: Int64 = 1
    var x = v
    while (x >= 128) {
        x = x >> 7
        n += 1
    }
    return n
}

func readUvarint(conn: net.Conn): (Int64, Option<Exception>) {
    var x: Int64 = 0
    var s: Int64 = 0
    let one = Array<Byte>(1, repeat: 0)
    while (true) {
        let (n, e) = conn.Read(one, 0, 1)
        if (e.isSome()) {
            return (0, e)
        }
        if (n <= 0) {
            return (0, Some(io.EOFException()))
        }
        let b = Int64(one[0])
        if (b < 0x80) {
            if (s == 63 && b > 1) {
                return (0, Some(Exception("gun: varint overflow")))
            }
            return (x | (b << s), None)
        }
        x = x | ((b & 0x7f) << s)
        s += 7
        if (s >= 64) {
            return (0, Some(Exception("gun: varint overflow")))
        }
    }
    return (0, Some(io.EOFException()))
}

// GunConn：gRPC 帧（gun-lite）流式连接包装。客户端传 h2 单流，
// 服务端传 http2.ServerStream（帧格式两侧一致）。
public class GunConn <: net.Conn {
    private let stream: net.Conn
    private var remain: Int64 = 0
    private let closeMux = Mutex()
    private var closed = false
    private var onClose: Option<() -> Unit> = None

    public init(stream: net.Conn) {
        this.stream = stream
    }

    // SetOnClose：连接池释放钩子（Close 时调用一次）。
    public func SetOnClose(cb: () -> Unit): Unit {
        this.closeMux.lock()
        this.onClose = Some(cb)
        this.closeMux.unlock()
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0) {
            return (0, None)
        }
        while (true) {
            if (this.remain > 0) {
                let size = if (length < this.remain) { length } else { this.remain }
                let (n, e) = this.stream.Read(b, offset, size)
                if (n > 0) {
                    this.remain -= n
                }
                return (n, e)
            }
            let head = Array<Byte>(6, repeat: 0)
            let (_, he) = io.ReadFull(this.stream, head, 0, 6)
            if (he.isSome()) {
                return (0, he)
            }
            let (plen, pe) = readUvarint(this.stream)
            if (pe.isSome()) {
                return (0, pe)
            }
            this.remain = plen
        }
        return (0, Some(io.EOFException()))
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let varLen = uvarintLen(length)
        let total = 6 + varLen + length
        let out = Array<Byte>(total, repeat: 0)
        out[0] = 0
        let msgLen = 1 + varLen + length
        out[1] = UInt8((UInt32(msgLen) >> 24) & 0xff)
        out[2] = UInt8((UInt32(msgLen) >> 16) & 0xff)
        out[3] = UInt8((UInt32(msgLen) >> 8) & 0xff)
        out[4] = UInt8(UInt32(msgLen) & 0xff)
        out[5] = 0x0A
        var pos: Int64 = 6
        var x = length
        while (x >= 128) {
            out[pos] = UInt8((x & 0x7f) | 0x80)
            x = x >> 7
            pos += 1
        }
        out[pos] = UInt8(x & 0x7f)
        pos += 1
        for (i in 0..length) {
            out[pos + i] = b[offset + i]
        }
        var off: Int64 = 0
        while (off < total) {
            let (n, e) = this.stream.Write(out, off, total - off)
            if (e.isSome()) {
                return (0, e)
            }
            if (n <= 0) {
                return (0, Some(Exception("gun: short write")))
            }
            off += n
        }
        return (length, None)
    }

    public func Close(): Unit {
        this.closeMux.lock()
        if (this.closed) {
            this.closeMux.unlock()
            return
        }
        this.closed = true
        let cb = this.onClose
        this.onClose = None
        this.closeMux.unlock()
        this.stream.Close()
        match (cb) {
            case Some(f) =>
                f()
            case None =>
                ()
        }
    }

    public func LocalAddr(): net.Addr {
        return this.stream.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.stream.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.stream.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.stream.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.stream.SetWriteDeadline(t)
    }
}

// ===== 连接池（对照 upstream gun.Client/Transport）=====

class GunPoolTransport {
    let session: http2.H2Session
    var count: Int64 = 0

    init(session: http2.H2Session) {
        this.session = session
    }
}

// GunClient：多流 h2 会话池（max-connections/min-streams/max-streams 语义对齐上游）。
public class GunClient {
    private let dialFn: (context.Context) -> (Option<net.Conn>, Option<Exception>)
    private let tlsConfig: Option<tls.TLSConfig>
    // 批150-D：grpc 池化连接的 REALITY 配置（None = 常规 std-TLS）
    private let realityConfig: Option<tls.RealityConfig>
    private let cfg: GunConfig
    private let maxConnections: Int64
    private let minStreams: Int64
    private let maxStreams: Int64
    private let mux = Mutex()
    private let transports = ArrayList<GunPoolTransport>()
    private var closed = false

    public init(dialFn!: (context.Context) -> (Option<net.Conn>, Option<Exception>),
        tlsConfig!: Option<tls.TLSConfig>, cfg!: GunConfig,
        maxConnections!: Int64, minStreams!: Int64, maxStreams!: Int64,
        realityConfig!: Option<tls.RealityConfig> = None) {
        this.dialFn = dialFn
        this.tlsConfig = tlsConfig
        this.realityConfig = realityConfig
        this.cfg = cfg
        // 对齐上游 gun.NewClient：三参数全 0 时默认 maxConnections=1
        if (maxConnections == 0 && minStreams == 0 && maxStreams == 0) {
            this.maxConnections = 1
        } else {
            this.maxConnections = maxConnections
        }
        this.minStreams = minStreams
        this.maxStreams = maxStreams
    }

    func newTransport(): (Option<GunPoolTransport>, Option<Exception>) {
        let (cOpt, ce) = this.dialFn(context.Background())
        if (ce.isSome()) {
            return (None, ce)
        }
        var conn = cOpt.getOrThrow()
        match (this.tlsConfig) {
            case Some(tcfg) =>
                match (this.realityConfig) {
                    case Some(rc) =>
                        // 上游这里同样是 vmess.StreamTLSConn（transport/vmess/tls.go:114-117）：
                        // REALITY 命中就完全绕开 std TLS，SNI 仍取 tcfg.ServerName。
                        let (rOpt, re) = tls.getRealityConn(conn, tcfg.ServerName, rc)
                        if (re.isSome()) {
                            try {
                                conn.Close()
                            } catch (_: Exception) {
                            }
                            return (None, re)
                        }
                        conn = rOpt.getOrThrow()
                    case None =>
                        let (tcOpt, te) = tls.Client(conn, tcfg)
                        if (te.isSome()) {
                            try {
                                conn.Close()
                            } catch (_: Exception) {
                            }
                            return (None, te)
                        }
                        conn = tcOpt.getOrThrow()
                }
            case None =>
                ()
        }
        let (sOpt, se) = http2.OpenSession(conn)
        if (se.isSome()) {
            try {
                conn.Close()
            } catch (_: Exception) {
            }
            return (None, se)
        }
        let sess = sOpt.getOrThrow()
        if (this.cfg.PingInterval > 0) {
            sess.StartPing(this.cfg.PingInterval * 1000)
        }
        return (Some(GunPoolTransport(sess)), None)
    }

    func releaseStream(t: GunPoolTransport): Unit {
        this.mux.lock()
        if (t.count > 0) {
            t.count -= 1
        }
        this.mux.unlock()
    }

    // Dial：从池中取最少流数的传输（必要时新建），开一条 gun 流。
    public func Dial(ctx: context.Context): (Option<net.Conn>, Option<Exception>) {
        let _ = ctx
        var attempts = 0
        while (attempts < 2) {
            attempts += 1
            var use: Option<GunPoolTransport> = None
            var needNew = false
            this.mux.lock()
            if (this.closed) {
                this.mux.unlock()
                return (None, Some(Exception("gun: client closed")))
            }
            var pickIdx: Int64 = -1
            var minCount: Int64 = 0
            for (i in 0..this.transports.size) {
                if (pickIdx < 0 || this.transports[i].count < minCount) {
                    pickIdx = i
                    minCount = this.transports[i].count
                }
            }
            // 选中会话已死则从池中移除，重新选择/新建
            if (pickIdx >= 0 && this.transports[pickIdx].session.IsClosed()) {
                this.transports.remove(at: pickIdx)
                pickIdx = -1
                minCount = 0
                for (i in 0..this.transports.size) {
                    if (pickIdx < 0 || this.transports[i].count < minCount) {
                        pickIdx = i
                        minCount = this.transports[i].count
                    }
                }
            }
            if (pickIdx < 0) {
                needNew = true
            } else {
                let t = this.transports[pickIdx]
                if (t.count == 0) {
                    use = Some(t)
                } else if (this.maxConnections > 0) {
                    if (this.transports.size >= this.maxConnections || t.count < this.minStreams) {
                        use = Some(t)
                    } else {
                        needNew = true
                    }
                } else {
                    if (this.maxStreams > 0 && t.count < this.maxStreams) {
                        use = Some(t)
                    } else {
                        needNew = true
                    }
                }
            }
            this.mux.unlock()

            if (needNew && use.isNone()) {
                let (tOpt, te) = this.newTransport()
                if (te.isSome()) {
                    return (None, te)
                }
                let t = tOpt.getOrThrow()
                this.mux.lock()
                if (this.closed) {
                    this.mux.unlock()
                    t.session.Close()
                    return (None, Some(Exception("gun: client closed")))
                }
                this.transports.add(t)
                this.mux.unlock()
                use = Some(t)
            }

            match (use) {
                case None =>
                    continue
                case Some(t) =>
                    let tr = t
                    var serviceName = "GunService"
                    if (this.cfg.ServiceName != "") {
                        serviceName = this.cfg.ServiceName
                    }
                    let path = ServiceNameToPath(serviceName)
                    var ua = "grpc-go/1.36.0"
                    if (this.cfg.UserAgent != "") {
                        ua = this.cfg.UserAgent
                    }
                    let (sOpt, se) = tr.session.OpenStream(this.cfg.Host, path, "POST",
                        "application/grpc", ua)
                    if (se.isSome()) {
                        if (tr.session.IsClosed()) {
                            continue
                        }
                        return (None, se)
                    }
                    let st = sOpt.getOrThrow()
                    this.mux.lock()
                    if (this.closed) {
                        this.mux.unlock()
                        st.Close()
                        return (None, Some(Exception("gun: client closed")))
                    }
                    tr.count += 1
                    this.mux.unlock()
                    let g = GunConn(st)
                    g.SetOnClose({ => this.releaseStream(tr) })
                    return (Some(g), None)
            }
        }
        return (None, Some(Exception("gun: dial failed")))
    }

    public func Close(): Unit {
        this.mux.lock()
        if (this.closed) {
            this.mux.unlock()
            return
        }
        this.closed = true
        let all = ArrayList<GunPoolTransport>()
        for (t in this.transports) {
            all.add(t)
        }
        this.transports.clear()
        this.mux.unlock()
        for (t in all) {
            t.session.Close()
        }
    }
}

public func NewGunClient(dialFn!: (context.Context) -> (Option<net.Conn>, Option<Exception>),
    tlsConfig!: Option<tls.TLSConfig>, cfg!: GunConfig,
    maxConnections!: Int64, minStreams!: Int64, maxStreams!: Int64,
    realityConfig!: Option<tls.RealityConfig> = None): GunClient {
    return GunClient(dialFn: dialFn, tlsConfig: tlsConfig, cfg: cfg,
        maxConnections: maxConnections, minStreams: minStreams, maxStreams: maxStreams,
        realityConfig: realityConfig)
}

// StreamGun：在已建立（TLS ALPN=h2 或 h2c）连接上开 gun 流。
public func StreamGun(conn: net.Conn, config: GunConfig): (Option<net.Conn>, Option<Exception>) {
    var serviceName = "GunService"
    if (config.ServiceName != "") {
        serviceName = config.ServiceName
    }
    let path = ServiceNameToPath(serviceName)
    var ua = "grpc-go/1.36.0"
    if (config.UserAgent != "") {
        ua = config.UserAgent
    }
    let (scOpt, err) = http2.OpenStream(conn, config.Host, path, "POST",
        "application/grpc", ua)
    if (err.isSome()) {
        return (None, err)
    }
    let sc = scOpt.getOrThrow()
    if (config.PingInterval > 0) {
        sc.StartPing(config.PingInterval * 1000)
    }
    let g = GunConn(sc)
    return (Some(g), None)
}
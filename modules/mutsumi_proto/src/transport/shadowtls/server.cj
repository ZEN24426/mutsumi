package mutsumi_proto.transport.shadowtls

// 对照 mihomo transport/shadowtls/server.go（v1.19.34）：入站**中继模型**。
//
// 关键语义（与本仓早期"本地终止 TLS"的实现不同，此处按上游重写）：
//   - 服务端**没有证书**，握手期把客户端的 TLS 记录原样中继给 handshake.dest
//     （伪装站点），再把伪装站点的响应写回客户端；
//   - v2：服务端对"自己写给客户端的全部字节"算 HMAC-SHA1(password)，客户端
//     对"自己从网络读到的全部字节"算同一 HMAC，并在握手后首条假记录载荷前
//     置 8 字节；服务端在**中继给伪装站点的方向**上扫描这些 app-data 帧，
//     命中即认为握手完成，剥掉 8 字节后把剩余载荷交回内层协议；
//   - 连续 fallbackAfter+ 条 app-data 帧都不命中 → 判定是真实 TLS 客户端，
//     hashConn.Fallback() 停止哈希并双向裸中继（fallback connection）；
//   - 握手完成后数据面是明文假 TLS 记录（ShadowConn），TLS 会话本身作废；
//   - v3（ServerV3 + v3.cj）：先用 ClientHello 尾部 HMAC 认人，失败即 relayFallback
//     裸中继；成功后握手期逐记录 XOR/HMAC 改写伪装站点的响应，数据面换成
//     StlsVerifiedConn，并把 user.Name 包成 AuthenticatedConn 供内层入站取用户。

import std.collection.{ArrayList, HashMap}
import std.sync.{MultiConditionMonitor, ConditionID, Mutex}
import std.time.DateTime

import mutsumi_base.common.context
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_log.log

// 上游 serverV2 里 copyUntilHandshakeFinishedV2 的 fallbackAfter 实参。
let stlsFallbackAfter: Int64 = 2

// 中继泵的读轮询粒度（毫秒），见 StlsTickReader。
let stlsPumpTickMs: Int64 = 250

// Take() 的兜底上限：对齐 Go 的阻塞收 channel（正常路径下 stop 标记 + 关闭一定
// 在毫秒级让拷贝方向返回），这里只是防止任何情况下把握手线程吊死。
let stlsTakeTimeoutMs: Int64 = 3600000

func nowMsStls(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// StlsStopFlag：cjnative 版的"打断标记"。
//
// 存在的理由同 TakeWithin：Go 的 conn.Close()/SetDeadline 能唤醒对侧正在阻塞的
// read（netpoll），仓颉 std.net 的阻塞 read 不会。于是"握手结束/中继另一侧已断"
// 在 Go 里能立刻终止拷贝方向，本端却会一直挂着。本仓的做法是给中继方向套一层
// 短截止轮询（StlsTickReader），并在需要它退出时置位这个标记——语义上等价于 Go 的
// "关闭即打断"，代价是最多一个 tick（250ms）的延迟，而**不是**给会话加上时长上限
// （上游的 fallback 中继会一路转到客户端自己断开，本仓也必须如此）。
public class StlsStopFlag {
    private let mux: Mutex
    private var stopped: Bool = false

    public init() {
        this.mux = Mutex()
    }

    public func Set(): Unit {
        mux.lock()
        stopped = true
        mux.unlock()
    }

    public func Stopped(): Bool {
        mux.lock()
        let r = stopped
        mux.unlock()
        return r
    }
}

// StlsTickReader：把"一次阻塞读"切成带短截止的轮询，从而可被 StlsStopFlag 打断。
// 对上层保持 io.Reader 契约：超时不算读到数据（同一批字节继续等），返回时一定
// 清掉读截止，免得把 250ms 超时留给后面的数据面。
public class StlsTickReader <: io.Reader {
    private let conn: net.Conn
    private let flag: StlsStopFlag

    public init(conn: net.Conn, flag: StlsStopFlag) {
        this.conn = conn
        this.flag = flag
    }

    func clearDeadline(): Unit {
        try {
            conn.SetReadDeadline(0)
        } catch (e: Exception) {
            let _ = 1
        }
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        while (true) {
            if (flag.Stopped()) {
                clearDeadline()
                return (0, Some(net.ErrClosedException()))
            }
            try {
                conn.SetReadDeadline(nowMsStls() + stlsPumpTickMs)
            } catch (e: Exception) {
                let _ = 1
            }
            let (n, e) = conn.Read(b, offset, length)
            if (n > 0) {
                clearDeadline()
                return (n, None)
            }
            match (e) {
                case Some(ex) =>
                    if (ex is net.NetTimeoutException || ex.message.contains("i/o timeout")) {
                        continue
                    }
                    clearDeadline()
                    return (0, e)
                case None =>
                    clearDeadline()
                    return (0, Some(io.EOFException()))
            }
        }
        throw IllegalStateException("unreachable")
    }
}

// CopyResults 的两个方向标识（对齐 Go 两个 goroutine 各自的 chan）。
let stlsSideClient: Int64 = 0

let stlsSideServer: Int64 = 1

// StlsFallbackNeededException：对齐 Go 的 os.ErrPermission 哨兵（握手未命中，
// 需要转成 fallback 裸中继）。
public class StlsFallbackNeededException <: Exception {
    public init() {
        super("shadow-tls: permission denied")
    }
}

// StlsFallbackCompletedException：对齐 ErrFallbackCompleted。
public class StlsFallbackCompletedException <: Exception {
    public init() {
        super("shadow-tls: connection relayed to fallback")
    }
}

public type StlsDial = (context.Context, String, String) -> (Option<net.Conn>, Option<Exception>)

// HandshakeConfig：伪装站点地址 + 拨号函数（server.go:36-39）。
public class HandshakeConfig {
    public var Server: String = ""
    public var Dial: Option<StlsDial> = None

    public init() {
    }

    public init(Server: String, Dial: StlsDial) {
        this.Server = Server
        this.Dial = Some(Dial)
    }

    public func Valid(): Bool {
        return this.Server != "" && this.Dial.isSome()
    }

    // DialConn：server.go:303-308（network 固定 "tcp"，address 即 Server）。
    public func DialConn(ctx: context.Context): (Option<net.Conn>, Option<Exception>) {
        match (this.Dial) {
            case Some(f) =>
                return f(ctx, "tcp", this.Server)
            case None =>
                return (None, Some(Exception("shadow-tls: missing handshake information")))
        }
    }

    // WithServer：上游 selectV3Handshake 里 `handshakeConfig.Server = ...` 改的是
    // **结构体副本**（server.go:277-280），本仓 HandshakeConfig 是引用类型，必须克隆。
    public func WithServer(server: String): HandshakeConfig {
        let c = HandshakeConfig()
        c.Server = server
        c.Dial = this.Dial
        return c
    }
}

// StlsUser：v3 的 name/password 用户（server.go:31-34）。
public class StlsUser {
    public var Name: String = ""
    public var Password: String = ""

    public init() {
    }

    public init(Name: String, Password: String) {
        this.Name = Name
        this.Password = Password
    }
}

// WildcardSNI：server.go:23-29（0=off 1=authed 2=all）。
public let stlsWildcardSNIOff: Int64 = 0
public let stlsWildcardSNIAuthed: Int64 = 1
public let stlsWildcardSNIAll: Int64 = 2

// ServerConfig：server.go:41-49。
public class ServerConfig {
    public var Version: Int64 = 2
    public var Password: String = ""
    public var Users: Array<StlsUser> = []
    public var Handshake: HandshakeConfig = HandshakeConfig()
    public var HandshakeForServerName: HashMap<String, HandshakeConfig> = HashMap<String, HandshakeConfig>()
    public var StrictMode: Bool = false
    public var WildcardSNI: Int64 = stlsWildcardSNIOff

    public init() {
    }
}

// CheckVersion：上游服务端**不做** 0→2 映射（客户端 NewConfig 才做）。
public func CheckVersion(version: Int64): Option<Exception> {
    if (version < 1 || version > 3) {
        return Some(Exception("shadow-tls: unknown protocol version: ${version}"))
    }
    return None
}

// NewServerConfig：server.go:51-89，校验顺序与错误文本逐条对齐。
public func NewServerConfig(version: Int64, password: String, users: Array<StlsUser>,
    handshake: HandshakeConfig,
    handshakeForServerName: HashMap<String, HandshakeConfig>, strictMode: Bool,
    wildcardSNI: Int64): (Option<ServerConfig>, Option<Exception>) {
    let verr = CheckVersion(version)
    if (verr.isSome()) {
        return (None, verr)
    }
    if (version == 3 && users.size == 0) {
        return (None, Some(Exception("shadow-tls: at least one user is required")))
    }
    if (wildcardSNI < stlsWildcardSNIOff || wildcardSNI > stlsWildcardSNIAll) {
        return (None, Some(Exception("shadow-tls: invalid wildcard SNI mode")))
    }
    if (!handshake.Valid() && wildcardSNI == stlsWildcardSNIOff) {
        return (None, Some(Exception("shadow-tls: missing default handshake information")))
    }
    if (version < 3 && !handshake.Valid()) {
        return (None, Some(Exception("shadow-tls: missing default handshake information")))
    }
    for (serverName in handshakeForServerName.keys()) {
        let hc = handshakeForServerName.get(serverName).getOrThrow()
        if (serverName == "" || !hc.Valid()) {
            return (None, Some(Exception(
                "shadow-tls: invalid handshake for server name \"${serverName}\"")))
        }
    }
    let cfg = ServerConfig()
    cfg.Version = version
    cfg.Password = password
    cfg.Users = users
    cfg.Handshake = handshake
    let cloned = HashMap<String, HandshakeConfig>()
    for (k in handshakeForServerName.keys()) {
        cloned.add(k, handshakeForServerName.get(k).getOrThrow())
    }
    cfg.HandshakeForServerName = cloned
    cfg.StrictMode = strictMode
    cfg.WildcardSNI = wildcardSNI
    return (Some(cfg), None)
}

// SelectHandshake：server.go:263-271（v2 按 SNI 选握手，解析失败回落默认）。
extend ServerConfig {
    public func SelectHandshake(clientHello: Array<Byte>): HandshakeConfig {
        let (serverName, e) = ExtractServerName(clientHello)
        if (e.isNone()) {
            match (this.HandshakeForServerName.get(serverName)) {
                case Some(custom) =>
                    return custom
                case None =>
                    ()
            }
        }
        return this.Handshake
    }

    // SelectV3Handshake：server.go:273-282。SNI 表优先；wildcard-sni 命中时用
    // **客户端报的 SNI:443** 当握手目标（authed 模式只在握手核验通过后生效）。
    public func SelectV3Handshake(serverName: String,
        authenticated: Bool): HandshakeConfig {
        match (this.HandshakeForServerName.get(serverName)) {
            case Some(custom) =>
                return custom
            case None =>
                ()
        }
        if (this.WildcardSNI == stlsWildcardSNIAll ||
            (authenticated && this.WildcardSNI == stlsWildcardSNIAuthed)) {
            return this.Handshake.WithServer(net.JoinHostPort(serverName, "443"))
        }
        return this.Handshake
    }
}

// Server：server.go:91-114。返回 None 表示握手失败（调用方关连接）。
public func Server(ctx: context.Context, conn: net.Conn,
    config: ServerConfig): (Option<net.Conn>, Option<Exception>) {
    var serverConn: Option<net.Conn> = None
    var user = ""
    var err: Option<Exception> = None
    match (config.Version) {
        case 1 =>
            let (c, u, e) = ServerV1(ctx, conn, config)
            serverConn = c
            user = u
            err = e
        case 2 =>
            let (c, u, e) = ServerV2(ctx, conn, config)
            serverConn = c
            user = u
            err = e
        case 3 =>
            let (c, u, e) = ServerV3(ctx, conn, config)
            serverConn = c
            user = u
            err = e
        case _ =>
            return (None, Some(Exception("shadow-tls: unknown protocol version: ${config.Version}")))
    }
    if (err.isSome() || user == "") {
        return (serverConn, err)
    }
    return (Some(AuthenticatedConn(serverConn.getOrThrow(), user)), None)
}

// ServerV1：server.go:116-127。握手双向中继后**原样返回** conn（无记录框架）。
public func ServerV1(ctx: context.Context, conn: net.Conn,
    config: ServerConfig): (Option<net.Conn>, String, Option<Exception>) {
    let (hsConn, derr) = config.Handshake.DialConn(ctx)
    if (derr.isSome()) {
        return (None, "", Some(Exception(
            "shadow-tls: dial handshake server: ${derr.getOrThrow().message}")))
    }
    let handshakeConn = hsConn.getOrThrow()
    let rerr = RelayHandshake(conn, handshakeConn)
    closeQuietly(handshakeConn)
    if (rerr.isSome()) {
        return (None, "", Some(Exception(
            "shadow-tls: relay handshake: ${rerr.getOrThrow().message}")))
    }
    log.Debugln("[ShadowTLS] handshake finished")
    return (Some(conn), "", None)
}

// ServerV2：server.go:129-184。
public func ServerV2(ctx: context.Context, conn: net.Conn,
    config: ServerConfig): (Option<net.Conn>, String, Option<Exception>) {
    let (clientHello, rerr) = ReadFrame(conn)
    if (rerr.isSome()) {
        return (None, "", Some(Exception(
            "shadow-tls: read client handshake: ${rerr.getOrThrow().message}")))
    }
    let handshakeConfig = config.SelectHandshake(clientHello)
    let (hsConn, derr) = handshakeConfig.DialConn(ctx)
    if (derr.isSome()) {
        return (None, "", Some(Exception(
            "shadow-tls: dial handshake server: ${derr.getOrThrow().message}")))
    }
    let handshakeConn = hsConn.getOrThrow()
    let hashConn = HashWriteConn(conn, config.Password)
    let stop = StlsStopFlag()
    let done = CopyResults()
    spawn {
        let (_, e) = net.Copy(hashConn, StlsTickReader(handshakeConn, stop))
        done.Put(stlsSideServer, e)
    }
    let src = net.NewCachedConn(conn, clientHello)
    let (request, cerr) = CopyUntilHandshakeFinishedV2(handshakeConn, src, hashConn,
        stlsFallbackAfter)
    if (cerr.isNone()) {
        log.Debugln("[ShadowTLS] handshake finished")
        // 先停写再关：伪装站点的残留响应不得落到数据面（见 HashWriteConn.Stop）。
        // 等一次拷贝方向是为了**确保中继协程真的退了**——它和 ShadowConn 写的是
        // 同一条裸 conn，若仍有一次写在途中就会与数据面首帧交错（上游靠
        // closeQuietly + <-serverCopyDone 达成，本端靠 Stop + 打断标记 + 短截止轮询）。
        hashConn.Stop()
        stop.Set()
        closeQuietly(handshakeConn)
        let _ = done.Take()
        return (Some(net.NewCachedConn(ShadowConn(conn), request)), "", None)
    }
    let cErr = cerr.getOrThrow()
    if (cErr is StlsFallbackNeededException) {
        log.Warnln("[ShadowTLS] fallback connection")
        hashConn.Fallback()
        spawn {
            let (_, e) = net.Copy(handshakeConn, StlsTickReader(conn, stop))
            done.Put(stlsSideClient, e)
        }
        var clientCopyErr: Option<Exception> = None
        var serverCopyErr: Option<Exception> = None
        // 与上游一致：**不限会话时长**。fallback 的中继就是这条连接的余生，
        // 一直转到客户端自己断开；两个方向都用可打断的 tick 读，所以"对侧已关"
        // 也能在一个 tick 内变成返回，不会像 Go 那样只能靠 netpoll 唤醒。
        let (i1, e1) = done.Take()
        if (i1 == stlsSideClient) {
            clientCopyErr = e1
            FinishCopyDirection(handshakeConn, conn, e1)
        } else {
            serverCopyErr = e1
            FinishCopyDirection(conn, handshakeConn, e1)
        }
        stop.Set()
        let (i2, e2) = done.Take()
        if (i2 == stlsSideClient) {
            clientCopyErr = e2
        } else {
            serverCopyErr = e2
        }
        closeQuietly(handshakeConn)
        let jerr = JoinCopyErrors([ clientCopyErr, serverCopyErr ])
        if (jerr.isSome()) {
            return (None, "", jerr)
        }
        return (None, "", Some(StlsFallbackCompletedException()))
    }
    hashConn.Stop()
    stop.Set()
    closeQuietly(handshakeConn)
    let _ = done.Take()
    return (None, "", Some(cErr))
}

// ServerV3：server.go:186-250。
// v3 不再"命中即结束"，而是先核验 ClientHello 尾部 4 字节 HMAC 认人，再把伪装
// 站点的响应 XOR 改写后中继给客户端，直到客户端回一条 HMAC 对得上的记录；
// 之后数据面走 StlsVerifiedConn（逐记录 HMAC），并把 user.Name 交给外层包成
// AuthenticatedConn（见 Server 的分派）。
public func ServerV3(ctx: context.Context, conn: net.Conn,
    config: ServerConfig): (Option<net.Conn>, String, Option<Exception>) {
    let (clientHello, rerr) = ReadFrame(conn)
    if (rerr.isSome()) {
        return (None, "", Some(Exception(
            "shadow-tls: read client handshake: ${rerr.getOrThrow().message}")))
    }
    let (serverName, ename) = ExtractServerName(clientHello)
    if (ename.isSome()) {
        return (None, "", Some(Exception(
            "shadow-tls: extract server name: ${ename.getOrThrow().message}")))
    }
    let (userOpt, authErr) = StlsVerifyClientHello(clientHello, config.Users)
    let handshakeConfig = config.SelectV3Handshake(serverName, authErr.isNone())
    if (authErr.isSome()) {
        // 认人失败 = 这不是我们的客户端：把它当普通 TLS 连接裸中继给伪装站点。
        log.Warnln("[ShadowTLS] client hello verify failed: ${authErr.getOrThrow().message}")
        return (None, "", RelayFallback(ctx, conn, clientHello, handshakeConfig))
    }
    log.Debugln("[ShadowTLS] client hello verify success")
    let user = userOpt.getOrThrow()
    let (hsConn, derr) = handshakeConfig.DialConn(ctx)
    if (derr.isSome()) {
        return (None, "", Some(Exception(
            "shadow-tls: dial handshake server: ${derr.getOrThrow().message}")))
    }
    let handshakeConn = hsConn.getOrThrow()
    let (_, we) = writeAll(handshakeConn, clientHello, 0, clientHello.size)
    if (we.isSome()) {
        closeQuietly(handshakeConn)
        return (None, "", Some(Exception(
            "shadow-tls: write client handshake: ${we.getOrThrow().message}")))
    }
    let (serverHello, e2) = ReadFrame(handshakeConn)
    if (e2.isSome()) {
        closeQuietly(handshakeConn)
        return (None, "", Some(Exception(
            "shadow-tls: read server handshake: ${e2.getOrThrow().message}")))
    }
    let (_, we2) = writeAll(conn, serverHello, 0, serverHello.size)
    if (we2.isSome()) {
        closeQuietly(handshakeConn)
        return (None, "", Some(Exception(
            "shadow-tls: write server handshake: ${we2.getOrThrow().message}")))
    }
    let serverRandom = ExtractServerRandom(serverHello)
    if (serverRandom.size == 0) {
        log.Warnln("[ShadowTLS] server random extract failed, will copy bidirectional")
        net.Relay(conn, handshakeConn)
        return (None, "", Some(StlsFallbackCompletedException()))
    }
    if (config.StrictMode && !IsServerHelloSupportTLS13(serverHello)) {
        log.Warnln("[ShadowTLS] TLS 1.3 is not supported, will copy bidirectional")
        net.Relay(conn, handshakeConn)
        return (None, "", Some(StlsFallbackCompletedException()))
    }
    log.Debugln("[ShadowTLS] client authenticated, server random extracted: ${stlsHexDump(serverRandom)}")

    // 三条链：hmacWrite 只播种 serverRandom（伪装站点方向的改写链，中继协程独占），
    // hmacAdd 播种 + 'S'（数据面写侧），hmacVerify 不播种（由 resetVerify 复位到 'C'）。
    let hmacWrite = StlsHmacSeed(user.Password, serverRandom, None)
    let hmacAdd = StlsHmacSeed(user.Password, serverRandom, Some(stlsSideByteServer))
    let hmacVerify = stlsHmacSha1(user.Password)
    let (request, relerr) = StlsRelayV3Handshake(conn, handshakeConn, user.Password,
        serverRandom, hmacWrite, hmacVerify)
    closeQuietly(handshakeConn)
    if (relerr.isSome()) {
        return (None, "", Some(Exception(
            "shadow-tls: relay handshake: ${relerr.getOrThrow().message}")))
    }
    log.Debugln("[ShadowTLS] handshake relay finished")
    return (Some(net.NewCachedConn(
        StlsVerifiedConn(conn, hmacAdd, hmacVerify, None), request)), user.Name, None)
}

// RelayFallback：server.go:252-261。握手目标拨通后把整条连接（含已读到的
// ClientHello 前缀）双向裸中继出去，永远以 ErrFallbackCompleted 收场。
public func RelayFallback(ctx: context.Context, conn: net.Conn, prefix: Array<Byte>,
    handshakeConfig: HandshakeConfig): Option<Exception> {
    let (hsConn, derr) = handshakeConfig.DialConn(ctx)
    if (derr.isSome()) {
        return Some(Exception("shadow-tls: dial fallback server: ${derr.getOrThrow().message}"))
    }
    // net.Relay 会关掉两端（上游 N.RelayContext 同样如此）。
    net.Relay(net.NewCachedConn(conn, prefix), hsConn.getOrThrow())
    return Some(StlsFallbackCompletedException())
}

// CopyUntilHandshakeFinishedV2：v2.go:182-212。返回命中帧剥掉 8 字节前缀后的
// 载荷；连续 fallbackAfter+ 条 app-data 未命中 → StlsFallbackNeededException。
public func CopyUntilHandshakeFinishedV2(dst: net.Conn, src: io.Reader,
    hashConn: HashWriteConn, fallbackAfter: Int64): (Array<Byte>, Option<Exception>) {
    var applicationDataCount: Int64 = 0
    while (true) {
        let (frame, e) = ReadFrame(src)
        if (e.isSome()) {
            return (Array<Byte>(0, repeat: 0), e)
        }
        if (Int64(frame[0]) == Int64(stlsApplicationData)) {
            let (current, previous, hasContent) = hashConn.Sums()
            if (hasContent && frame.size - stlsHeaderSize >= 8) {
                if (eq8Prefix(frame, current)) {
                    log.Debugln("[ShadowTLS] match current hashcode")
                    return (frame[(stlsHeaderSize + 8)..frame.size], None)
                }
                if (previous.size > 0 && eq8Prefix(frame, previous)) {
                    log.Debugln("[ShadowTLS] match last hashcode")
                    return (frame[(stlsHeaderSize + 8)..frame.size], None)
                }
                log.Debugln("[ShadowTLS] hashcode mismatch")
            }
            applicationDataCount += 1
        }
        let (_, we) = writeAll(dst, frame, 0, frame.size)
        if (we.isSome()) {
            return (Array<Byte>(0, repeat: 0), we)
        }
        if (applicationDataCount > fallbackAfter) {
            return (Array<Byte>(0, repeat: 0), Some(StlsFallbackNeededException()))
        }
    }
    throw IllegalStateException("unreachable")
}

func eq8Prefix(frame: Array<Byte>, want: Array<Byte>): Bool {
    return want.size == 8 && byteEq(frame, stlsHeaderSize, want, 0, 8)
}

// RelayHandshake：server.go:321-343（两个方向各一次"中继到握手结束"）。
// v1 的两个方向都是有限流量（握手记录），正常都很快返回；异常方向靠打断标记收口。
public func RelayHandshake(clientConn: net.Conn, serverConn: net.Conn): Option<Exception> {
    let done = CopyResults()
    let stop = StlsStopFlag()
    spawn {
        done.Put(stlsSideServer, CopyUntilHandshakeFinished(serverConn,
            StlsTickReader(clientConn, stop)))
    }
    spawn {
        done.Put(stlsSideClient, CopyUntilHandshakeFinished(clientConn,
            StlsTickReader(serverConn, stop)))
    }
    let (_, e1) = done.Take()
    if (e1.isSome()) {
        // 上游 SetDeadline(time.Now()) + serverConn.Close()：让另一侧立即退出。
        // cjnative 的阻塞读不会被同进程 Close/SetDeadline 唤醒，所以这里还要置
        // 打断标记（StlsTickReader 一个 tick 内自查退出）。
        let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
        try {
            clientConn.SetDeadline(now)
        } catch (e: Exception) {
            let _ = 1
        }
        stop.Set()
        closeQuietly(serverConn)
    }
    // 第二个方向：置位打断标记后一定能落队，这里回到上游的"无限等"语义
    // （Take 自带兜底上限，不会真的永久吊死）。
    let (_, e2) = done.Take()
    if (e1.isSome()) {
        return e1
    }
    return e2
}

// FinishCopyDirection：server.go:375-382。
public func FinishCopyDirection(dst: net.Conn, src: net.Conn, err: Option<Exception>): Unit {
    if (err.isNone()) {
        closeWriteQuietly(dst)
        return
    }
    closeQuietly(dst)
    closeQuietly(src)
}

// JoinCopyErrors：server.go:392-404（EOF/已关闭/超时类错误忽略）。
public func JoinCopyErrors(copyErrors: Array<Option<Exception>>): Option<Exception> {
    var result: Option<Exception> = None
    for (e in copyErrors) {
        match (e) {
            case None =>
                continue
            case Some(ex) =>
                if (ex is io.EOFException || ex is net.NetTimeoutException ||
                    ex is net.ErrClosedException ||
                    ex.message.contains("use of closed network connection") ||
                    ex.message.contains("i/o timeout") ||
                    ex.message.contains("connection timed out") ||
                    ex.message.contains("operation timed out")) {
                    continue
                }
                result = Some(Exception(joinMsg(result, ex.message)))
        }
    }
    return result
}

func joinMsg(prev: Option<Exception>, msg: String): String {
    match (prev) {
        case Some(p) =>
            return "${p.message}\n${msg}"
        case None =>
            return msg
    }
}

func closeQuietly(c: net.Conn): Unit {
    try {
        c.Close()
    } catch (e: Exception) {
        let _ = 1
    }
}

// closeWriteQuietly：对齐 server.go:384-390（不支持半关闭就整条关）。
func closeWriteQuietly(c: net.Conn): Unit {
    match (c as net.WriteCloser) {
        case Some(w) =>
            try {
                w.CloseWrite()
            } catch (e: Exception) {
                let _ = 1
            }
        case None =>
            closeQuietly(c)
    }
}

// CopyResults：两个拷贝方向的结果队列（对齐 Go 的 chan + select）。
public class CopyResults {
    private let mon: MultiConditionMonitor
    private let cid: ConditionID
    private let items: ArrayList<(Int64, Option<Exception>)>

    public init() {
        this.mon = MultiConditionMonitor()
        this.items = ArrayList<(Int64, Option<Exception>)>()
        mon.lock()
        this.cid = mon.newCondition()
        mon.unlock()
    }

    public func Put(index: Int64, err: Option<Exception>): Unit {
        mon.lock()
        items.add((index, err))
        mon.notifyAll(cid)
        mon.unlock()
    }

    public func Take(): (Int64, Option<Exception>) {
        match (TakeWithin(stlsTakeTimeoutMs)) {
            case Some(it) =>
                return it
            case None =>
                return (stlsSideServer, Some(net.NetTimeoutException(
                    "shadow-tls: copy result timeout")))
        }
        throw IllegalStateException("unreachable")
    }

    // TakeWithin：最多等 ms 毫秒；超时返回 None。
    //
    // 存在的原因是 cjnative 与 Go 的一处运行时差异：Go 的 conn.Close() 会打断对侧
    // 正在阻塞的 read（netpoll），仓颉 std.net 的阻塞 read 不会。于是"关闭另一端"
    // 在 Go 里能让第二个拷贝方向立刻返回，在本端却可能永远不返回。上游等待对侧的
    // 两处（RelayHandshake 的失败分支、serverV2 的 fallback 分支）改用带上限的等待，
    // 超时即按"结果未知"继续，绝不让握手线程吊死。
    public func TakeWithin(ms: Int64): Option<(Int64, Option<Exception>)> {
        let until = nowMsStls() + ms
        while (true) {
            mon.lock()
            if (items.size > 0) {
                let it = items.get(0).getOrThrow()
                items.remove(0..1)
                mon.unlock()
                return Some(it)
            }
            let remain = until - nowMsStls()
            if (remain <= 0) {
                mon.unlock()
                return None
            }
            mon.wait(cid, timeout: Duration.millisecond * remain)
            mon.unlock()
        }
        throw IllegalStateException("unreachable")
    }
}

// ShadowConn：握手后的假 TLS 记录数据面（对齐 v2.go:81-154 的 shadowConn：
// 读侧剥 5 字节头、写侧按 16KiB 分帧；**不**校验首条记录的 8 字节前缀，
// 前缀匹配在 CopyUntilHandshakeFinishedV2 里完成）。
public class ShadowConn <: net.Conn {
    private let conn: net.Conn
    private let mux: Mutex
    private let reader = ShadowRecordReader()

    public init(conn: net.Conn) {
        this.conn = conn
        this.mux = Mutex()
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return reader.Read(conn, b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        mux.lock()
        try {
            return stlsFrameWrite(conn, b, offset, length, Array<Byte>(0, repeat: 0))
        } finally {
            mux.unlock()
        }
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }

    public func Upstream(): Any {
        return conn
    }
}

// AuthenticatedConn：server.go:284-289，携带 v3 用户名供内层入站取用。
public class AuthenticatedConn <: net.Conn {
    private let conn: net.Conn
    private let user: String

    public init(conn: net.Conn, user: String) {
        this.conn = conn
        this.user = user
    }

    public func User(): String {
        return user
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(b, offset, length)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }

    public func Upstream(): Any {
        return conn
    }
}

// UserFromConn：server.go:291-297（沿 Upstream 链找 authenticatedConn）。
public func UserFromConn(conn: Any): (String, Bool) {
    match (net.FindUpstream<AuthenticatedConn>(conn)) {
        case Some(authenticated) =>
            return (authenticated.User(), true)
        case None =>
            return ("", false)
    }
}

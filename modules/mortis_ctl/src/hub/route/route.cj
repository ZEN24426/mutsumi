package mortis_ctl.hub.route

// 对齐 mihomo hub/route/server.go（574 行）。
// 覆盖：Config/Cors、SetEmbedMode/SetUIPath、ReCreateServer、router 装配
//（CORS 中间件/authentication/hello/traffic/memory/getLogs/version）、
// chi cors 中间件语义（metacubex/chi@v0.1.1/cors）。
// 差异（[-]）：
//   1. startPipe [-]：Windows named pipe 未移植；
//   2. /debug mount [-]：无 debug.FreeOSMemory/pprof 对应物；
//   3. /ui 静态文件服务：GET/HEAD + index.html + 路径穿越拒绝（无目录列表/Last-Modified）；
//   4. /logs 结构化分支保留（time.Now().Format(time.TimeOnly) 用本地时间）。
//   TLS（certificate/private-key）与 Unix socket 控制器均已支持。

import std.collection.ArrayList
import std.sync.Mutex
import std.sync.AtomicBool
import std.collection.HashMap

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_schema.common.json
import std.fs
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.tls
import mutsumi_contract.constant
import std.time.DateTime
import mutsumi_log.log
import mutsumi_core.tunnel.statistic

// ===== 全局状态 =====

var uiPath = ""

// embedMode：embed 模式禁用 restart/update/patch（上游 patch_android 注入 true）。
var embedMode = false

// 各监听服务器实例（ReCreate 先关旧再启新）
var httpServer: Option<Server> = None
var httpListener: Option<net.Listener> = None
var tlsServer: Option<Server> = None
var tlsListener: Option<net.Listener> = None
var unixServer: Option<Server> = None
var unixListener: Option<net.Listener> = None

public func SetEmbedMode(embed: Bool): Unit {
    embedMode = embed
}

// ===== 数据结构 =====

// Traffic：/traffic 输出。
public class Traffic {
    @Tag["up"]
    public let Up: Int64
    @Tag["down"]
    public let Down: Int64
    @Tag["upTotal"]
    public let UpTotal: Int64
    @Tag["downTotal"]
    public let DownTotal: Int64

    public init(up: Int64, down: Int64, upTotal: Int64, downTotal: Int64) {
        this.Up = up
        this.Down = down
        this.UpTotal = upTotal
        this.DownTotal = downTotal
    }
}

// MemoryUsage：/memory 输出。
public class MemoryUsage {
    @Tag["inuse"]
    public let Inuse: UInt64
    @Tag["oslimit"]
    public let OSLimit: UInt64 // maybe we need it in the future

    public init(inuse: UInt64, oslimit: UInt64) {
        this.Inuse = inuse
        this.OSLimit = oslimit
    }
}

// Log：/logs 输出。
public class Log {
    @Tag["type"]
    public let Type: String
    @Tag["payload"]
    public let Payload: String

    public init(logType: String, payload: String) {
        this.Type = logType
        this.Payload = payload
    }
}

// LogStructured：/logs?format=structured 输出。
public class LogStructured {
    @Tag["time"]
    public let Time: String
    @Tag["level"]
    public let Level: String
    @Tag["message"]
    public let Message: String
    @Tag["fields"]
    public let Fields: ArrayList<LogStructuredField>

    public init(time: String, level: String, message: String) {
        this.Time = time
        this.Level = level
        this.Message = message
        // json.Marshal 不支持定长 Array<T>，与上游恒为空切片等价
        this.Fields = ArrayList<LogStructuredField>()
    }
}

public class LogStructuredField {
    @Tag["key"]
    public let Key: String
    @Tag["value"]
    public let Value: String

    public init(key: String, value: String) {
        this.Key = key
        this.Value = value
    }
}

// Config：route 服务器配置。
public class Config {
    public var Addr: String = ""
    public var TLSAddr: String = ""
    public var UnixAddr: String = ""
    public var PipeAddr: String = ""
    public var RoutingMark: Int64 = 0
    public var Secret: String = ""
    public var Certificate: String = ""
    public var PrivateKey: String = ""
    public var ClientAuthType: String = ""
    public var ClientAuthCert: String = ""
    public var EchKey: String = ""
    public var DohServer: String = ""
    public var IsDebug: Bool = false
    public var Cors: Cors = Cors()

    public init() {
    }
}

// Cors：CORS 中间件配置。
public class Cors {
    public var AllowOrigins: Array<String> = Array<String>(0, repeat: "")
    public var AllowPrivateNetwork: Bool = false

    public init() {
    }
}

public func SetUIPath(path: String): Unit {
    uiPath = constant.Path.Resolve(path)
}

// ===== CORS 中间件（metacubex/chi cors 语义）=====

// corsAllowAll：AllowedOrigins 含 "*"。
func corsAllowAll(c: Cors): Bool {
    for (o in c.AllowOrigins) {
        if (lowerASCII(o) == "*") {
            return true
        }
    }
    return false
}

// corsOriginAllowed：origin 是否允许（大小写不敏感精确匹配；无通配支持——
// 上游配置面 mihomo 侧仅精确列表或 "*"）。
func corsOriginAllowed(c: Cors, origin: String): Bool {
    if (c.AllowOrigins.size == 0) {
        return true // 默认全允许（chi cors：空列表等价 "*"）
    }
    if (corsAllowAll(c)) {
        return true
    }
    let lo = lowerASCII(origin)
    for (o in c.AllowOrigins) {
        if (lowerASCII(o) == lo) {
            return true
        }
    }
    return false
}

let corsAllowedMethods: Array<String> = ["GET", "POST", "PUT", "PATCH", "DELETE"]

func corsMethodAllowed(method: String): Bool {
    let m = upperASCII(method)
    for (x in corsAllowedMethods) {
        if (x == m) {
            return true
        }
    }
    return false
}

func upperASCII(s: String): String {
    let bytes = s.toArray()
    let out = Array<Byte>(bytes.size, repeat: 0)
    var i: Int64 = 0
    while (i < bytes.size) {
        var b = bytes[i]
        if (b >= 0x61 && b <= 0x7A) {
            b = b - 0x20
        }
        out[i] = b
        i += 1
    }
    return String.fromUtf8(out)
}

// corsHeadersAllowed：请求头列表是否全允许（chi cors：AllowedHeaders
// [Content-Type, Authorization] + Origin；头名大小写不敏感）。
func corsHeadersAllowed(requestHeaders: Array<String>): Bool {
    for (h in requestHeaders) {
        let hh = canonicalMIMEHeaderKey(trimSpace(h))
        if (hh == "Content-Type" || hh == "Authorization" || hh == "Origin") {
            continue
        }
        return false
    }
    return true
}

func parseHeaderList(s: String): Array<String> {
    if (trimSpace(s) == "") {
        return Array<String>(0, repeat: "")
    }
    return s.split(",")
}

// corsMiddleware：chi cors Handler 等价物。
func corsMiddleware(c: Cors): Middleware {
    return { next: Handler =>
        { w: ResponseWriter, req: Request =>
            let hasOriginHeader = req.Header.Contains("Origin")
            if (req.Method == "OPTIONS" && req.Header.Get("Access-Control-Request-Method") != "" &&
                hasOriginHeader) {
                // Preflight
                handlePreflight(c, req, w)
                // Preflight 独立成响应（不走后续链；上游 WriteHeader(200)）
                w.WriteHeader(200)
                return
            }
            // Actual request
            handleActualRequest(c, req, w)
            next(w, req)
        }
    }
}

func handlePreflight(c: Cors, req: Request, w: ResponseWriter): Unit {
    let headers = w.Header()
    headers.Add("Vary", "Origin")
    headers.Add("Vary", "Access-Control-Request-Method")
    headers.Add("Vary", "Access-Control-Request-Headers")
    let origin = req.Header.Get("Origin")
    if (!corsOriginAllowed(c, origin)) {
        return
    }
    let reqMethod = req.Header.Get("Access-Control-Request-Method")
    if (!corsMethodAllowed(reqMethod)) {
        return
    }
    let reqHeaders = parseHeaderList(req.Header.Get("Access-Control-Request-Headers"))
    if (!corsHeadersAllowed(reqHeaders)) {
        return
    }
    if (corsAllowAll(c) || c.AllowOrigins.size == 0) {
        headers.Set("Access-Control-Allow-Origin", "*")
    } else {
        headers.Set("Access-Control-Allow-Origin", origin)
    }
    headers.Set("Access-Control-Allow-Methods", upperASCII(reqMethod))
    if (reqHeaders.size > 0) {
        headers.Set("Access-Control-Allow-Headers", String.join(reqHeaders, delimiter: ", "))
    }
    let reqPrivateNetwork = req.Header.Get("Access-Control-Request-Private-Network") == "true"
    if (reqPrivateNetwork && c.AllowPrivateNetwork) {
        headers.Set("Access-Control-Allow-Private-Network", "true")
    }
    headers.Set("Access-Control-Max-Age", "300")
}

func handleActualRequest(c: Cors, req: Request, w: ResponseWriter): Unit {
    let headers = w.Header()
    headers.Add("Vary", "Origin")
    if (!req.Header.Contains("Origin")) {
        return
    }
    let origin = req.Header.Get("Origin")
    if (!corsOriginAllowed(c, origin)) {
        return
    }
    if (!corsMethodAllowed(req.Method)) {
        return
    }
    if (corsAllowAll(c) || c.AllowOrigins.size == 0) {
        headers.Set("Access-Control-Allow-Origin", "*")
    } else {
        headers.Set("Access-Control-Allow-Origin", origin)
    }
}

// ===== 认证中间件 =====

// safeEqual：真正常时比较（遍历最大长度并累积差异，无内容/长度早退）。
public func safeEqual(a: String, b: String): Bool {
    let ab = a.toArray()
    let bb = b.toArray()
    let maxLen = if (ab.size > bb.size) { ab.size } else { bb.size }
    var diff: Int64 = Int64(ab.size ^ bb.size)
    var i: Int64 = 0
    while (i < maxLen) {
        let x: Int64 = if (i < ab.size) { Int64(ab[i]) } else { 0 }
        let y: Int64 = if (i < bb.size) { Int64(bb[i]) } else { 0 }
        diff = diff | (x ^ y)
        i += 1
    }
    return diff == 0
}

// authentication：Bearer 认证；WebSocket 请求允许 ?token= 查询参数。
func authentication(secret: String): Middleware {
    return { next: Handler =>
        { w: ResponseWriter, req: Request =>
            // Browser websocket not support custom header
            if (req.Header.Get("Upgrade") == "websocket" && req.Query().Get("token") != "") {
                let token = req.Query().Get("token")
                if (!safeEqual(token, secret)) {
                    w.WriteHeader(401)
                    renderJSON(w, req, ErrUnauthorized)
                    return
                }
                next(w, req)
                return
            }
            let header = req.Header.Get("Authorization")
            let cut = header.indexOf(" ")
            let (bearer, token, found) = if (cut.isSome()) {
                (header[0..cut.getOrThrow()], header[(cut.getOrThrow() + 1)..header.size], true)
            } else {
                (header, "", false)
            }
            let hasInvalidHeader = bearer != "Bearer"
            let hasInvalidSecret = !found || !safeEqual(token, secret)
            if (hasInvalidHeader || hasInvalidSecret) {
                w.WriteHeader(401)
                renderJSON(w, req, ErrUnauthorized)
                return
            }
            next(w, req)
        }
    }
}

// ===== 控制器监听鉴权校验（H-1：非回环监听必须配置非空 secret） =====

func controllerListenHost(addr: String): String {
    let s = trimSpace(addr)
    if (s.startsWith("[")) {
        match (s.indexOf("]")) {
            case Some(e) =>
                if (e > 1) {
                    return s[1..e]
                }
            case None => ()
        }
        return s
    }
    var colons = 0
    for (c in s) {
        if (c == 58) {
            colons += 1
        }
    }
    if (colons == 1) {
        match (s.indexOf(":")) {
            case Some(i) => return s[0..i]
            case None => ()
        }
    }
    return s
}

func isLoopbackControllerAddr(addr: String): Bool {
    let s = trimSpace(addr)
    if (s == "") {
        return false
    }
    let host = lowerASCII(trimSpace(controllerListenHost(s)))
    if (host == "localhost") {
        return true
    }
    if (host == "" || host == "*" || host == "0.0.0.0" || host == "::") {
        return false
    }
    match (netip.ParseAddr(host)) {
        case Some(a) => return a.IsLoopback()
        case None => return false
    }
}

// ValidateControllerAuth：非回环的 TCP/TLS 控制器监听必须配置非空白 secret，否则 fail-closed。
public func ValidateControllerAuth(cfg: Config): Option<Exception> {
    let secretBlank = trimSpace(cfg.Secret) == ""
    let tcpExposed = trimSpace(cfg.Addr) != "" && !isLoopbackControllerAddr(cfg.Addr)
    let tlsExposed = trimSpace(cfg.TLSAddr) != "" && !isLoopbackControllerAddr(cfg.TLSAddr)
    if (secretBlank && (tcpExposed || tlsExposed)) {
        return Some(Exception("external controller requires non-empty secret when listening on non-loopback address"))
    }
    return None
}

// ===== 路由装配 =====

// router：构造完整路由器。
func router(_: Bool, secret: String, dohServer: String, cors: Cors): Router {
    let r = Router()
    r.Use(corsMiddleware(cors))
    // /debug mount [-]（无 FreeOSMemory/pprof 对应物）
    let group = Router()
    if (secret != "") {
        group.Use(authentication(secret))
    }
    group.Get("/", hello)
    group.Get("/logs", getLogs)
    group.Get("/traffic", traffic)
    group.Get("/memory", memoryHandler)
    group.Get("/version", version)
    group.Mount("/configs", configRouter())
    group.Mount("/proxies", proxyRouter())
    group.Mount("/group", groupRouter())
    group.Mount("/rules", ruleRouter())
    group.Mount("/connections", connectionRouter())
    group.Mount("/providers/proxies", proxyProviderRouter())
    group.Mount("/providers/rules", ruleProviderRouter())
    group.Mount("/cache", cacheRouter())
    group.Mount("/dns", dnsRouter())
    group.Mount("/storage", storageRouter())
    if (!embedMode) { // disallow restart in embed mode
        group.Mount("/restart", restartRouter())
    }
    group.Mount("/upgrade", upgradeRouter())
    addExternalRouters(group)
    r.Mount("/", group)
    if (uiPath != "") {
        group.Get("/ui", uiRedirect)
        group.Get("/ui/*", uiHandler)
    }
    if (dohServer.size > 0 && dohServer.startsWith("/")) {
        r.Mount(dohServer, dohRouter())
    }
    return r
}

// ===== 服务器生命周期 =====

// TLSListener：接受连接后执行 TLS 服务端握手（握手失败跳过）。
class TLSListener <: net.Listener {
    private let inner: net.Listener
    private let cfg: tls.TLSConfig

    init(inner: net.Listener, cfg: tls.TLSConfig) {
        this.inner = inner
        this.cfg = cfg
    }

    public func Accept(): net.Conn {
        while (true) {
            let c = inner.Accept()
            let (tcOpt, _) = tls.Server(c, cfg)
            match (tcOpt) {
                case Some(tc) => return tc
                case None =>
                    try {
                        c.Close()
                    } catch (_: Exception) {
                        ()
                    }
            }
        }
        throw IllegalStateException("unreachable")
    }

    public func Addr(): net.AddrT {
        return inner.Addr()
    }

    public func Close(): Unit {
        inner.Close()
    }
}

func closeOptionListener(l: Option<net.Listener>): Unit {
    match (l) {
        case Some(li) =>
            try {
                li.Close()
            } catch (_: Exception) {
                ()
            }
        case None =>
            ()
    }
}

// ReCreateServer 重建全部 route 服务器（TCP/TLS/Unix）。
public func ReCreateServer(cfg: Config): Unit {
    spawn {
        startAll(cfg)
    }
}

func startAll(cfg: Config): Unit {
    closeOptionListener(httpListener)
    closeOptionListener(tlsListener)
    closeOptionListener(unixListener)
    httpServer = None
    httpListener = None
    tlsServer = None
    tlsListener = None
    unixServer = None
    unixListener = None

    if (let Some(e) <- ValidateControllerAuth(cfg)) {
        log.Errorln("External controller refused: ${e.message}")
        return
    }
    if (cfg.Addr != "") {
        startTCP(cfg)
    }
    if (cfg.TLSAddr != "") {
        startTLS(cfg)
    }
    if (cfg.UnixAddr != "") {
        startUnix(cfg)
    }
    if (cfg.PipeAddr != "") {
        log.Errorln("External controller pipe is not supported in this port [-] (addr: ${cfg.PipeAddr})")
    }
}

// CloseServers 摘除全部 REST 控制器监听（HTTP/TLS/Unix）并清空实例引用。
// 存在理由（gaps B-6）：executor.Shutdown 不覆盖控制器面，嵌入式宿主需要一个
// 显式、幂等的停止口子来证明"控制器已下线"。二次调用无副作用。
public func CloseServers(): Unit {
    closeOptionListener(httpListener)
    closeOptionListener(tlsListener)
    closeOptionListener(unixListener)
    httpServer = None
    httpListener = None
    tlsServer = None
    tlsListener = None
    unixServer = None
    unixListener = None
}

// 路由表缓存：上游在 newServer() 里一次性装配 chi 路由并交给 http.Server，
// 此前本端口每个请求都重建整棵树（16 个子路由 + 全部 mount + 中间件），实测 ~28us/请求。
// 失效条件：装配输入（debug/secret/doh/cors/uiPath/embedMode/外部注册表）任一变化。
let routerMux = Mutex()
var routerCache: Option<Router> = None
var routerCacheKey = ""

// 每段写「长度:内容;」而非裸分隔符：值本身可以含分隔符（Secret/DohServer/uiPath 都来自配置），
// `Secret="x|y" DohServer="z"` 与 `Secret="x" DohServer="y|z"` 拼出的串相同，会让 reload 后
// 继续命中旧树（旧 secret 的鉴权中间件仍生效，等于改密后旧凭据可用）。
func cacheKeyPut(sb: StringBuilder, s: String): Unit {
    sb.append("${s.size}:")
    sb.append(s)
    sb.append(";")
}

// public 仅为 verify 面 t_route163.cj 的回归断言（键的抗碰撞性是行为契约，不只是内部实现）。
public func routerCacheKeyOf(cfg: Config): String {
    let sb = StringBuilder()
    cacheKeyPut(sb, if (cfg.IsDebug) { "1" } else { "0" })
    cacheKeyPut(sb, cfg.Secret)
    cacheKeyPut(sb, cfg.DohServer)
    cacheKeyPut(sb, if (cfg.Cors.AllowPrivateNetwork) { "1" } else { "0" })
    cacheKeyPut(sb, uiPath)
    cacheKeyPut(sb, if (embedMode) { "1" } else { "0" })
    // 外部注册表是 append-only 的 ArrayList，size 会漏掉「同一调用方被替换」这类变化，
    // 故并入 Register 维护的代号（epoch 变 => 键必变）。
    cacheKeyPut(sb, "${externalRouters.size}#${externalRoutersEpoch}")
    cacheKeyPut(sb, "${cfg.Cors.AllowOrigins.size}")
    for (o in cfg.Cors.AllowOrigins) {
        cacheKeyPut(sb, o)
    }
    return sb.toString()
}

func newRouterFor(cfg: Config): Handler {
    return { w: ResponseWriter, req: Request =>
        let key = routerCacheKeyOf(cfg)
        routerMux.lock()
        if (routerCache.isNone() || routerCacheKey != key) {
            routerCache = Some(router(cfg.IsDebug, cfg.Secret, cfg.DohServer, cfg.Cors))
            routerCacheKey = key
        }
        let rt = routerCache.getOrThrow()
        routerMux.unlock()
        rt.ServeHTTP(req, w)
    }
}

// startTCP 启动/重建 TCP 服务器（上游 start）。
func startTCP(cfg: Config): Unit {
    if (let Some(e) <- ValidateControllerAuth(cfg)) {
        log.Errorln("External controller refused: ${e.message}")
        return
    }
    let lc = inbound.NewListenConfig()
    lc.SetRouteMark(Int32(cfg.RoutingMark))
    let l: net.Listener = try {
        lc.Listen(context.Background(), "tcp", cfg.Addr)
    } catch (e: Exception) {
        log.Errorln("External controller listen error: ${e.message}")
        return
    }
    log.Infoln("RESTful API listening at: ${l.Addr().toString()}")
    httpListener = Some(l)
    let srv = Server(l, newRouterFor(cfg))
    httpServer = Some(srv)
    spawn {
        srv.Serve()
    }
}

// startTLS 启动 TLS 控制器（证书/私钥来自全局 tls 配置）。
func startTLS(cfg: Config): Unit {
    if (let Some(e) <- ValidateControllerAuth(cfg)) {
        log.Errorln("External controller TLS refused: ${e.message}")
        return
    }
    if (cfg.Certificate == "" || cfg.PrivateKey == "") {
        log.Errorln("External controller tls requires certificate and private-key")
        return
    }
    let lc = inbound.NewListenConfig()
    lc.SetRouteMark(Int32(cfg.RoutingMark))
    let raw: net.Listener = try {
        lc.Listen(context.Background(), "tcp", cfg.TLSAddr)
    } catch (e: Exception) {
        log.Errorln("External controller tls listen error: ${e.message}")
        return
    }
    let tcfg = tls.TLSConfig()
    tcfg.CertificatePem = cfg.Certificate
    tcfg.KeyPem = cfg.PrivateKey
    let l = TLSListener(raw, tcfg)
    log.Infoln("RESTful API listening at: ${cfg.TLSAddr} (TLS)")
    tlsListener = Some(l)
    let srv = Server(l, newRouterFor(cfg))
    tlsServer = Some(srv)
    spawn {
        srv.Serve()
    }
}

// startUnix 启动 Unix socket 控制器（陈旧路径先删除）。
func startUnix(cfg: Config): Unit {
    if (fs.exists(cfg.UnixAddr)) {
        try {
            fs.remove(cfg.UnixAddr)
        } catch (_: Exception) {
            ()
        }
    }
    let l: net.Listener = try {
        net.ListenUnix(cfg.UnixAddr)
    } catch (e: Exception) {
        log.Errorln("External controller unix listen error: ${e.message}")
        return
    }
    log.Infoln("RESTful API listening at: unix://${cfg.UnixAddr}")
    unixListener = Some(l)
    let srv = Server(l, newRouterFor(cfg))
    unixServer = Some(srv)
    spawn {
        srv.Serve()
    }
}

// ===== 处理器 =====

func hello(w: ResponseWriter, req: Request): Unit {
    let m = HashMap<String, Any>()
    m.add("hello", "mihomo")
    renderJSON(w, req, m)
}

func traffic(w: ResponseWriter, req: Request): Unit {
    var wsConn: Option<net.Conn> = None
    var wsW: Option<WsWriter> = None
    var wsStop: AtomicBool = AtomicBool(false)
    if (req.Header.Get("Upgrade") == "websocket") {
        wsConn = wsUpgrade(req, w)
        if (wsConn.isNone()) {
            return
        }
        wsW = Some(WsWriter(wsConn.getOrThrow()))
        wsStop = wsWatchDisconnect(req, wsW.getOrThrow())
    }
    if (wsConn.isNone()) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(200)
        req.EnableDisconnectProbe()
    }
    let t = statistic.DefaultManager
    while (true) {
        // 取消位由断连探针或 WriteError 路径置上；查在 sleep 之前 ⇒ 断连后当拍即退，
        // 不再多睡一秒、也不再往死连接上刷一帧。
        if (req.IsCancelled()) {
            break
        }
        sleep(Duration.second)
        let (up, down) = t.Now()
        let (upTotal, downTotal) = t.Total()
        let data = json.Marshal(Traffic(up, down, upTotal, downTotal))
        let err = if (wsConn.isNone()) {
            w.WriteString(data)
            w.Flush()
            None<Exception>
        } else {
            wsW.getOrThrow().Text(data.toArray())
        }
        if (err.isSome()) {
            break
        }
    }
    if (wsConn.isSome()) {
        wsStop.store(true) // 先置停止标记再关：阻塞读不被 Close 唤醒，读腿靠标记在 250ms 内退出
        wsConn.getOrThrow().Close()
    }
}

func memoryHandler(w: ResponseWriter, req: Request): Unit {
    var wsConn: Option<net.Conn> = None
    var wsW: Option<WsWriter> = None
    var wsStop: AtomicBool = AtomicBool(false)
    if (req.Header.Get("Upgrade") == "websocket") {
        wsConn = wsUpgrade(req, w)
        if (wsConn.isNone()) {
            return
        }
        wsW = Some(WsWriter(wsConn.getOrThrow()))
        wsStop = wsWatchDisconnect(req, wsW.getOrThrow())
    }
    if (wsConn.isNone()) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(200)
        req.EnableDisconnectProbe()
    }
    let t = statistic.DefaultManager
    var first: Bool = true
    while (true) {
        if (req.IsCancelled()) {
            break
        }
        sleep(Duration.second)
        var inuse = t.Memory()
        // make chat.js begin with zero
        // this is shit var,but we need output 0 for first time
        if (first) {
            inuse = 0
            first = false
        }
        let data = json.Marshal(MemoryUsage(inuse, 0))
        let err = if (wsConn.isNone()) {
            w.WriteString(data)
            w.Flush()
            None<Exception>
        } else {
            wsW.getOrThrow().Text(data.toArray())
        }
        if (err.isSome()) {
            break
        }
    }
    if (wsConn.isSome()) {
        wsStop.store(true) // 先置停止标记再关：阻塞读不被 Close 唤醒，读腿靠标记在 250ms 内退出
        wsConn.getOrThrow().Close()
    }
}

func getLogs(w: ResponseWriter, req: Request): Unit {
    var levelText = req.Query().Get("level")
    if (levelText == "") {
        levelText = "info"
    }
    let formatText = req.Query().Get("format")
    var isStructured: Bool = false
    if (formatText == "structured") {
        isStructured = true
    }
    let level = try {
        log.ParseLogLevel(levelText)
    } catch (e: Exception) {
        w.WriteHeader(400)
        renderJSON(w, req, ErrBadRequest)
        return
    }
    var wsConn: Option<net.Conn> = None
    var wsW: Option<WsWriter> = None
    var wsStop: AtomicBool = AtomicBool(false)
    if (req.Header.Get("Upgrade") == "websocket") {
        wsConn = wsUpgrade(req, w)
        if (wsConn.isNone()) {
            return
        }
        wsW = Some(WsWriter(wsConn.getOrThrow()))
        wsStop = wsWatchDisconnect(req, wsW.getOrThrow())
    }
    if (wsConn.isNone()) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(200)
        req.EnableDisconnectProbe()
    }
    let sub = log.Subscribe()
    // 断连时必须唤醒可能正阻塞在 sub.Take() 的腿——Take 无超时形，光在循环里查取消位醒不来。
    // WS 分支的取消源是 wsWatchDisconnect（非 WS 分支是断连探针），两支都置同一个取消位，故唤醒腿
    // 不再分支挂：收掉 #117 的 WS 侧残项（静默期断连不再滞留订阅者）。
    spawn {
        if (req.WaitCancelled()) {
            sub.Interrupt()
        }
    }
    let levelValue = log.LogLevelValue(level)
    // 收尾必须走 finally：非 WS 分支的 w.WriteString / w.Flush 在连接已断时 throw
    // WriteError（httpserver.cj:260-269），异常从循环中间逸出就会跳过顺序写在后面的
    // UnSubscribe——它是 observable.UnSubscribe 在全仓的唯一调用点，跳过一次就永久多一个
    // listener：之后 process() 每条日志都在 mutex 内对它 Emit，而它的 items 再无人 Take
    // ⇒ 只增不减。面板开过一次 /logs 并异常断开，#80 的 subs==0 零锁短路就永久失效。
    try {
        while (true) {
            let evOpt = sub.Take()
            if (evOpt.isNone()) {
                break
            }
            let logM = evOpt.getOrThrow()
            if (log.LogLevelValue(logM.LogLevel) < levelValue) {
                continue
            }
            let data = if (!isStructured) {
                json.Marshal(Log(logM.Type(), logM.Payload))
            } else {
                var newLevel = logM.Type()
                if (newLevel == "warning") {
                    newLevel = "warn"
                }
                json.Marshal(LogStructured(timeOnlyNow(), newLevel, logM.Payload))
            }
            let err = if (wsConn.isNone()) {
                w.WriteString(data)
                w.Flush()
                None<Exception>
            } else {
                wsW.getOrThrow().Text(data.toArray())
            }
            if (err.isSome()) {
                break
            }
        }
    } finally {
        log.UnSubscribe(sub)
        if (wsConn.isSome()) {
            wsStop.store(true)
            wsConn.getOrThrow().Close()
        }
    }
}

// timeOnlyNow：Go time.TimeOnly "15:04:05"。
func timeOnlyNow(): String {
    let now = DateTime.now()
    let h = zeroPad2(now.hour)
    let m = zeroPad2(now.minute)
    let s = zeroPad2(now.second)
    return "${h}:${m}:${s}"
}

func zeroPad2(v: Int64): String {
    if (v < 10) {
        return "0${v}"
    }
    return "${v}"
}

func version(w: ResponseWriter, req: Request): Unit {
    let m = HashMap<String, Any>()
    m.add("meta", constant.Meta)
    m.add("version", constant.Version)
    renderJSON(w, req, m)
}

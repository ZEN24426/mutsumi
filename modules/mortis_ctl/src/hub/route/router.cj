package mortis_ctl.hub.route

// chi 风格路由器（上游用 metacubex/chi；按 route 消费面子集实现）。
// 覆盖：
//   - 静态段 / ":name" 参数段 / 末段 "*" 通配
//   - Mount（子路由器挂载前缀）与 Use（中间件链）
//   - 方法分派（GET/POST/PUT/PATCH/DELETE/HEAD）；未注册方法 → 405 语义由
//     上游 chi 决定：无匹配时走 NotFound（404）。此处对齐：路径命中但方法
//     未注册时返回 405（chi 默认 MethodNotAllowed）。
// 差异：
//   - chi 的 Group/Route 嵌套中间件作用域以"中间件在注册时捕获"实现
//    （Cangjie 无 http.Handler 包装链的运行时 context 传递）。

import std.collection.ArrayList
import std.collection.HashMap

// RouteEntry：单条路由。
class RouteEntry {
    let method: String
    let pattern: String
    let segments: Array<String>
    let handler: Handler
    let middlewares: Array<Middleware>

    init(method: String, pattern: String, handler: Handler, middlewares: Array<Middleware>) {
        this.method = method
        this.pattern = pattern
        this.handler = handler
        this.middlewares = middlewares
        var segs = ArrayList<String>()
        for (s in splitPath(pattern)) {
            // {x} 花括号参数归一化为 :x（matchSegments 统一冒号语法）
            if (s.size >= 3 && s.startsWith("{") && s.endsWith("}")) {
                segs.add(":${s[1..(s.size - 1)]}")
            } else {
                segs.add(s)
            }
        }
        this.segments = segs.toArray()
    }
}

// MountEntry：子路由器挂载。
class MountEntry {
    let prefix: String // 无尾斜杠（"/" 挂根为 ""）
    let sub: Router
    let middlewares: Array<Middleware>

    init(prefix: String, sub: Router, middlewares: Array<Middleware>) {
        this.prefix = prefix
        this.sub = sub
        this.middlewares = middlewares
    }
}

public func splitPath(p: String): Array<String> {
    let out = ArrayList<String>()
    var s = p
    if (s.startsWith("/")) {
        s = s[1..s.size]
    }
    if (s == "") {
        return Array<String>(0, repeat: "")
    }
    for (seg in s.split("/")) {
        out.add(seg)
    }
    return out.toArray()
}

public class Router {
    private let routes: ArrayList<RouteEntry> = ArrayList<RouteEntry>()
    private let mounts: ArrayList<MountEntry> = ArrayList<MountEntry>()
    private let middlewares: ArrayList<Middleware> = ArrayList<Middleware>()
    private let notFound: Option<Handler>

    public init(notFound!: Option<Handler> = None) {
        this.notFound = notFound
    }

    // Use 追加中间件（此后注册的路由生效）。
    public func Use(m: Middleware): Unit {
        middlewares.add(m)
    }

    public func Get(pattern: String, h: Handler): Unit {
        add("GET", pattern, h)
    }

    public func Post(pattern: String, h: Handler): Unit {
        add("POST", pattern, h)
    }

    public func Put(pattern: String, h: Handler): Unit {
        add("PUT", pattern, h)
    }

    public func Patch(pattern: String, h: Handler): Unit {
        add("PATCH", pattern, h)
    }

    public func Delete(pattern: String, h: Handler): Unit {
        add("DELETE", pattern, h)
    }

    // Head 注册 HEAD（无显式注册时按 GET 处理器响应，不写 body）。
    public func Head(pattern: String, h: Handler): Unit {
        add("HEAD", pattern, h)
    }

    private func add(method: String, pattern: String, h: Handler): Unit {
        let mws = middlewares.toArray()
        routes.add(RouteEntry(method, pattern, h, mws))
    }

    // Mount 挂载子路由器（前缀匹配，剩余路径交给子路由）。
    public func Mount(prefix: String, sub: Router): Unit {
        var p = prefix
        if (p != "/" && p.endsWith("/")) {
            p = p[0..(p.size - 1)]
        }
        if (p == "/") {
            p = ""
        }
        mounts.add(MountEntry(p, sub, middlewares.toArray()))
    }

    // ServeHTTP：路由分派入口。
    public func ServeHTTP(req: Request, w: ResponseWriter): Unit {
        dispatch(req, w, Array<Middleware>(0, repeat: { h: Handler => h }))
    }

    // dispatch：带已注入父级中间件的分派。
    func dispatch(req: Request, w: ResponseWriter, parentMws: Array<Middleware>): Unit {
        // 本级全部中间件 = 注册时捕获（等价 chi Group 语义）
        var allMws = Array<Middleware>(parentMws.size + middlewares.size, repeat: { h: Handler => h })
        var idx: Int64 = 0
        for (m in parentMws) {
            allMws[idx] = m
            idx += 1
        }
        for (m in middlewares) {
            allMws[idx] = m
            idx += 1
        }

        let pathSegs = splitPath(req.Path)
        let isRoot = pathSegs.size == 1 && pathSegs[0] == ""

        // 路由表匹配
        var pathMatched: Bool = false
        for (route in routes) {
            match (matchRoute(route, pathSegs, req)) {
                case Some(h) =>
                    let final = applyMiddlewares(h, allMws)
                    final(w, req)
                    return
                case None =>
                    ()
            }
            // 记录路径命中（任意方法）用于 405
            if (routeMatchesPath(route, pathSegs)) {
                pathMatched = true
            }
        }

        // 子路由挂载匹配（最长前缀优先，避免 Mount("/", group) 吞掉后挂载前缀）
        var bestMount: Option<MountEntry> = None
        var bestSubPath: String = ""
        var bestPrefixLen: Int64 = -1
        for (mount in mounts) {
            let (matched, subPath) = mountPrefixMatch(mount.prefix, req.Path, pathSegs)
            if (!matched) {
                continue
            }
            let pl: Int64 = if (mount.prefix == "") {
                0
            } else {
                mount.prefix.size
            }
            if (pl > bestPrefixLen) {
                bestMount = Some(mount)
                bestSubPath = subPath
                bestPrefixLen = pl
            }
        }
        if (bestMount.isSome()) {
            let mount = bestMount.getOrThrow()
            // 子路由分派（父级中间件经 parentMws 透传，不重复合并）
            let subReq = req
            let savedPath = req.Path
            subReq.Path = bestSubPath
            mount.sub.dispatch(subReq, w, allMws)
            subReq.Path = savedPath
            return
        }

        // 未匹配：405/404 同样经中间件包装（chi 语义：中间件覆盖 NotFound/
        // MethodNotAllowed，CORS preflight 拦截即在此发生）
        if (pathMatched) {
            let final = applyMiddlewares({ w2: ResponseWriter, r2: Request =>
                w2.WriteHeader(405)
                w2.Header().Set("Content-Type", "application/json")
                w2.WriteString("{\"message\":\"Method Not Allowed\"}")
            }, allMws)
            final(w, req)
            return
        }
        match (notFound) {
            case Some(h) =>
                let final = applyMiddlewares(h, allMws)
                final(w, req)
            case None =>
                w.WriteHeader(404)
                w.Header().Set("Content-Type", "application/json")
                w.WriteString("{\"message\":\"404 page not found\"}")
        }
    }

    private func applyMiddlewares(h: Handler, mws: Array<Middleware>): Handler {
        var final = h
        var i: Int64 = mws.size - 1
        while (i >= 0) {
            final = mws[i](final)
            i -= 1
        }
        return final
    }
}

// matchRoute：方法+路径匹配，成功返回包装后的 handler（参数已写入 req.URLParams）。
func matchRoute(route: RouteEntry, pathSegs: Array<String>, req: Request): Option<Handler> {
    if (route.method != req.Method && !(route.method == "GET" && req.Method == "HEAD")) {
        return None
    }
    let params = matchSegments(route.segments, pathSegs)
    if (params.isNone()) {
        return None
    }
    let p = params.getOrThrow()
    for (k in p.keys()) {
        req.URLParams.add(k, p.get(k).getOrThrow())
    }
    return Some(route.handler)
}

// routeMatchesPath：仅路径命中（任意方法），用于 405 判定。
func routeMatchesPath(route: RouteEntry, pathSegs: Array<String>): Bool {
    return matchSegments(route.segments, pathSegs).isSome()
}

// matchSegments：段模式匹配；":x" 捕获参数；末段 "*" 捕获剩余（存 "*remainder"）。
func matchSegments(pattern: Array<String>, path: Array<String>): Option<HashMap<String, String>> {
    let params = HashMap<String, String>()
    var i: Int64 = 0
    while (i < pattern.size) {
        let seg = pattern[i]
        if (seg == "*") {
            // 末段通配：剩余全部匹配（含空）
            if (i != pattern.size - 1) {
                return None
            }
            let rest = ArrayList<String>()
            var j: Int64 = i
            while (j < path.size) {
                rest.add(path[j])
                j += 1
            }
            params.add("*remainder", joinPathSegs(rest.toArray()))
            return Some(params)
        }
        if (i >= path.size) {
            return None
        }
        if (seg.startsWith(":")) {
            params.add(seg[1..seg.size], path[i])
        } else if (seg != path[i]) {
            return None
        }
        i += 1
    }
    if (path.size != pattern.size) {
        return None
    }
    return Some(params)
}

// joinPathSegs：段重组路径。
func joinPathSegs(segs: Array<String>): String {
    if (segs.size == 0) {
        return "/"
    }
    let sb = StringBuilder()
    for (s in segs) {
        sb.append("/")
        sb.append(s)
    }
    return sb.toString()
}

// mountPrefixMatch：挂载前缀匹配；返回 (是否命中, 子路径)。
func mountPrefixMatch(prefix: String, fullPath: String, pathSegs: Array<String>): (Bool, String) {
    if (prefix == "") {
        return (true, fullPath)
    }
    let prefixSegs = splitPath(prefix)
    if (prefixSegs.size > pathSegs.size) {
        return (false, "")
    }
    var i: Int64 = 0
    while (i < prefixSegs.size) {
        if (pathSegs[i] != prefixSegs[i]) {
            return (false, "")
        }
        i += 1
    }
    // 子路径 = 剩余段重组（至少 "/"）
    let rest = ArrayList<String>()
    while (i < pathSegs.size) {
        rest.add(pathSegs[i])
        i += 1
    }
    return (true, joinPathSegs(rest.toArray()))
}

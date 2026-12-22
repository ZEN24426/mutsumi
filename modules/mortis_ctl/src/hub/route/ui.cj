package mortis_ctl.hub.route

// /ui 静态文件服务（对照上游 http.FileServer(http.Dir(uiPath)) + StripPrefix(/ui)）。
// 差异：仅 GET/HEAD；Last-Modified/If-Modified-Since 与目录列表 [-]；
//   路径穿越（..）拒绝；目录自动 index.html；未知扩展 application/octet-stream。

import std.collection.ArrayList
import std.fs

import mutsumi_contract.constant

func uiMimeType(path: String): String {
    let lower = path.toAsciiLower()
    if (lower.endsWith(".html") || lower.endsWith(".htm")) {
        return "text/html; charset=utf-8"
    }
    if (lower.endsWith(".js") || lower.endsWith(".mjs")) {
        return "text/javascript; charset=utf-8"
    }
    if (lower.endsWith(".css")) {
        return "text/css; charset=utf-8"
    }
    if (lower.endsWith(".json") || lower.endsWith(".map")) {
        return "application/json"
    }
    if (lower.endsWith(".svg")) {
        return "image/svg+xml"
    }
    if (lower.endsWith(".png")) {
        return "image/png"
    }
    if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) {
        return "image/jpeg"
    }
    if (lower.endsWith(".gif")) {
        return "image/gif"
    }
    if (lower.endsWith(".ico")) {
        return "image/x-icon"
    }
    if (lower.endsWith(".webp")) {
        return "image/webp"
    }
    if (lower.endsWith(".woff")) {
        return "font/woff"
    }
    if (lower.endsWith(".woff2")) {
        return "font/woff2"
    }
    if (lower.endsWith(".ttf")) {
        return "font/ttf"
    }
    if (lower.endsWith(".otf")) {
        return "font/otf"
    }
    if (lower.endsWith(".txt")) {
        return "text/plain; charset=utf-8"
    }
    if (lower.endsWith(".wasm")) {
        return "application/wasm"
    }
    return "application/octet-stream"
}

// uiSafeRel：URL 剩余段 → 安全相对路径；含 ".." 返回 None。
func uiSafeRel(remainder: String): Option<String> {
    let parts = ArrayList<String>()
    for (seg in remainder.split("/")) {
        if (seg == "" || seg == ".") {
            continue
        }
        if (seg == ".." || seg.contains("\\")) {
            return None
        }
        parts.add(seg)
    }
    return Some(String.join(parts.toArray(), delimiter: "/"))
}

func uiWrite(w: ResponseWriter, code: Int64, mime: String, body: Array<Byte>,
    isHead: Bool): Unit {
    let h = w.Header()
    h.Set("Content-Type", mime)
    h.Set("Content-Length", body.size.toString())
    w.WriteHeader(code)
    if (!isHead && body.size > 0) {
        w.Write(body)
    }
}

// uiHandler：GET/HEAD 静态文件（index.html / 404 / 405）。
func uiHandler(w: ResponseWriter, req: Request): Unit {
    if (req.Method != "GET" && req.Method != "HEAD") {
        w.Header().Set("Allow", "GET, HEAD")
        w.WriteHeader(405)
        return
    }
    let isHead = req.Method == "HEAD"
    if (uiPath == "") {
        uiWrite(w, 404, "text/plain; charset=utf-8", "404 page not found\n".toArray(), isHead)
        return
    }
    let relOpt = uiSafeRel(req.URLParam("*remainder"))
    if (relOpt.isNone()) {
        uiWrite(w, 404, "text/plain; charset=utf-8", "404 page not found\n".toArray(), isHead)
        return
    }
    var rel = relOpt.getOrThrow()
    if (rel == "") {
        rel = "index.html"
    }
    let root = constant.Path.Resolve(uiPath)
    var full = "${root}/${rel}"
    var data: Array<Byte> = Array<Byte>(0, repeat: 0)
    var ok = false
    try {
        data = fs.File.readFrom(full)
        ok = true
    } catch (_: Exception) {
        // 目录：尝试 index.html
        try {
            full = "${root}/${rel}/index.html"
            data = fs.File.readFrom(full)
            ok = true
        } catch (_: Exception) {
            ok = false
        }
    }
    if (!ok) {
        uiWrite(w, 404, "text/plain; charset=utf-8", "404 page not found\n".toArray(), isHead)
        return
    }
    uiWrite(w, 200, uiMimeType(full), data, isHead)
}

// uiRedirect：/ui → /ui/（FileServer 语义 301）。
func uiRedirect(w: ResponseWriter, req: Request): Unit {
    let _ = req
    if (uiPath == "") {
        w.WriteHeader(404)
        return
    }
    w.Header().Set("Location", "/ui/")
    w.WriteHeader(301)
}

// uiHandlerTest：verify 工程直接调用（Cangjie 无测试可见性修饰）。
public func uiHandlerTest(w: ResponseWriter, req: Request): Unit {
    uiHandler(w, req)
}

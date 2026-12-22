package mortis_ctl.hub.route

// 对齐 mihomo hub/route/restart.go（67 行）。
// 差异（[-]）：restart [-]——Cangjie 运行时无 syscall.Exec（std.posix 无 exec、
// std.process 无 exec 替换、std.fs 无 readlink 无法取 /proc/self/exe），
// 端点返回 500 解释性错误（上游返回 200 后 exec 重启）。

import std.collection.HashMap

import mutsumi_log.log

func restartRouter(): Router {
    let r = Router()
    r.Post("/", restart)
    return r
}

func restart(w: ResponseWriter, r: Request): Unit {
    log.Errorln("restart is not supported in this port [-]")
    w.WriteHeader(500)
    let m = HashMap<String, Any>()
    m.add("message", "restart is not supported in this port (no exec/re-exec capability)")
    renderJSON(w, r, m)
}

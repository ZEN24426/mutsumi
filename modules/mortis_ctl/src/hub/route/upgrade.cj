package mortis_ctl.hub.route

// 对齐 mihomo hub/route/upgrade.go（68 行）。
// 差异（[-]）：upgrade 全系 [-]——无 HTTP GET 下载客户端与 TLS 栈
// （DefaultCoreUpdater/DefaultUiUpdater 下载路径不可用），
// core/ui/geo 三个端点均返回 500 解释性错误。

import std.collection.HashMap

import mutsumi_log.log

func upgradeRouter(): Router {
    let r = Router()
    r.Post("/ui", updateUI)
    if (!embedMode) { // disallow upgrade core/geo in embed mode
        r.Post("/", upgradeCore)
        r.Post("/geo", updateGeoDatabases)
    }
    return r
}

func upgradeCore(w: ResponseWriter, r: Request): Unit {
    log.Infoln("start update")
    log.Errorln("upgrade core is not supported in this port [-]")
    w.WriteHeader(500)
    let m = HashMap<String, Any>()
    m.add("message", "upgrade core is not supported in this port (no download client)")
    renderJSON(w, r, m)
}

func updateUI(w: ResponseWriter, r: Request): Unit {
    log.Errorln("upgrade ui is not supported in this port [-]")
    w.WriteHeader(500)
    let m = HashMap<String, Any>()
    m.add("message", "upgrade ui is not supported in this port (no download client)")
    renderJSON(w, r, m)
}

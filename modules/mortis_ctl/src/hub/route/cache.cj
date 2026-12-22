package mortis_ctl.hub.route

// 对齐 mihomo hub/route/cache.go（31 行）。
// 覆盖：POST /cache/fakeip/flush、POST /cache/dns/flush。

import mutsumi_core.component.resolver

func cacheRouter(): Router {
    let r = Router()
    r.Post("/fakeip/flush", flushFakeIPPool)
    r.Post("/dns/flush", flushDnsCache)
    return r
}

func flushFakeIPPool(w: ResponseWriter, r: Request): Unit {
    let err = resolver.FlushFakeIP()
    if (err.isSome()) {
        w.WriteHeader(400)
        renderJSON(w, r, newError(err.getOrThrow().message))
        return
    }
    renderNoContent(w, r)
}

func flushDnsCache(w: ResponseWriter, r: Request): Unit {
    resolver.ClearCache()
    renderNoContent(w, r)
}

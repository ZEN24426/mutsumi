package mortis_ctl.hub.route

// 对齐 mihomo hub/route/storage.go（59 行）。
// 覆盖：GET/PUT/DELETE /storage/{key}。
// 前置校验对齐上游：json.Valid（Parse 探测）+ 1MB 上限 413。

import mutsumi_schema.common.json
import mutsumi_core.component.profile.cachefile

func storageRouter(): Router {
    let r = Router()
    r.Get("/{key}", getStorage)
    r.Put("/{key}", setStorage)
    r.Delete("/{key}", deleteStorage)
    return r
}

func getStorage(w: ResponseWriter, r: Request): Unit {
    let key = getEscapeParam(r, "key")
    let data = cachefile.Cache().GetStorage(key)
    w.Header().Set("Content-Type", "application/json")
    if (data.size == 0) {
        w.Write("null".toArray())
        return
    }
    w.Write(data)
}

func setStorage(w: ResponseWriter, r: Request): Unit {
    let key = getEscapeParam(r, "key")
    let data = r.Body
    // json.Valid 等价：完整解析探测
    let valid = try {
        let _ = json.Parse(String.fromUtf8(data))
        true
    } catch (e: Exception) {
        false
    }
    if (!valid) {
        w.WriteHeader(400)
        renderJSON(w, r, ErrBadRequest)
        return
    }
    if (data.size > 1024 * 1024) {
        w.WriteHeader(413)
        renderJSON(w, r, newError("payload exceeds 1MB limit"))
        return
    }
    cachefile.Cache().SetStorage(key, data)
    renderNoContent(w, r)
}

func deleteStorage(w: ResponseWriter, r: Request): Unit {
    let key = getEscapeParam(r, "key")
    cachefile.Cache().DeleteStorage(key)
    renderNoContent(w, r)
}

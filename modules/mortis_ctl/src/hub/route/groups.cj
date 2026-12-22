package mortis_ctl.hub.route

// 对齐 mihomo hub/route/groups.go（94 行）。
// 覆盖：GET /group、GET /group/{name}、GET /group/{name}/delay。
// 差异：chi 中间件内联（同 proxies.cj）。

import std.collection.ArrayList
import std.convert.*/* tryParse 等扩展 */
import std.collection.HashMap

import mutsumi_outbound.adapter.outboundgroup
import mutsumi_base.common.context
import mutsumi_schema.common.json
import mutsumi_base.common.utils
import mutsumi_core.component.profile.cachefile
import mutsumi_contract.constant
import mutsumi_core.tunnel

func groupRouter(): Router {
    let r = Router()
    r.Get("/", getGroups)

    r.Get("/{name}", getGroup)
    r.Get("/{name}/delay", getGroupDelay)
    return r
}

func getGroups(w: ResponseWriter, r: Request): Unit {
    let gs = ArrayList<json.RawJson>()
    let proxies = tunnel.Proxies()
    for (name in proxies.keys()) {
        let p = proxies.get(name).getOrThrow()
        if (p.Adapter() is outboundgroup.ProxyGroup) {
            gs.add(json.RawJson(String.fromUtf8(p.MarshalJSON())))
        }
    }
    let m = HashMap<String, Any>()
    m.add("proxies", gs)
    renderJSON(w, r, m)
}

func getGroup(w: ResponseWriter, r: Request): Unit {
    let proxyOpt = findProxy(r, w)
    if (proxyOpt.isNone()) {
        return
    }
    let proxy = proxyOpt.getOrThrow()
    if (proxy.Adapter() is outboundgroup.ProxyGroup) {
        renderJSON(w, r, json.RawJson(String.fromUtf8(proxy.MarshalJSON())))
        return
    }
    w.WriteHeader(404)
    renderJSON(w, r, ErrNotFound)
}

func getGroupDelay(w: ResponseWriter, r: Request): Unit {
    let proxyOpt = findProxy(r, w)
    if (proxyOpt.isNone()) {
        return
    }
    let proxy = proxyOpt.getOrThrow()
    let adapter = proxy.Adapter()
    if (!(adapter is outboundgroup.ProxyGroup)) {
        w.WriteHeader(404)
        renderJSON(w, r, ErrNotFound)
        return
    }
    let group = (adapter as outboundgroup.ProxyGroup).getOrThrow()

    if (adapter is outboundgroup.SelectAble && proxy.Type() != constant.AdapterType.Selector) {
        let selectAble = (adapter as outboundgroup.SelectAble).getOrThrow()
        selectAble.ForceSet("")
        cachefile.Cache().SetSelected(proxy.Name(), "")
    }

    let query = r.Query()
    let url = query.Get("url")
    let timeoutMs = match (Int64.tryParse(query.Get("timeout"))) {
        case Some(v) =>
            v
        case None =>
            w.WriteHeader(400)
            renderJSON(w, r, ErrBadRequest)
            return
    }

    let expectedStatus = try {
        utils.NewUInt16Ranges(query.Get("expected"))
    } catch (e: Exception) {
        w.WriteHeader(400)
        renderJSON(w, r, ErrBadRequest)
        return
    }

    let (ctx, cancel) = context.WithTimeout(context.Background(), Duration.millisecond * timeoutMs)
    var dm: HashMap<String, UInt16> = HashMap<String, UInt16>()
    var testErr: Option<Exception> = None
    try {
        let (result, err) = group.URLTest(ctx, url, expectedStatus)
        dm = result
        testErr = err
    } catch (e: Exception) {
        testErr = Some(e)
    } finally {
        cancel()
    }

    if (testErr.isSome()) {
        w.WriteHeader(504)
        renderJSON(w, r, newError(testErr.getOrThrow().message))
        return
    }

    renderJSON(w, r, dm)
}

package mortis_ctl.hub.route

// 对齐 mihomo hub/route/provider.go（162 行）。
// 覆盖：GET/PUT/healthcheck /providers/proxies、嵌套 /providers/proxies/{p}/{name}
// 与 {name}/healthcheck；GET/PUT /providers/rules/{name}。
// 差异：
//   1. chi 中间件内联（同 proxies.cj）；
//   2. Provider JSON 经具体类 MarshalJSON 分派（接口未声明 MarshalJSON，
//      兜底以接口面手工构建——verify mock 走兜底路径）；
//   3. updateProvider 无错误映射（移植版 Provider.Update(): Unit）。

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_outbound.adapter.provider as app
import mutsumi_schema.common.json
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_core.rules.provider as rp
import mutsumi_core.tunnel

func proxyProviderRouter(): Router {
    let r = Router()
    r.Get("/", getProviders)

    r.Get("/{providerName}", getProvider)
    r.Put("/{providerName}", updateProvider)
    r.Get("/{providerName}/healthcheck", healthCheckProvider)
    r.Get("/{providerName}/{name}", getProviderProxy)
    r.Get("/{providerName}/{name}/healthcheck", getProviderProxyDelay)
    return r
}

// proxyProviderMarshalJSON：具体类 MarshalJSON 分派 + 接口面兜底。
func proxyProviderMarshalJSON(pd: P.ProxyProvider): Array<Byte> {
    if (pd is app.ProxySetProvider) {
        return (pd as app.ProxySetProvider).getOrThrow().MarshalJSON()
    }
    if (pd is app.InlineProvider) {
        return (pd as app.InlineProvider).getOrThrow().MarshalJSON()
    }
    if (pd is app.CompatibleProvider) {
        return (pd as app.CompatibleProvider).getOrThrow().MarshalJSON()
    }
    // 兜底：接口面手工构建（name/type/vehicleType/proxies/testUrl）
    let m = HashMap<String, Any>()
    m.add("name", pd.Name())
    m.add("type", pd.Type().toString())
    m.add("vehicleType", pd.VehicleType().toString())
    let arr = ArrayList<Any>()
    for (p in pd.Proxies()) {
        arr.add(json.RawJson(String.fromUtf8(p.MarshalJSON())))
    }
    m.add("proxies", arr)
    m.add("testUrl", pd.HealthCheckURL())
    return json.Marshal(m).toArray()
}

// ruleProviderMarshalJSON：具体类 MarshalJSON 分派 + 接口面兜底。
func ruleProviderMarshalJSON(pd: P.RuleProvider): Array<Byte> {
    if (pd is rp.RuleSetProvider) {
        return (pd as rp.RuleSetProvider).getOrThrow().MarshalJSON()
    }
    if (pd is rp.InlineProvider) {
        return (pd as rp.InlineProvider).getOrThrow().MarshalJSON()
    }
    // 兜底：接口面手工构建
    let m = HashMap<String, Any>()
    m.add("behavior", pd.Behavior().toString())
    m.add("name", pd.Name())
    m.add("ruleCount", pd.Count())
    m.add("type", pd.Type().toString())
    m.add("vehicleType", pd.VehicleType().toString())
    return json.Marshal(m).toArray()
}

// findProvider：按 providerName 查代理 Provider；未找到渲染 404 返回 None。
func findProvider(r: Request, w: ResponseWriter): Option<P.ProxyProvider> {
    let name = getEscapeParam(r, "providerName")
    let providers = tunnel.Providers()
    let provider = providers.get(name)
    if (provider.isNone()) {
        w.WriteHeader(404)
        renderJSON(w, r, ErrNotFound)
        return None
    }
    return Some(provider.getOrThrow())
}

// findProviderProxy：在 Provider 内按 name 查代理；未找到渲染 404 返回 None。
func findProviderProxy(pd: P.ProxyProvider, r: Request, w: ResponseWriter): Option<constant.Proxy> {
    let name = getEscapeParam(r, "name")
    for (p in pd.Proxies()) {
        if (p.Name() == name) {
            return Some(p)
        }
    }
    w.WriteHeader(404)
    renderJSON(w, r, ErrNotFound)
    return None
}

func getProviders(w: ResponseWriter, r: Request): Unit {
    let providers = tunnel.Providers()
    let m = HashMap<String, json.RawJson>()
    for (name in providers.keys()) {
        m.add(name, json.RawJson(String.fromUtf8(proxyProviderMarshalJSON(providers.get(name).getOrThrow()))))
    }
    let out = HashMap<String, Any>()
    out.add("providers", m)
    renderJSON(w, r, out)
}

func getProvider(w: ResponseWriter, r: Request): Unit {
    let providerOpt = findProvider(r, w)
    if (providerOpt.isNone()) {
        return
    }
    renderJSON(w, r, json.RawJson(
        String.fromUtf8(proxyProviderMarshalJSON(providerOpt.getOrThrow()))))
}

func updateProvider(w: ResponseWriter, r: Request): Unit {
    let providerOpt = findProvider(r, w)
    if (providerOpt.isNone()) {
        return
    }
    providerOpt.getOrThrow().Update()
    renderNoContent(w, r)
}

func healthCheckProvider(w: ResponseWriter, r: Request): Unit {
    let providerOpt = findProvider(r, w)
    if (providerOpt.isNone()) {
        return
    }
    providerOpt.getOrThrow().HealthCheck()
    renderNoContent(w, r)
}

func getProviderProxy(w: ResponseWriter, r: Request): Unit {
    let providerOpt = findProvider(r, w)
    if (providerOpt.isNone()) {
        return
    }
    let proxyOpt = findProviderProxy(providerOpt.getOrThrow(), r, w)
    if (proxyOpt.isNone()) {
        return
    }
    renderProxyJSON(proxyOpt.getOrThrow(), w, r)
}

func getProviderProxyDelay(w: ResponseWriter, r: Request): Unit {
    let providerOpt = findProvider(r, w)
    if (providerOpt.isNone()) {
        return
    }
    let proxyOpt = findProviderProxy(providerOpt.getOrThrow(), r, w)
    if (proxyOpt.isNone()) {
        return
    }
    renderProxyDelay(proxyOpt.getOrThrow(), w, r)
}

// ===== Rule Provider =====

func ruleProviderRouter(): Router {
    let r = Router()
    r.Get("/", getRuleProviders)
    r.Get("/{name}", getRuleProvider)
    r.Put("/{name}", updateRuleProvider)
    return r
}

// findRuleProvider：按 name 查规则 Provider；未找到渲染 404 返回 None。
func findRuleProvider(r: Request, w: ResponseWriter): Option<P.RuleProvider> {
    let name = getEscapeParam(r, "name")
    let providers = tunnel.RuleProviders()
    let provider = providers.get(name)
    if (provider.isNone()) {
        w.WriteHeader(404)
        renderJSON(w, r, ErrNotFound)
        return None
    }
    return Some(provider.getOrThrow())
}

func getRuleProviders(w: ResponseWriter, r: Request): Unit {
    let ruleProviders = tunnel.RuleProviders()
    let m = HashMap<String, json.RawJson>()
    for (name in ruleProviders.keys()) {
        m.add(name, json.RawJson(
            String.fromUtf8(ruleProviderMarshalJSON(ruleProviders.get(name).getOrThrow()))))
    }
    let out = HashMap<String, Any>()
    out.add("providers", m)
    renderJSON(w, r, out)
}

func getRuleProvider(w: ResponseWriter, r: Request): Unit {
    let providerOpt = findRuleProvider(r, w)
    if (providerOpt.isNone()) {
        return
    }
    renderJSON(w, r, json.RawJson(
        String.fromUtf8(ruleProviderMarshalJSON(providerOpt.getOrThrow()))))
}

func updateRuleProvider(w: ResponseWriter, r: Request): Unit {
    let providerOpt = findRuleProvider(r, w)
    if (providerOpt.isNone()) {
        return
    }
    providerOpt.getOrThrow().Update()
    renderNoContent(w, r)
}

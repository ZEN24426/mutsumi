package mortis_ctl.hub.route

// 对齐 mihomo hub/route/rules.go（99 行）。
// 覆盖：GET /rules、PATCH /rules/disable。
// 差异：Rule/RuleExtra 手工构建 JSON（HitAt/MissAt 为 unix 毫秒 Int64，
// 需转 RFC3339；0 → "0001-01-01T00:00:00Z"）。

import std.collection.ArrayList
import std.convert.*/* tryParse 等扩展 */
import std.collection.HashMap
import std.time.DateTime

import mutsumi_contract.constant
import mutsumi_log.log
import mutsumi_core.tunnel

func ruleRouter(): Router {
    let r = Router()
    r.Get("/", getRules)
    if (!embedMode) { // disallow update/patch rules in embed mode
        r.Patch("/disable", disableRules)
    }
    return r
}

// unixMilliToRFC3339：unix 毫秒 → RFC3339 字符串（0 → Go 零时刻）。
func unixMilliToRFC3339(ms: Int64): String {
    if (ms == 0) {
        return "0001-01-01T00:00:00Z"
    }
    return log.FormatLogTimestamp(DateTime.fromUnixTimeStamp(Duration.millisecond * ms))
}

func getRules(w: ResponseWriter, r: Request): Unit {
    let rawRules = tunnel.Rules()
    let rules = ArrayList<HashMap<String, Any>>()
    var index: Int64 = 0
    for (rule in rawRules) {
        let m = HashMap<String, Any>()
        m.add("index", index)
        m.add("type", rule.RuleType().toString())
        m.add("payload", rule.Payload())
        m.add("proxy", rule.Adapter())
        m.add("size", -1)
        var cur = rule
        if (cur is constant.RuleWrapper) {
            let ruleWrapper = (cur as constant.RuleWrapper).getOrThrow()
            let extra = HashMap<String, Any>()
            extra.add("disabled", ruleWrapper.IsDisabled())
            extra.add("hitCount", ruleWrapper.HitCount())
            extra.add("hitAt", unixMilliToRFC3339(ruleWrapper.HitAt()))
            extra.add("missCount", ruleWrapper.MissCount())
            extra.add("missAt", unixMilliToRFC3339(ruleWrapper.MissAt()))
            m.add("extra", extra)
            cur = ruleWrapper.Unwrap() // unwrap RuleWrapper
        }
        if (cur.RuleType() == constant.RuleType.GEOIP || cur.RuleType() == constant.RuleType.GEOSITE) {
            if (cur is constant.RuleGroup) {
                m.add("size", (cur as constant.RuleGroup).getOrThrow().GetRecodeSize())
            }
        }
        rules.add(m)
        index += 1
    }

    let out = HashMap<String, Any>()
    out.add("rules", rules)
    renderJSON(w, r, out)
}

// disableRules disable or enable rules by their indexes.
func disableRules(w: ResponseWriter, r: Request): Unit {
    // key: rule index, value: disabled
    let bodyOpt = decodeJSONBody(r)
    let payload: HashMap<String, Any> = match (bodyOpt) {
        case Some(v) =>
            if (v is HashMap<String, Any>) {
                (v as HashMap<String, Any>).getOrThrow()
            } else {
                w.WriteHeader(400)
                renderJSON(w, r, ErrBadRequest)
                return
            }
        case None =>
            // 空 body / 非法 JSON：对齐上游 DecodeJSON 失败语义（400）
            w.WriteHeader(400)
            renderJSON(w, r, ErrBadRequest)
            return
    }

    // 对齐上游 map[int]bool 解码：键必须为整数、值必须为布尔，否则 400
    for (key in payload.keys()) {
        if (Int64.tryParse(key).isNone()) {
            w.WriteHeader(400)
            renderJSON(w, r, ErrBadRequest)
            return
        }
        let value = payload.get(key)
        if (value.isNone() || !(value.getOrThrow() is Bool)) {
            w.WriteHeader(400)
            renderJSON(w, r, ErrBadRequest)
            return
        }
    }

    if (payload.size != 0) {
        let rules = tunnel.Rules()
        for (key in payload.keys()) {
            let indexOpt = Int64.tryParse(key)
            if (indexOpt.isNone()) {
                continue
            }
            let index = indexOpt.getOrThrow()
            if (index < 0 || index >= rules.size) {
                continue
            }
            let rule = rules[index]
            let disabledOpt = payload.get(key)
            if (disabledOpt.isNone()) {
                continue
            }
            let disabled = disabledOpt.getOrThrow()
            let rw = rule as constant.RuleWrapper
            let db = disabled as Bool
            if (rw.isSome() && db.isSome()) {
                rw.getOrThrow().SetDisabled(db.getOrThrow())
            }
        }
    }

    renderNoContent(w, r)
}

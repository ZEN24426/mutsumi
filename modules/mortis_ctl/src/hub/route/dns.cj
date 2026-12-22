package mortis_ctl.hub.route

// 对齐 mihomo hub/route/dns.go（82 行）与 doh.go（63 行）。
// 覆盖：GET /dns/query（JSON DNS 查询）、dohRouter（RFC8484 DoH 网关：
// GET ?dns= base64 / POST application/dns-message）。
// 差异：RR/Question 手工构建 JSON（无 @Tag；对齐 miekg/dns json tag 契约）。

import std.collection.ArrayList
import std.collection.HashMap

import mutsumi_base.common.base64
import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import mutsumi_core.component.resolver

func dnsRouter(): Router {
    let r = Router()
    r.Get("/query", queryDNS)
    return r
}

// rr2Json：RR → {name, type, TTL, data}（data 为 rr.String() 去头部前缀）。
func rr2Json(rr: dnsmsg.RR): HashMap<String, Any> {
    let header = rr.Header()
    let rrStr = rr.toString()
    let headerStr = header.toString()
    let data = if (rrStr.size >= headerStr.size) {
        rrStr[headerStr.size..rrStr.size]
    } else {
        rrStr
    }
    let m = HashMap<String, Any>()
    m.add("name", header.Name)
    m.add("type", header.Rrtype)
    m.add("TTL", header.Ttl)
    m.add("data", data)
    return m
}

// question2Json：Question → {name, type, class}（对齐 miekg/dns json tag）。
func question2Json(q: dnsmsg.Question): HashMap<String, Any> {
    let m = HashMap<String, Any>()
    m.add("name", q.Name)
    m.add("type", q.Qtype)
    m.add("class", q.Qclass)
    return m
}

func queryDNS(w: ResponseWriter, r: Request): Unit {
    if (resolver.DefaultResolver.isNone()) {
        w.WriteHeader(500)
        renderJSON(w, r, newError("DNS section is disabled"))
        return
    }

    let query = r.Query()
    let name = query.Get("name")
    var qTypeStr = query.Get("type")
    if (qTypeStr == "") {
        qTypeStr = "A"
    }

    let qTypeOpt = dnsmsg.StringToType.get(qTypeStr)
    if (qTypeOpt.isNone()) {
        w.WriteHeader(400)
        renderJSON(w, r, newError("invalid query type"))
        return
    }
    let qType = qTypeOpt.getOrThrow()

    let (ctx, cancel) = context.WithTimeout(
        context.Background(), Duration.millisecond * resolver.DefaultDNSTimeout)

    let msg = dnsmsg.Msg()
    msg.SetQuestion(dnsmsg.Fqdn(name), qType)
    var resp: Option<dnsmsg.Msg> = None
    var exErr: Option<Exception> = None
    try {
        let (result, err) = resolver.DefaultResolver.getOrThrow().ExchangeContext(ctx, msg)
        resp = result
        exErr = err
    } catch (e: Exception) {
        exErr = Some(e)
    } finally {
        cancel()
    }
    if (exErr.isSome() || resp.isNone()) {
        w.WriteHeader(500)
        if (exErr.isSome()) {
            renderJSON(w, r, newError(exErr.getOrThrow().message))
        } else {
            renderJSON(w, r, newError("DNS section is disabled"))
        }
        return
    }
    let rMsg = resp.getOrThrow()

    let responseData = HashMap<String, Any>()
    responseData.add("Status", rMsg.Rcode)
    let questions = ArrayList<HashMap<String, Any>>()
    for (q in rMsg.Question) {
        questions.add(question2Json(q))
    }
    responseData.add("Question", questions)
    responseData.add("TC", rMsg.Truncated)
    responseData.add("RD", rMsg.RecursionDesired)
    responseData.add("RA", rMsg.RecursionAvailable)
    responseData.add("AD", rMsg.AuthenticatedData)
    responseData.add("CD", rMsg.CheckingDisabled)

    if (rMsg.Answer.size > 0) {
        let arr = ArrayList<HashMap<String, Any>>()
        for (rr in rMsg.Answer) {
            arr.add(rr2Json(rr))
        }
        responseData.add("Answer", arr)
    }
    if (rMsg.Ns.size > 0) {
        let arr = ArrayList<HashMap<String, Any>>()
        for (rr in rMsg.Ns) {
            arr.add(rr2Json(rr))
        }
        responseData.add("Authority", arr)
    }
    if (rMsg.Extra.size > 0) {
        let arr = ArrayList<HashMap<String, Any>>()
        for (rr in rMsg.Extra) {
            arr.add(rr2Json(rr))
        }
        responseData.add("Additional", arr)
    }

    renderJSON(w, r, responseData)
}

// ===== DoH（RFC8484）=====

func dohRouter(): Router {
    let r = Router()
    r.Get("/", dohHandler)
    r.Post("/", dohHandler)
    return r
}

func dohHandler(w: ResponseWriter, r: Request): Unit {
    if (resolver.DefaultResolver.isNone()) {
        renderPlainText(w, r, "DNS section is disabled")
        return
    }

    var dnsData: Array<Byte> = Array<Byte>(0, repeat: 0)
    match (r.Method) {
        case "GET" =>
            let b64 = r.Query().Get("dns")
            dnsData = try {
                base64.RawURLEncoding.decode(b64)
            } catch (e: Exception) {
                w.WriteHeader(500)
                renderPlainText(w, r, e.message)
                return
            }
        case "POST" =>
            if (r.Header.Get("Content-Type") != "application/dns-message") {
                w.WriteHeader(500)
                renderPlainText(w, r, "invalid content-type")
                return
            }
            // according to rfc8484, the maximum size of the DNS message is 65535 bytes
            if (r.Body.size > 65535) {
                dnsData = r.Body[0..65535]
            } else {
                dnsData = r.Body
            }
        case _ =>
            w.WriteHeader(405)
            renderPlainText(w, r, "method not allowed")
            return
    }

    let (ctx, cancel) = context.WithTimeout(
        context.Background(), Duration.millisecond * resolver.DefaultDNSTimeout)
    var out: Array<Byte> = Array<Byte>(0, repeat: 0)
    var exErr: Option<Exception> = None
    try {
        let (result, err) = resolver.RelayDnsPacket(ctx, dnsData, dnsData)
        out = result
        exErr = err
    } catch (e: Exception) {
        exErr = Some(e)
    } finally {
        cancel()
    }
    if (exErr.isSome()) {
        w.WriteHeader(500)
        renderPlainText(w, r, exErr.getOrThrow().message)
        return
    }

    w.Header().Set("Content-Type", "application/dns-message")
    w.WriteHeader(200)
    w.Write(out)
}

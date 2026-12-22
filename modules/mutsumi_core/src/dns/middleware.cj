// DNS 处理中间件（对照 mihomo dns/middleware.go）
package mutsumi_core.dns

import mutsumi_base.common.dnsmsg
import mutsumi_base.common.lru
import mutsumi_base.common.netip
import mutsumi_core.component.fakeip
import mutsumi_core.component.resolver
import mutsumi_contract.constant
import mutsumi_contract.context.{DNSContext, DNSTypeHost, DNSTypeFakeIP, DNSTypeRaw}
import mutsumi_log.log
import std.collection.ArrayList
import std.time.DateTime

// Handler 处理器（对照 Go handler）
public type Handler = (DNSContext, dnsmsg.Msg) -> (Option<dnsmsg.Msg>, Option<Exception>)

// Middleware 中间件（对照 Go middleware）
public type Middleware = (Handler) -> Handler

// withHosts hosts 静态映射中间件
func withHosts(mapping: Option<lru.LruCache<netip.Addr, String>>): Middleware {
    return { next: Handler =>
        { ctx: DNSContext, r: dnsmsg.Msg =>
            let q = r.Question[0]

            if (!isIPRequest(q)) {
                return next(ctx, r)
            }

            let host = trimTrailingDots(q.Name)
            // handleCName：构造 CNAME RR 前插到 resp.Answer（Go 局部闭包展开）
            // （ArrayList 无 insert，重建列表前插）
            let handleCName = { resp: dnsmsg.Msg, domain: String =>
                let rr = dnsmsg.CNAME()
                rr.Hdr = dnsmsg.RR_Header(q.Name, dnsmsg.TypeCNAME, dnsmsg.ClassINET, 10)
                rr.Target = domain + "."
                let newAnswer = ArrayList<dnsmsg.RR>()
                newAnswer.add(rr)
                for (old in resp.Answer) {
                    newAnswer.add(old)
                }
                resp.Answer = newAnswer
            }
            let (recordOpt, ok) = resolver.DefaultHosts.Search(host, q.Qtype != dnsmsg.TypeA && q.Qtype != dnsmsg.TypeAAAA)
            if (!ok) {
                match (recordOpt) {
                    case Some(record) =>
                        if (record.IsDomain) {
                            // replace request domain
                            let newR = r.Copy()
                            var nq = newR.Question[0]
                            nq.Name = record.Domain + "."
                            newR.Question[0] = nq
                            let (respOpt, err) = next(ctx, newR)
                            if (err.isNone()) {
                                match (respOpt) {
                                    case Some(resp) =>
                                        resp.Id = r.Id
                                        resp.Question = r.Question
                                        handleCName(resp, record.Domain)
                                    case None =>
                                        ()
                                }
                            }
                            return (respOpt, err)
                        }
                    case None =>
                        ()
                }
                return next(ctx, r)
            }
            let record = recordOpt.getOrThrow()

            let msg = r.Copy()
            // handleIPs：按 qtype 生成 A/AAAA 并写 mapping（Go 局部闭包展开）
            let handleIPs = { =>
                for (ipAddr in record.IPs) {
                    if (ipAddr.Is4() && q.Qtype == dnsmsg.TypeA) {
                        let rr = dnsmsg.A()
                        rr.Hdr = dnsmsg.RR_Header(q.Name, dnsmsg.TypeA, dnsmsg.ClassINET, 10)
                        rr.A = ipAddr.AsSlice()
                        msg.Answer.add(rr)
                        match (mapping) {
                            case Some(m) =>
                                m.SetWithExpire(ipAddr, host, DateTime.fromUnixTimeStamp(Duration.millisecond * (nowMs() + 10000)))
                            case None =>
                                ()
                        }
                    } else if (ipAddr.Is6() && q.Qtype == dnsmsg.TypeAAAA) {
                        let rr = dnsmsg.AAAA()
                        rr.Hdr = dnsmsg.RR_Header(q.Name, dnsmsg.TypeAAAA, dnsmsg.ClassINET, 10)
                        rr.AAAA = ipAddr.AsSlice()
                        msg.Answer.add(rr)
                        match (mapping) {
                            case Some(m) =>
                                m.SetWithExpire(ipAddr, host, DateTime.fromUnixTimeStamp(Duration.millisecond * (nowMs() + 10000)))
                            case None =>
                                ()
                        }
                    }
                }
            }

            if (q.Qtype == dnsmsg.TypeA || q.Qtype == dnsmsg.TypeAAAA) {
                handleIPs()
            } else if (q.Qtype == dnsmsg.TypeCNAME) {
                handleCName(msg, record.Domain)
            } else {
                return next(ctx, r)
            }

            ctx.SetType(DNSTypeHost)
            msg.SetRcode(r, dnsmsg.RcodeSuccess)
            msg.Authoritative = true
            msg.RecursionAvailable = true
            return (Some(msg), None)
        }
    }
}

// withMapping 响应 IP → 域名映射中间件
func withMapping(mapping: lru.LruCache<netip.Addr, String>): Middleware {
    return { next: Handler =>
        { ctx: DNSContext, r: dnsmsg.Msg =>
            let q = r.Question[0]

            if (!isIPRequest(q)) {
                return next(ctx, r)
            }

            let (msgOpt, err) = next(ctx, r)
            if (err.isSome()) {
                return (None, err)
            }

            let host = trimTrailingDots(q.Name)

            match (msgOpt) {
                case Some(msg) =>
                    for (ans in msg.Answer) {
                        var ipOpt: Option<netip.Addr> = None
                        var ttl: UInt32 = 0
                        match (ans) {
                            case a: dnsmsg.A =>
                                ipOpt = netip.AddrFromSlice(a.A)
                                ttl = a.Hdr.Ttl
                            case aaaa: dnsmsg.AAAA =>
                                ipOpt = netip.AddrFromSlice(aaaa.AAAA)
                                ttl = aaaa.Hdr.Ttl
                            case _ =>
                                continue
                        }
                        match (ipOpt) {
                            case Some(ip0) =>
                                if (!ip0.IsGlobalUnicast()) {
                                    continue
                                }
                                let ip = ip0.Unmap()
                                if (ttl < 1) {
                                    ttl = 1
                                }
                                mapping.SetWithExpire(ip, host, DateTime.fromUnixTimeStamp(Duration.millisecond * (nowMs() + Int64(ttl) * 1000)))
                            case None =>
                                continue
                        }
                    }
                case None =>
                    ()
            }

            return (msgOpt, None)
        }
    }
}

// withFakeIP Fake-IP 应答中间件
func withFakeIP(
    skipper: Option<fakeip.Skipper>,
    fakePool: Option<fakeip.Pool>,
    fakePool6: Option<fakeip.Pool>,
    fakeIPTTL: Int64,
): Middleware {
    return { next: Handler =>
        { ctx: DNSContext, r: dnsmsg.Msg =>
            let q = r.Question[0]

            let host = trimTrailingDots(q.Name)
            var skipped = false
            match (skipper) {
                case Some(s) =>
                    skipped = s.ShouldSkipped(host)
                case None =>
                    ()
            }
            if (skipped) {
                return next(ctx, r)
            }

            var rr: Option<dnsmsg.RR> = None
            if (q.Qtype == dnsmsg.TypeA) {
                match (fakePool) {
                    case None =>
                        return (Some(handleMsgWithEmptyAnswer(r)), None)
                    case Some(pool) =>
                        let ip = pool.Lookup(host)
                        let a = dnsmsg.A()
                        a.Hdr = dnsmsg.RR_Header(q.Name, dnsmsg.TypeA, dnsmsg.ClassINET, dnsDefaultTTL)
                        a.A = ip.AsSlice()
                        rr = Some(a)
                }
            } else if (q.Qtype == dnsmsg.TypeAAAA) {
                match (fakePool6) {
                    case None =>
                        return (Some(handleMsgWithEmptyAnswer(r)), None)
                    case Some(pool6) =>
                        let ip = pool6.Lookup(host)
                        let aaaa = dnsmsg.AAAA()
                        aaaa.Hdr = dnsmsg.RR_Header(q.Name, dnsmsg.TypeAAAA, dnsmsg.ClassINET, dnsDefaultTTL)
                        aaaa.AAAA = ip.AsSlice()
                        rr = Some(aaaa)
                }
            } else if (q.Qtype == dnsmsg.TypeSVCB || q.Qtype == dnsmsg.TypeHTTPS) {
                return (Some(handleMsgWithEmptyAnswer(r)), None)
            } else {
                return next(ctx, r)
            }

            let msg = r.Copy()
            let answerList = ArrayList<dnsmsg.RR>()
            answerList.add(rr.getOrThrow())
            msg.Answer = answerList

            ctx.SetType(DNSTypeFakeIP)
            setMsgTTL(msg, UInt32(fakeIPTTL))
            msg.SetRcode(r, dnsmsg.RcodeSuccess)
            msg.Authoritative = true
            msg.RecursionAvailable = true

            return (Some(msg), None)
        }
    }
}

// withResolver 终端解析 handler
func withResolver(resolver: resolver.Resolver, ipv6: Bool): Handler {
    return { ctx: DNSContext, r: dnsmsg.Msg =>
        ctx.SetType(DNSTypeRaw)

        let q = r.Question[0]

        // return a empty AAAA msg when ipv6 disabled
        if (!ipv6 && q.Qtype == dnsmsg.TypeAAAA) {
            return (Some(handleMsgWithEmptyAnswer(r)), None)
        }

        let (msgOpt, err) = resolver.ExchangeContext(ctx, r)
        if (err.isSome()) {
            log.Debugln("[DNS Server] Exchange ${q.toString()} failed: ${err.getOrThrow().toString()}")
            return (msgOpt, err)
        }
        match (msgOpt) {
            case Some(msg) =>
                let rcode = msg.Rcode
                msg.SetRcode(r, rcode)
                msg.Authoritative = true
                return (Some(msg), None)
            case None =>
                return (None, None)
        }
    }
}

// compose 由内向外组合中间件
public func compose(middlewares: Array<Middleware>, endpoint: Handler): Handler {
    var h = endpoint
    var i = middlewares.size - 1
    while (i >= 0) {
        let mw = middlewares[i]
        h = mw(h)
        i -= 1
    }
    return h
}

// newHandler 构造完整处理链
func newHandler(resolver: resolver.Resolver, mapper: ResolverEnhancer): Handler {
    let middlewares = ArrayList<Middleware>()

    if (mapper.useHosts) {
        middlewares.add(withHosts(mapper.mapping))
    }

    var disableMapping = false
    if (mapper.mode == constant.DNSMode.DNSFakeIP) {
        middlewares.add(withFakeIP(mapper.fakeIPSkipper, mapper.fakeIPPool, mapper.fakeIPPool6, mapper.fakeIPTTL))
        disableMapping = mapper.fakeIPDisableMapping
    }

    if (mapper.mode != constant.DNSMode.DNSNormal && !disableMapping) {
        middlewares.add(withMapping(mapper.mapping.getOrThrow()))
    }

    return compose(middlewares.toArray(), withResolver(resolver, mapper.ipv6))
}

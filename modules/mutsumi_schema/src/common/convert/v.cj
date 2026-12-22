package mutsumi_schema.common.convert

import mutsumi_schema.common.json
import mutsumi_base.common.url
import mutsumi_base.common.utils
import std.collection.ArrayList
import std.collection.HashMap

func idxOf(s: String, sub: String): Int64 {
    let r = s.indexOf(sub)
    match (r) {
        case Some(v) =>
            return v
        case None =>
            return -1
    }
}

func lastIdxOf(s: String, sub: String): Int64 {
    let r = s.lastIndexOf(sub)
    match (r) {
        case Some(v) =>
            return v
        case None =>
            return -1
    }
}

func getStr(m: HashMap<String, Any>, k: String): Option<String> {
    let v = m.get(k)
    if (let Some(x) <- v) {
        let s = x as String
        if (let Some(ss) <- s) {
            return Some(ss)
        }
    }
    return None
}

func getObj(m: HashMap<String, Any>, k: String): Option<HashMap<String, Any>> {
    let v = m.get(k)
    if (let Some(x) <- v) {
        let o = x as HashMap<String, Any>
        if (let Some(oo) <- o) {
            return Some(oo)
        }
    }
    return None
}

func getArr(m: HashMap<String, Any>, k: String): Option<ArrayList<Any>> {
    let v = m.get(k)
    if (let Some(x) <- v) {
        let a = x as ArrayList<Any>
        if (let Some(aa) <- a) {
            return Some(aa)
        }
    }
    return None
}

func getInt(m: HashMap<String, Any>, k: String): Option<Int64> {
    let v = m.get(k)
    if (let Some(x) <- v) {
        let n = x as Int64
        if (let Some(nn) <- n) {
            return Some(nn)
        }
        let f = x as Float64
        if (let Some(ff) <- f) {
            return Some(Int64(ff))
        }
    }
    return None
}

func getBool(m: HashMap<String, Any>, k: String): Option<Bool> {
    let v = m.get(k)
    if (let Some(x) <- v) {
        let b = x as Bool
        if (let Some(bb) <- b) {
            return Some(bb)
        }
    }
    return None
}

func parseBoolStrict(s: String): Option<Bool> {
    if (s == "1" || s == "t" || s == "T" || s == "true" || s == "TRUE" || s == "True") {
        return Some(true)
    }
    if (s == "0" || s == "f" || s == "F" || s == "false" || s == "FALSE" || s == "False") {
        return Some(false)
    }
    return None
}

func parseBoolLoose(s: String): Bool {
    let b = parseBoolStrict(s)
    if (let Some(v) <- b) {
        return v
    }
    return false
}

func atoi(s: String): Option<Int64> {
    if (s.size == 0) {
        return None
    }
    let b = s.toArray()
    var i = 0
    var neg = false
    if (b[0] == 0x2d) {
        neg = true
        i = 1
    }
    if (i >= b.size) {
        return None
    }
    var v: Int64 = 0
    while (i < b.size) {
        if (b[i] < 0x30 || b[i] > 0x39) {
            return None
        }
        let d = Int64(b[i] - 0x30)
        if (v > (Int64.Max - d) / 10) {
            return None
        }
        v = v * 10 + d
        i += 1
    }
    if (neg) {
        v = -v
    }
    return Some(v)
}

func indexAny(s: String, chars: String): Int64 {
    let b = s.toArray()
    let set = chars.toArray()
    for (i in 0..b.size) {
        for (j in 0..set.size) {
            if (b[i] == set[j]) {
                return i
            }
        }
    }
    return -1
}

func containsAny(s: String, chars: String): Bool {
    return indexAny(s, chars) >= 0
}

func cutStr(s: String, sep: String): (String, String, Bool) {
    let i = idxOf(s, sep)
    if (i < 0) {
        return (s, "", false)
    }
    return (s[0..i], s[(i + sep.size)..s.size], true)
}

func trimRightSpaceCr(s: String): String {
    let b = s.toArray()
    var e = b.size
    while (e > 0 && (b[e - 1] == 0x20 || b[e - 1] == 0x0d)) {
        e -= 1
    }
    return utils.SafeFromUtf8(b[0..e])
}

func trimPrefix(s: String, prefix: String): String {
    if (s.startsWith(prefix)) {
        return s[prefix.size..s.size]
    }
    return s
}

func pathUnescapeOrEmpty(s: String): String {
    try {
        return url.PathUnescape(s)
    } catch (e: Exception) {
        return ""
    }
}

func userInfoString(u: url.URL): String {
    if (let Some(ui) <- u.user) {
        return ui.String()
    }
    return ""
}

func splitHysteria2Ports(line: String): (String, String) {
    let i = idxOf(line, "://")
    if (i < 0) {
        return (line, "")
    }
    let head = line[0..(i + 3)]
    let rest = line[(i + 3)..line.size]
    var auth = rest
    var tail = ""
    let j = indexAny(rest, "/?#")
    if (j >= 0) {
        auth = rest[0..j]
        tail = rest[j..rest.size]
    }
    var userinfo = ""
    let at = lastIdxOf(auth, "@")
    if (at >= 0) {
        userinfo = auth[0..(at + 1)]
        auth = auth[(at + 1)..auth.size]
    }
    let colon = lastIdxOf(auth, ":")
    // 冒号落在 "]" 之前说明它是 IPv6 字面量内部的冒号，而非端口分隔符
    // （上游 4b229ff6：仅此时放弃，保留 [v6]:port-range 的跳跃端口）。
    if (colon < 0 || colon < lastIdxOf(auth, "]")) {
        return (line, "")
    }
    let host = auth[0..colon]
    let ports = auth[(colon + 1)..auth.size]
    if (!containsAny(ports, ",-")) {
        return (line, "")
    }
    var first = ports
    let k = indexAny(ports, ",-")
    if (k >= 0) {
        first = ports[0..k]
    }
    if (first == "") {
        return (line, "")
    }
    return (head + userinfo + host + ":" + first + tail, ports)
}

func buildRealmOpts(serverURL: String, token: String, realmID: String,
    stunServers: Array<String>): HashMap<String, Any> {
    let opts = HashMap<String, Any>()
    opts.add("enable", true)
    opts.add("server-url", serverURL)
    if (token != "") {
        opts.add("token", token)
    }
    if (realmID != "") {
        opts.add("realm-id", realmID)
    }
    if (stunServers.size > 0) {
        opts.add("stun-servers", stunServers)
    }
    return opts
}

func setReuseField(xmux: HashMap<String, Any>, reuse: HashMap<String, Any>, src: String, dst: String): Unit {
    let v = xmux.get(src)
    if (let Some(x) <- v) {
        let s = x as String
        if (let Some(ss) <- s) {
            if (ss != "") {
                reuse.add(dst, ss)
            }
            return
        }
        let n = x as Int64
        if (let Some(nn) <- n) {
            reuse.add(dst, nn.toString())
            return
        }
        let f = x as Float64
        if (let Some(ff) <- f) {
            reuse.add(dst, Int64(ff).toString())
        }
    }
}

func xmuxToReuse(xmux: HashMap<String, Any>): HashMap<String, Any> {
    let reuse = HashMap<String, Any>()
    setReuseField(xmux, reuse, "maxConnections", "max-connections")
    setReuseField(xmux, reuse, "maxConcurrency", "max-concurrency")
    setReuseField(xmux, reuse, "cMaxReuseTimes", "c-max-reuse-times")
    setReuseField(xmux, reuse, "hMaxRequestTimes", "h-max-request-times")
    setReuseField(xmux, reuse, "hMaxReusableSecs", "h-max-reusable-secs")
    let ka = getInt(xmux, "hKeepAlivePeriod")
    if (let Some(v) <- ka) {
        reuse.add("h-keep-alive-period", v)
    }
    return reuse
}

func parseXHTTPExtra(extra: HashMap<String, Any>, opts: HashMap<String, Any>): Unit {
    let headers = getObj(extra, "headers")
    if (let Some(h) <- headers) {
        if (h.size > 0) {
            opts.add("headers", h)
        }
    }
    let noGRPCHeader = getBool(extra, "noGRPCHeader")
    if (let Some(v) <- noGRPCHeader) {
        if (v) {
            opts.add("no-grpc-header", true)
        }
    }
    let xPaddingBytes = getStr(extra, "xPaddingBytes")
    if (let Some(v) <- xPaddingBytes) {
        if (v != "") {
            opts.add("x-padding-bytes", v)
        }
    }
    let xPaddingObfsMode = getBool(extra, "xPaddingObfsMode")
    if (let Some(v) <- xPaddingObfsMode) {
        opts.add("x-padding-obfs-mode", v)
    }
    let xPaddingKey = getStr(extra, "xPaddingKey")
    if (let Some(v) <- xPaddingKey) {
        if (v != "") {
            opts.add("x-padding-key", v)
        }
    }
    let xPaddingHeader = getStr(extra, "xPaddingHeader")
    if (let Some(v) <- xPaddingHeader) {
        if (v != "") {
            opts.add("x-padding-header", v)
        }
    }
    let xPaddingPlacement = getStr(extra, "xPaddingPlacement")
    if (let Some(v) <- xPaddingPlacement) {
        if (v != "") {
            opts.add("x-padding-placement", v)
        }
    }
    let xPaddingMethod = getStr(extra, "xPaddingMethod")
    if (let Some(v) <- xPaddingMethod) {
        if (v != "") {
            opts.add("x-padding-method", v)
        }
    }
    let uplinkHTTPMethod = getStr(extra, "uplinkHTTPMethod")
    if (let Some(v) <- uplinkHTTPMethod) {
        if (v != "") {
            opts.add("uplink-http-method", v)
        }
    }
    let sessionIDPlacement = getStr(extra, "sessionIDPlacement")
    if (let Some(v) <- sessionIDPlacement) {
        if (v != "") {
            opts.add("session-placement", v)
        }
    } else {
        let sessionPlacement = getStr(extra, "sessionPlacement")
        if (let Some(v2) <- sessionPlacement) {
            if (v2 != "") {
                opts.add("session-placement", v2)
            }
        }
    }
    let sessionIDKey = getStr(extra, "sessionIDKey")
    if (let Some(v) <- sessionIDKey) {
        if (v != "") {
            opts.add("session-key", v)
        }
    } else {
        let sessionKey = getStr(extra, "sessionKey")
        if (let Some(v2) <- sessionKey) {
            if (v2 != "") {
                opts.add("session-key", v2)
            }
        }
    }
    let sessionIDTable = getStr(extra, "sessionIDTable")
    if (let Some(v) <- sessionIDTable) {
        if (v != "") {
            opts.add("session-table", v)
        }
    }
    let sessionIDLength = getStr(extra, "sessionIDLength")
    if (let Some(v) <- sessionIDLength) {
        if (v != "") {
            opts.add("session-length", v)
        }
    } else {
        let n = getInt(extra, "sessionIDLength")
        if (let Some(nn) <- n) {
            opts.add("session-length", nn.toString())
        }
    }
    let seqPlacement = getStr(extra, "seqPlacement")
    if (let Some(v) <- seqPlacement) {
        if (v != "") {
            opts.add("seq-placement", v)
        }
    }
    let seqKey = getStr(extra, "seqKey")
    if (let Some(v) <- seqKey) {
        if (v != "") {
            opts.add("seq-key", v)
        }
    }
    let uplinkDataPlacement = getStr(extra, "uplinkDataPlacement")
    if (let Some(v) <- uplinkDataPlacement) {
        if (v != "") {
            opts.add("uplink-data-placement", v)
        }
    }
    let uplinkDataKey = getStr(extra, "uplinkDataKey")
    if (let Some(v) <- uplinkDataKey) {
        if (v != "") {
            opts.add("uplink-data-key", v)
        }
    }
    let uplinkChunkSize = getInt(extra, "uplinkChunkSize")
    if (let Some(v) <- uplinkChunkSize) {
        opts.add("uplink-chunk-size", v)
    }
    let scMaxEachPostBytes = getInt(extra, "scMaxEachPostBytes")
    if (let Some(v) <- scMaxEachPostBytes) {
        opts.add("sc-max-each-post-bytes", v)
    }
    let scMinPostsIntervalMs = getInt(extra, "scMinPostsIntervalMs")
    if (let Some(v) <- scMinPostsIntervalMs) {
        opts.add("sc-min-posts-interval-ms", v)
    }
    let xmuxAny = getObj(extra, "xmux")
    if (let Some(xm) <- xmuxAny) {
        if (xm.size > 0) {
            let reuse = xmuxToReuse(xm)
            if (reuse.size > 0) {
                opts.add("reuse-settings", reuse)
            }
        }
    }
    let dsAny = getObj(extra, "downloadSettings")
    if (let Some(dsAnyMap) <- dsAny) {
        let ds = HashMap<String, Any>()
        let addr = getStr(dsAnyMap, "address")
        if (let Some(v) <- addr) {
            if (v != "") {
                ds.add("server", v)
            }
        }
        let port = getInt(dsAnyMap, "port")
        if (let Some(v) <- port) {
            ds.add("port", v)
        }
        var sec = ""
        let secStr = getStr(dsAnyMap, "security")
        if (let Some(v) <- secStr) {
            sec = utils.ToLower(v)
        }
        if (sec == "tls" || sec == "reality") {
            ds.add("tls", true)
            let tlsAny = getObj(dsAnyMap, "tlsSettings")
            if (let Some(tlsMap) <- tlsAny) {
                let sn = getStr(tlsMap, "serverName")
                if (let Some(v) <- sn) {
                    if (v != "") {
                        ds.add("servername", v)
                    }
                }
                let fp = getStr(tlsMap, "fingerprint")
                if (let Some(v) <- fp) {
                    if (v != "") {
                        ds.add("client-fingerprint", v)
                    }
                }
                let alpnAny = getArr(tlsMap, "alpn")
                if (let Some(alpnArr) <- alpnAny) {
                    if (alpnArr.size > 0) {
                        let alpnList = ArrayList<String>()
                        for (a in alpnArr) {
                            let sa = a as String
                            if (let Some(saa) <- sa) {
                                alpnList.add(saa)
                            }
                        }
                        if (alpnList.size > 0) {
                            ds.add("alpn", alpnList.toArray())
                        }
                    }
                }
                let allowInsecure = getBool(tlsMap, "allowInsecure")
                if (let Some(v) <- allowInsecure) {
                    if (v) {
                        ds.add("skip-cert-verify", true)
                    }
                }
            }
            if (sec == "reality") {
                let realityAny = getObj(dsAnyMap, "realitySettings")
                if (let Some(realityMap) <- realityAny) {
                    let realityOpts = HashMap<String, Any>()
                    let pk = getStr(realityMap, "publicKey")
                    if (let Some(v) <- pk) {
                        if (v != "") {
                            realityOpts.add("public-key", v)
                        }
                    }
                    let sid = getStr(realityMap, "shortId")
                    if (let Some(v) <- sid) {
                        if (v != "") {
                            realityOpts.add("short-id", v)
                        }
                    }
                    if (realityOpts.size > 0) {
                        ds.add("reality-opts", realityOpts)
                    }
                }
            }
        }
        let xhttpAny = getObj(dsAnyMap, "xhttpSettings")
        if (let Some(xhttpMap) <- xhttpAny) {
            let path = getStr(xhttpMap, "path")
            if (let Some(v) <- path) {
                if (v != "") {
                    ds.add("path", v)
                }
            }
            let host = getStr(xhttpMap, "host")
            if (let Some(v) <- host) {
                if (v != "") {
                    ds.add("host", v)
                }
            }
            let headers = getObj(xhttpMap, "headers")
            if (let Some(h) <- headers) {
                if (h.size > 0) {
                    ds.add("headers", h)
                }
            }
            let dsExtraAny = getObj(xhttpMap, "extra")
            if (let Some(dsExtraMap) <- dsExtraAny) {
                let xmux2 = getObj(dsExtraMap, "xmux")
                if (let Some(xm) <- xmux2) {
                    if (xm.size > 0) {
                        let reuse = xmuxToReuse(xm)
                        if (reuse.size > 0) {
                            ds.add("reuse-settings", reuse)
                        }
                    }
                }
            }
        }
        if (ds.size > 0) {
            opts.add("download-settings", ds)
        }
    }
}

func handleVShareLink(names: HashMap<String, Int64>, u: url.URL, scheme: String,
    proxy: HashMap<String, Any>): Unit {
    let query = u.Query()
    proxy.add("name", uniqueName(names, u.fragment))
    if (u.Hostname() == "") {
        throw IllegalArgumentException("url.Hostname() is empty")
    }
    if (u.Port() == "") {
        throw IllegalArgumentException("url.Port() is empty")
    }
    proxy.add("type", scheme)
    proxy.add("server", u.Hostname())
    proxy.add("port", u.Port())
    var uuid = ""
    if (let Some(ui) <- u.user) {
        uuid = ui.username
    }
    proxy.add("uuid", uuid)
    proxy.add("udp", true)
    let tls = utils.ToLower(query.Get("security"))
    if (tls.endsWith("tls") || tls == "reality") {
        proxy.add("tls", true)
        let fingerprint = query.Get("fp")
        if (fingerprint == "") {
            proxy.add("client-fingerprint", "chrome")
        } else {
            proxy.add("client-fingerprint", fingerprint)
        }
        let alpn = query.Get("alpn")
        if (alpn != "") {
            proxy.add("alpn", alpn.split(","))
        }
        let pcs = query.Get("pcs")
        if (pcs != "") {
            proxy.add("fingerprint", pcs)
        }
    }
    let sni = query.Get("sni")
    if (sni != "") {
        proxy.add("servername", sni)
    }
    let realityPublicKey = query.Get("pbk")
    if (realityPublicKey != "") {
        let realityOpts = HashMap<String, Any>()
        realityOpts.add("public-key", realityPublicKey)
        realityOpts.add("short-id", query.Get("sid"))
        let value = query.Get("support-x25519mlkem768")
        if (value != "") {
            let enabled = parseBoolStrict(value)
            if (let Some(v) <- enabled) {
                realityOpts.add("support-x25519mlkem768", v)
            }
        }
        proxy.add("reality-opts", realityOpts)
    }
    let packetEncoding = query.Get("packetEncoding")
    if (packetEncoding == "none") {
    } else if (packetEncoding == "packet") {
        proxy.add("packet-addr", true)
    } else {
        proxy.add("xudp", true)
    }
    var network = utils.ToLower(query.Get("type"))
    if (network == "") {
        network = "tcp"
    }
    let fakeType = utils.ToLower(query.Get("headerType"))
    if (network == "tcp" && fakeType == "http") {
        network = "http"
    } else if (network == "http") {
        network = "h2"
    }
    proxy.add("network", network)
    if (network == "tcp") {
    } else if (network == "http") {
        let headers = HashMap<String, Any>()
        let httpOpts = HashMap<String, Any>()
        httpOpts.add("path", Array<String>(1, repeat: "/"))
        let host = query.Get("host")
        if (host != "") {
            headers.add("Host", Array<String>(1, repeat: host))
        }
        let method = query.Get("method")
        if (method != "") {
            httpOpts.add("method", method)
        }
        let path = query.Get("path")
        if (path != "") {
            httpOpts.add("path", Array<String>(1, repeat: path))
        }
        httpOpts.add("headers", headers)
        proxy.add("http-opts", httpOpts)
    } else if (network == "h2") {
        let h2Opts = HashMap<String, Any>()
        h2Opts.add("path", "/")
        let path = query.Get("path")
        if (path != "") {
            h2Opts.add("path", path)
        }
        let host = query.Get("host")
        if (host != "") {
            h2Opts.add("host", Array<String>(1, repeat: host))
        }
        proxy.add("h2-opts", h2Opts)
    } else if (network == "ws" || network == "httpupgrade") {
        let headers = HashMap<String, Any>()
        let wsOpts = HashMap<String, Any>()
        headers.add("User-Agent", RandUserAgent())
        headers.add("Host", query.Get("host"))
        wsOpts.add("path", query.Get("path"))
        wsOpts.add("headers", headers)
        if (network == "httpupgrade") {
            proxy.add("network", "ws")
            wsOpts.add("v2ray-http-upgrade", true)
        }
        let earlyData = query.Get("ed")
        if (earlyData != "") {
            let med = atoi(earlyData)
            if (let Some(v) <- med) {
                if (network == "ws") {
                    wsOpts.add("max-early-data", v)
                    wsOpts.add("early-data-header-name", "Sec-WebSocket-Protocol")
                } else if (network == "httpupgrade") {
                    wsOpts.add("v2ray-http-upgrade-fast-open", true)
                }
            } else {
                throw IllegalArgumentException("bad WebSocket max early data size")
            }
        }
        let earlyDataHeader = query.Get("eh")
        if (earlyDataHeader != "") {
            wsOpts.add("early-data-header-name", earlyDataHeader)
        }
        proxy.add("ws-opts", wsOpts)
    } else if (network == "grpc") {
        let grpcOpts = HashMap<String, Any>()
        grpcOpts.add("grpc-service-name", query.Get("serviceName"))
        proxy.add("grpc-opts", grpcOpts)
    } else if (network == "xhttp") {
        proxy.add("network", "xhttp")
        let xhttpOpts = HashMap<String, Any>()
        let path = query.Get("path")
        if (path != "") {
            xhttpOpts.add("path", path)
        }
        let host = query.Get("host")
        if (host != "") {
            xhttpOpts.add("host", host)
        }
        let mode = query.Get("mode")
        if (mode != "") {
            xhttpOpts.add("mode", mode)
        }
        let extra = query.Get("extra")
        if (extra != "") {
            var parsed: Any = json.Null
            var parseOK = false
            try {
                parsed = json.Parse(extra)
                parseOK = true
            } catch (e: Exception) {
                parseOK = false
            }
            if (parseOK) {
                let m = parsed as HashMap<String, Any>
                if (let Some(extraMap) <- m) {
                    parseXHTTPExtra(extraMap, xhttpOpts)
                }
            }
        }
        proxy.add("xhttp-opts", xhttpOpts)
    }
}

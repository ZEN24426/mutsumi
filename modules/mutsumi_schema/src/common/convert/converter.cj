package mutsumi_schema.common.convert

import mutsumi_base.common.base64.RawStdEncoding
import mutsumi_base.common.base64.RawURLEncoding
import mutsumi_base.common.base64.StdEncoding
import mutsumi_schema.common.json
import mutsumi_log.log
import mutsumi_base.common.url
import mutsumi_base.common.utils
import std.collection.ArrayList
import std.collection.HashMap

func parseURLOrNull(s: String): Option<url.URL> {
    try {
        return Some(url.Parse(s))
    } catch (e: Exception) {
        return None
    }
}

func parseQueryOrNull(s: String): Option<url.Values> {
    try {
        return Some(url.ParseQuery(s))
    } catch (e: Exception) {
        return None
    }
}

func tryDecodeBase64OrNull(buf: Array<Byte>): Option<Array<Byte>> {
    try {
        return Some(tryDecodeBase64(buf))
    } catch (e: Exception) {
        return None
    }
}

func anyIsStr(m: HashMap<String, Any>, k: String, expect: String): Bool {
    let v = m.get(k)
    if (let Some(x) <- v) {
        let s = x as String
        if (let Some(ss) <- s) {
            return ss == expect
        }
    }
    return false
}

func uniqueName(names: HashMap<String, Int64>, name: String): String {
    let idx = names.get(name)
    if (let Some(index) <- idx) {
        let newIndex = index + 1
        names.add(name, newIndex)
        var suffix = newIndex.toString()
        if (newIndex < 10) {
            suffix = "0" + suffix
        }
        return name + "-" + suffix
    }
    names.add(name, 0)
    return name
}

public func ConvertsV2Ray(buf: Array<Byte>): ArrayList<HashMap<String, Any>> {
    let data = DecodeBase64(buf)
    let dataStr = utils.SafeFromUtf8(data)
    let rawLines = dataStr.split("\n")
    let proxies = ArrayList<HashMap<String, Any>>()
    let names = HashMap<String, Int64>()
    for (raw in rawLines) {
        let line = trimRightSpaceCr(raw)
        if (line == "") {
            continue
        }
        let (schemeRaw, body, found) = cutStr(line, "://")
        if (!found) {
            continue
        }
        let scheme = utils.ToLower(schemeRaw)
        match (scheme) {
            case "hysteria" =>
                if (let Some(urlHysteria) <- parseURLOrNull(line)) {
                    let query = urlHysteria.Query()
                    let name = uniqueName(names, urlHysteria.fragment)
                    let hysteria = HashMap<String, Any>()
                    hysteria.add("name", name)
                    hysteria.add("type", scheme)
                    hysteria.add("server", urlHysteria.Hostname())
                    hysteria.add("port", urlHysteria.Port())
                    hysteria.add("sni", query.Get("peer"))
                    hysteria.add("obfs", query.Get("obfs"))
                    let alpn = query.Get("alpn")
                    if (alpn != "") {
                        hysteria.add("alpn", alpn.split(","))
                    }
                    hysteria.add("auth_str", query.Get("auth"))
                    hysteria.add("protocol", query.Get("protocol"))
                    var up = query.Get("up")
                    var down = query.Get("down")
                    if (up == "") {
                        up = query.Get("upmbps")
                    }
                    if (down == "") {
                        down = query.Get("downmbps")
                    }
                    hysteria.add("down", down)
                    hysteria.add("up", up)
                    hysteria.add("skip-cert-verify", parseBoolLoose(query.Get("insecure")))
                    proxies.add(hysteria)
                }
            case "hysteria2" | "hy2" | "hysteria2+realm" | "hy2+realm" =>
                let realmMode = scheme.endsWith("+realm")
                let (hopLine, ports) = splitHysteria2Ports(line)
                if (let Some(urlHysteria2) <- parseURLOrNull(hopLine)) {
                    let query = urlHysteria2.Query()
                    let name = uniqueName(names, urlHysteria2.fragment)
                    let hysteria2 = HashMap<String, Any>()
                    hysteria2.add("name", name)
                    hysteria2.add("type", "hysteria2")
                    hysteria2.add("server", urlHysteria2.Hostname())
                    let port = urlHysteria2.Port()
                    if (port != "") {
                        hysteria2.add("port", port)
                    } else {
                        hysteria2.add("port", "443")
                    }
                    if (ports != "") {
                        hysteria2.add("ports", ports)
                    }
                    hysteria2.add("obfs", query.Get("obfs"))
                    hysteria2.add("obfs-password", query.Get("obfs-password"))
                    hysteria2.add("sni", query.Get("sni"))
                    hysteria2.add("skip-cert-verify", parseBoolLoose(query.Get("insecure")))
                    let alpn = query.Get("alpn")
                    if (alpn != "") {
                        hysteria2.add("alpn", alpn.split(","))
                    }
                    hysteria2.add("fingerprint", query.Get("pinSHA256"))
                    hysteria2.add("down", query.Get("down"))
                    hysteria2.add("up", query.Get("up"))
                    if (realmMode) {
                        let token = pathUnescapeOrEmpty(userInfoString(urlHysteria2))
                        let realmID = pathUnescapeOrEmpty(trimPrefix(urlHysteria2.EscapedPath(), "/"))
                        hysteria2.add("realm-opts", buildRealmOpts("https://" + urlHysteria2.host,
                            token, realmID, query.Values("stun")))
                        let auth = query.Get("auth")
                        if (auth != "") {
                            hysteria2.add("password", auth)
                        }
                    } else {
                        let auth = userInfoString(urlHysteria2)
                        if (auth != "") {
                            hysteria2.add("password", pathUnescapeOrEmpty(auth))
                        }
                    }
                    proxies.add(hysteria2)
                }
            case "tuic" =>
                if (let Some(urlTUIC) <- parseURLOrNull(line)) {
                    let query = urlTUIC.Query()
                    let tuic = HashMap<String, Any>()
                    tuic.add("name", uniqueName(names, urlTUIC.fragment))
                    tuic.add("type", scheme)
                    tuic.add("server", urlTUIC.Hostname())
                    tuic.add("port", urlTUIC.Port())
                    tuic.add("udp", true)
                    var userStr = ""
                    var password = ""
                    var hasPassword = false
                    if (let Some(ui) <- urlTUIC.user) {
                        userStr = ui.Username()
                        let (p, ok) = ui.Password()
                        password = p
                        hasPassword = ok
                    }
                    if (hasPassword) {
                        tuic.add("uuid", userStr)
                        tuic.add("password", password)
                    } else {
                        tuic.add("token", userStr)
                    }
                    let cc = query.Get("congestion_control")
                    if (cc != "") {
                        tuic.add("congestion-controller", cc)
                    }
                    let alpn = query.Get("alpn")
                    if (alpn != "") {
                        tuic.add("alpn", alpn.split(","))
                    }
                    let sni = query.Get("sni")
                    if (sni != "") {
                        tuic.add("sni", sni)
                    }
                    if (query.Get("disable_sni") == "1") {
                        tuic.add("disable-sni", true)
                    }
                    let udpRelayMode = query.Get("udp_relay_mode")
                    if (udpRelayMode != "") {
                        tuic.add("udp-relay-mode", udpRelayMode)
                    }
                    proxies.add(tuic)
                }
            case "trojan" =>
                if (let Some(urlTrojan) <- parseURLOrNull(line)) {
                    let query = urlTrojan.Query()
                    let name = uniqueName(names, urlTrojan.fragment)
                    let trojan = HashMap<String, Any>()
                    trojan.add("name", name)
                    trojan.add("type", scheme)
                    trojan.add("server", urlTrojan.Hostname())
                    trojan.add("port", urlTrojan.Port())
                    var trojanPass = ""
                    if (let Some(ui) <- urlTrojan.user) {
                        trojanPass = ui.Username()
                    }
                    trojan.add("password", trojanPass)
                    trojan.add("udp", true)
                    trojan.add("skip-cert-verify", parseBoolLoose(query.Get("allowInsecure")))
                    let sni = query.Get("sni")
                    if (sni != "") {
                        trojan.add("sni", sni)
                    }
                    let alpn = query.Get("alpn")
                    if (alpn != "") {
                        trojan.add("alpn", alpn.split(","))
                    }
                    let network = utils.ToLower(query.Get("type"))
                    if (network != "") {
                        trojan.add("network", network)
                    }
                    match (network) {
                        case "ws" | "httpupgrade" =>
                            let headers = HashMap<String, Any>()
                            let wsOpts = HashMap<String, Any>()
                            headers.add("User-Agent", RandUserAgent())
                            wsOpts.add("path", query.Get("path"))
                            wsOpts.add("headers", headers)
                            if (network == "httpupgrade") {
                                trojan.add("network", "ws")
                                wsOpts.add("v2ray-http-upgrade", true)
                            }
                            trojan.add("ws-opts", wsOpts)
                        case "grpc" =>
                            let grpcOpts = HashMap<String, Any>()
                            grpcOpts.add("grpc-service-name", query.Get("serviceName"))
                            trojan.add("grpc-opts", grpcOpts)
                        case _ => ()
                    }
                    let fingerprint = query.Get("fp")
                    if (fingerprint == "") {
                        trojan.add("client-fingerprint", "chrome")
                    } else {
                        trojan.add("client-fingerprint", fingerprint)
                    }
                    let pcs = query.Get("pcs")
                    if (pcs != "") {
                        trojan.add("fingerprint", pcs)
                    }
                    proxies.add(trojan)
                }
            case "vless" =>
                if (let Some(urlVLess) <- parseURLOrNull(line)) {
                    let decodedHost = tryDecodeBase64OrNull(urlVLess.host.toArray())
                    if (let Some(dh) <- decodedHost) {
                        urlVLess.host = utils.SafeFromUtf8(dh)
                    }
                    let query = urlVLess.Query()
                    let vless = HashMap<String, Any>()
                    var handleOK = true
                    try {
                        handleVShareLink(names, urlVLess, scheme, vless)
                    } catch (e: Exception) {
                        log.Warnln("error:" + e.message + " line:" + line)
                        handleOK = false
                    }
                    if (handleOK) {
                        let flow = query.Get("flow")
                        if (flow != "") {
                            vless.add("flow", utils.ToLower(flow))
                        }
                        let encryption = query.Get("encryption")
                        if (encryption != "") {
                            vless.add("encryption", encryption)
                        }
                        proxies.add(vless)
                    }
                }
            case "vmess" =>
                var dcOpt: Option<Array<Byte>> = None
                try {
                    dcOpt = Some(tryDecodeBase64(body.toArray()))
                } catch (e: Exception) {
                    dcOpt = None
                }
                if (let Some(dc) <- dcOpt) {
                    var valuesOpt: Option<HashMap<String, Any>> = None
                    try {
                        let parsed = json.ParseFirst(utils.SafeFromUtf8(dc))
                        let m = parsed as HashMap<String, Any>
                        if (let Some(mm) <- m) {
                            valuesOpt = Some(mm)
                        }
                    } catch (e: Exception) {
                        valuesOpt = None
                    }
                    if (let Some(values) <- valuesOpt) {
                        let psOpt = getStr(values, "ps")
                        if (let Some(tempName) <- psOpt) {
                            let name = uniqueName(names, tempName)
                            let vmess = HashMap<String, Any>()
                            vmess.add("name", name)
                            vmess.add("type", scheme)
                            let addV = values.get("add")
                            if (let Some(a) <- addV) {
                                vmess.add("server", a)
                            } else {
                                vmess.add("server", json.Null)
                            }
                            let portV = values.get("port")
                            if (let Some(p) <- portV) {
                                vmess.add("port", p)
                            } else {
                                vmess.add("port", json.Null)
                            }
                            let idV = values.get("id")
                            if (let Some(i) <- idV) {
                                vmess.add("uuid", i)
                            } else {
                                vmess.add("uuid", json.Null)
                            }
                            if (values.contains("aid")) {
                                vmess.add("alterId", values.get("aid").getOrThrow())
                            } else {
                                vmess.add("alterId", 0)
                            }
                            vmess.add("udp", true)
                            vmess.add("xudp", true)
                            vmess.add("tls", false)
                            vmess.add("skip-cert-verify", false)
                            vmess.add("cipher", "auto")
                            let scyOpt = getStr(values, "scy")
                            if (let Some(cipher) <- scyOpt) {
                                if (cipher != "") {
                                    vmess.add("cipher", cipher)
                                }
                            }
                            let sniOpt = getStr(values, "sni")
                            if (let Some(sniStr) <- sniOpt) {
                                if (sniStr != "") {
                                    vmess.add("servername", sniStr)
                                }
                            }
                            var network = ""
                            let netOpt = getStr(values, "net")
                            if (let Some(net) <- netOpt) {
                                network = utils.ToLower(net)
                                if (anyIsStr(values, "type", "http")) {
                                    network = "http"
                                } else if (network == "http") {
                                    network = "h2"
                                }
                                vmess.add("network", network)
                            }
                            let tlsOpt = getStr(values, "tls")
                            if (let Some(tlsRaw) <- tlsOpt) {
                                let tlsVal = utils.ToLower(tlsRaw)
                                if (tlsVal.endsWith("tls")) {
                                    vmess.add("tls", true)
                                }
                                let alpnOpt = getStr(values, "alpn")
                                if (let Some(alpn) <- alpnOpt) {
                                    vmess.add("alpn", alpn.split(","))
                                }
                            }
                            match (network) {
                                case "http" =>
                                    let headers = HashMap<String, Any>()
                                    let httpOpts = HashMap<String, Any>()
                                    let hostOpt = getStr(values, "host")
                                    if (let Some(host) <- hostOpt) {
                                        if (host != "") {
                                            headers.add("Host", Array<String>(1, repeat: host))
                                        }
                                    }
                                    httpOpts.add("path", Array<String>(1, repeat: "/"))
                                    let pathOpt = getStr(values, "path")
                                    if (let Some(pathStr) <- pathOpt) {
                                        if (pathStr != "") {
                                            httpOpts.add("path", Array<String>(1, repeat: pathStr))
                                        }
                                    }
                                    httpOpts.add("headers", headers)
                                    vmess.add("http-opts", httpOpts)
                                case "h2" =>
                                    let h2Opts = HashMap<String, Any>()
                                    h2Opts.add("path", "/")
                                    let pathOpt = getStr(values, "path")
                                    if (let Some(pathStr) <- pathOpt) {
                                        if (pathStr != "") {
                                            h2Opts.add("path", pathStr)
                                        }
                                    }
                                    let hostOpt = getStr(values, "host")
                                    if (let Some(host) <- hostOpt) {
                                        if (host != "") {
                                            h2Opts.add("host", Array<String>(1, repeat: host))
                                        }
                                    }
                                    vmess.add("h2-opts", h2Opts)
                                case "ws" | "httpupgrade" =>
                                    let headers = HashMap<String, Any>()
                                    let wsOpts = HashMap<String, Any>()
                                    wsOpts.add("path", "/")
                                    if (network == "httpupgrade") {
                                        vmess.add("network", "ws")
                                        wsOpts.add("v2ray-http-upgrade", true)
                                    }
                                    let hostOpt = getStr(values, "host")
                                    if (let Some(host) <- hostOpt) {
                                        if (host != "") {
                                            headers.add("Host", host)
                                        }
                                    }
                                    var wsPath = ""
                                    let pathOpt = getStr(values, "path")
                                    if (let Some(pathStr) <- pathOpt) {
                                        wsPath = pathStr
                                    }
                                    if (wsPath != "") {
                                        var path = wsPath
                                        let pathURLOpt = parseURLOrNull(path)
                                        if (let Some(pathURL) <- pathURLOpt) {
                                            let query = pathURL.Query()
                                            let earlyData = query.Get("ed")
                                            if (earlyData != "") {
                                                let medOpt = atoi(earlyData)
                                                if (let Some(med) <- medOpt) {
                                                    if (network == "ws") {
                                                        wsOpts.add("max-early-data", med)
                                                        wsOpts.add("early-data-header-name", "Sec-WebSocket-Protocol")
                                                    } else if (network == "httpupgrade") {
                                                        wsOpts.add("v2ray-http-upgrade-fast-open", true)
                                                    }
                                                    query.Del("ed")
                                                    pathURL.rawQuery = query.Encode()
                                                    path = pathURL.String()
                                                }
                                            }
                                            let earlyDataHeader = query.Get("eh")
                                            if (earlyDataHeader != "") {
                                                wsOpts.add("early-data-header-name", earlyDataHeader)
                                            }
                                        }
                                        wsOpts.add("path", path)
                                    }
                                    wsOpts.add("headers", headers)
                                    vmess.add("ws-opts", wsOpts)
                                case "grpc" =>
                                    let grpcOpts = HashMap<String, Any>()
                                    let pathV = values.get("path")
                                    if (let Some(p) <- pathV) {
                                        grpcOpts.add("grpc-service-name", p)
                                    } else {
                                        grpcOpts.add("grpc-service-name", json.Null)
                                    }
                                    vmess.add("grpc-opts", grpcOpts)
                                case _ => ()
                            }
                            proxies.add(vmess)
                        }
                    }
                } else {
                    if (let Some(urlVMess) <- parseURLOrNull(line)) {
                        let query = urlVMess.Query()
                        let vmess = HashMap<String, Any>()
                        var handleOK = true
                        try {
                            handleVShareLink(names, urlVMess, scheme, vmess)
                        } catch (e: Exception) {
                            log.Warnln("error:" + e.message + " line:" + line)
                            handleOK = false
                        }
                        if (handleOK) {
                            vmess.add("alterId", 0)
                            vmess.add("cipher", "auto")
                            let encryption = query.Get("encryption")
                            if (encryption != "") {
                                vmess.add("cipher", encryption)
                            }
                            proxies.add(vmess)
                        }
                    }
                }
            case "ss" =>
                let parsedOpt = parseURLOrNull(line)
                if (let Some(urlSS0) <- parsedOpt) {
                    var urlSS = urlSS0
                    var ok = true
                    let name = uniqueName(names, urlSS0.fragment)
                    if (urlSS.Port() == "") {
                        ok = false
                        var dcOpt: Option<Array<Byte>> = None
                        try {
                            dcOpt = Some(RawStdEncoding.decode(urlSS.host))
                        } catch (e: Exception) {
                            dcOpt = None
                        }
                        if (let Some(dc) <- dcOpt) {
                            let reOpt = parseURLOrNull("ss://" + utils.SafeFromUtf8(dc))
                            if (let Some(u2) <- reOpt) {
                                urlSS = u2
                                ok = true
                            }
                        }
                    }
                    if (ok) {
                        var cipherRaw = ""
                        var password = ""
                        var found = false
                        if (let Some(ui) <- urlSS.user) {
                            cipherRaw = ui.Username()
                            let (p, f) = ui.Password()
                            password = p
                            found = f
                        }
                        var cipher = cipherRaw
                        if (!found) {
                            var dcBuf = Array<Byte>(0, repeat: 0)
                            try {
                                dcBuf = RawURLEncoding.decode(cipherRaw)
                            } catch (e: Exception) {
                                try {
                                    dcBuf = StdEncoding.decode(cipherRaw)
                                } catch (e2: Exception) {
                                    dcBuf = Array<Byte>(0, repeat: 0)
                                }
                            }
                            let (c2, p2, f2) = cutStr(utils.SafeFromUtf8(dcBuf), ":")
                            cipher = c2
                            password = p2
                            if (f2) {
                                try {
                                    VerifyMethod(cipher, password)
                                } catch (e: Exception) {
                                    var dcBuf2 = Array<Byte>(0, repeat: 0)
                                    try {
                                        dcBuf2 = RawStdEncoding.decode(cipherRaw)
                                    } catch (e2: Exception) {
                                        dcBuf2 = Array<Byte>(0, repeat: 0)
                                    }
                                    let (c3, p3, _) = cutStr(utils.SafeFromUtf8(dcBuf2), ":")
                                    cipher = c3
                                    password = p3
                                }
                            } else {
                                ok = false
                            }
                        }
                        if (ok) {
                            let ss = HashMap<String, Any>()
                            ss.add("name", name)
                            ss.add("type", scheme)
                            ss.add("server", urlSS.Hostname())
                            ss.add("port", urlSS.Port())
                            ss.add("cipher", cipher)
                            ss.add("password", password)
                            let query = urlSS.Query()
                            ss.add("udp", true)
                            if (query.Get("udp-over-tcp") == "true" || query.Get("uot") == "1") {
                                ss.add("udp-over-tcp", true)
                            }
                            let plugin = query.Get("plugin")
                            if (plugin.contains(";")) {
                                var pluginInfo = url.Values()
                                try {
                                    pluginInfo = url.ParseQuery("pluginName=" + plugin.replace(";", "&"))
                                } catch (e: Exception) {
                                    pluginInfo = url.Values()
                                }
                                let pluginName = pluginInfo.Get("pluginName")
                                if (pluginName.contains("obfs")) {
                                    ss.add("plugin", "obfs")
                                    let pluginOpts = HashMap<String, Any>()
                                    pluginOpts.add("mode", pluginInfo.Get("obfs"))
                                    pluginOpts.add("host", pluginInfo.Get("obfs-host"))
                                    ss.add("plugin-opts", pluginOpts)
                                } else if (pluginName.contains("v2ray-plugin")) {
                                    var mode = pluginInfo.Get("mode")
                                    if (mode == "") {
                                        mode = pluginInfo.Get("obfs")
                                    }
                                    var pluginHost = pluginInfo.Get("host")
                                    if (pluginHost == "") {
                                        pluginHost = pluginInfo.Get("obfs-host")
                                    }
                                    ss.add("plugin", "v2ray-plugin")
                                    let pluginOpts = HashMap<String, Any>()
                                    pluginOpts.add("mode", mode)
                                    pluginOpts.add("host", pluginHost)
                                    pluginOpts.add("path", pluginInfo.Get("path"))
                                    pluginOpts.add("tls", plugin.contains("tls"))
                                    ss.add("plugin-opts", pluginOpts)
                                }
                            }
                            proxies.add(ss)
                        }
                    }
                }
            case "ssr" =>
                var dcOpt: Option<Array<Byte>> = None
                try {
                    dcOpt = Some(TryDecodeBase64(body))
                } catch (e: Exception) {
                    dcOpt = None
                }
                if (let Some(dc) <- dcOpt) {
                    let (before, after, okCut) = cutStr(utils.SafeFromUtf8(dc), "/?")
                    if (okCut) {
                        let beforeArr = before.split(":")
                        if (beforeArr.size == 6) {
                            let host = beforeArr[0]
                            let port = beforeArr[1]
                            let protocol = beforeArr[2]
                            let method = beforeArr[3]
                            let obfs = beforeArr[4]
                            let password = decodeUrlSafe(urlSafe(beforeArr[5]))
                            let queryOpt = parseQueryOrNull(urlSafe(after))
                            if (let Some(query) <- queryOpt) {
                                let remarks = decodeUrlSafe(query.Get("remarks"))
                                let name = uniqueName(names, remarks)
                                let obfsParam = decodeUrlSafe(query.Get("obfsparam"))
                                let protocolParam = decodeUrlSafe(query.Get("protoparam"))
                                let ssr = HashMap<String, Any>()
                                ssr.add("name", name)
                                ssr.add("type", scheme)
                                ssr.add("server", host)
                                ssr.add("port", port)
                                ssr.add("cipher", method)
                                ssr.add("password", password)
                                ssr.add("obfs", obfs)
                                ssr.add("protocol", protocol)
                                ssr.add("udp", true)
                                if (obfsParam != "") {
                                    ssr.add("obfs-param", obfsParam)
                                }
                                if (protocolParam != "") {
                                    ssr.add("protocol-param", protocolParam)
                                }
                                proxies.add(ssr)
                            }
                        }
                    }
                }
            case "socks" | "socks5" | "socks5h" | "http" | "https" =>
                if (let Some(link) <- parseURLOrNull(line)) {
                    let server = link.Hostname()
                    if (server != "") {
                        let portStr = link.Port()
                        if (portStr != "") {
                            var remarks = link.fragment
                            if (remarks == "") {
                                remarks = server + ":" + portStr
                            }
                            let name = uniqueName(names, remarks)
                            var username = ""
                            var password = ""
                            let encodeStr = userInfoString(link)
                            if (encodeStr != "") {
                                let decodeStr = utils.SafeFromUtf8(DecodeBase64(encodeStr.toArray()))
                                let splitStr = decodeStr.split(":")
                                username = splitStr[0]
                                if (splitStr.size == 2) {
                                    password = splitStr[1]
                                }
                            }
                            let socks = HashMap<String, Any>()
                            socks.add("name", name)
                            var mappedType = scheme
                            if (scheme == "socks" || scheme == "socks5" || scheme == "socks5h") {
                                mappedType = "socks5"
                            } else if (scheme == "http" || scheme == "https") {
                                mappedType = "http"
                            }
                            socks.add("type", mappedType)
                            socks.add("server", server)
                            socks.add("port", portStr)
                            socks.add("username", username)
                            socks.add("password", password)
                            socks.add("skip-cert-verify", true)
                            if (scheme == "https") {
                                socks.add("tls", true)
                            }
                            proxies.add(socks)
                        }
                    }
                }
            case "anytls" =>
                if (let Some(link) <- parseURLOrNull(line)) {
                    let query = link.Query()
                    var username = ""
                    var password = ""
                    var hasPassword = false
                    if (let Some(ui) <- link.user) {
                        username = ui.Username()
                        let (p, ok) = ui.Password()
                        if (ok) {
                            password = p
                            hasPassword = true
                        }
                    }
                    if (!hasPassword) {
                        password = username
                    }
                    let server = link.Hostname()
                    if (server != "") {
                        let portStr = link.Port()
                        if (portStr != "") {
                            let insecure = query.Get("insecure")
                            let sni = query.Get("sni")
                            let insecureBool = insecure == "1"
                            let fingerprint = query.Get("hpkp")
                            var remarks = link.fragment
                            if (remarks == "") {
                                remarks = server + ":" + portStr
                            }
                            let name = uniqueName(names, remarks)
                            let anytls = HashMap<String, Any>()
                            anytls.add("name", name)
                            anytls.add("type", "anytls")
                            anytls.add("server", server)
                            anytls.add("port", portStr)
                            anytls.add("username", username)
                            anytls.add("password", password)
                            anytls.add("sni", sni)
                            anytls.add("fingerprint", fingerprint)
                            anytls.add("skip-cert-verify", insecureBool)
                            anytls.add("udp", true)
                            proxies.add(anytls)
                        }
                    }
                }
            case "mierus" =>
                if (let Some(urlMieru) <- parseURLOrNull(line)) {
                    let query = urlMieru.Query()
                    let server = urlMieru.Hostname()
                    if (server != "") {
                        var username = ""
                        var password = ""
                        if (let Some(ui) <- urlMieru.user) {
                            username = ui.Username()
                            let (p, _) = ui.Password()
                            password = p
                        }
                        var baseName = urlMieru.fragment
                        if (baseName == "") {
                            baseName = query.Get("profile")
                        }
                        if (baseName == "") {
                            baseName = server
                        }
                        let multiplexing = query.Get("multiplexing")
                        let handshakeMode = query.Get("handshake-mode")
                        let trafficPattern = query.Get("traffic-pattern")
                        let portList = query.Values("port")
                        let protocolList = query.Values("protocol")
                        if (portList.size != 0 && portList.size == protocolList.size) {
                            for (i in 0..portList.size) {
                                let port = portList[i]
                                let protocol = protocolList[i]
                                let name = uniqueName(names, baseName + ":" + port + "/" + protocol)
                                let mieru = HashMap<String, Any>()
                                mieru.add("name", name)
                                mieru.add("type", "mieru")
                                mieru.add("server", server)
                                mieru.add("transport", protocol)
                                mieru.add("udp", true)
                                mieru.add("username", username)
                                mieru.add("password", password)
                                var skipPort = false
                                if (port.contains("-")) {
                                    mieru.add("port-range", port)
                                } else {
                                    let portNum = atoi(port)
                                    if (let Some(pn) <- portNum) {
                                        mieru.add("port", pn)
                                    } else {
                                        skipPort = true
                                    }
                                }
                                if (!skipPort) {
                                    if (multiplexing != "") {
                                        mieru.add("multiplexing", multiplexing)
                                    }
                                    if (handshakeMode != "") {
                                        mieru.add("handshake-mode", handshakeMode)
                                    }
                                    if (trafficPattern != "") {
                                        mieru.add("traffic-pattern", trafficPattern)
                                    }
                                    proxies.add(mieru)
                                }
                            }
                        }
                    }
                }
            case _ => ()
        }
    }
    if (proxies.size == 0) {
        throw IllegalStateException("convert v2ray subscribe error: format invalid")
    }
    return proxies
}

package mutsumi_inbound.listener

// 对齐 mihomo listener/listener.go。
// 范围：全局端口/地址状态（AllowLan/BindAddress）、HTTP/Socks(tcp+udp)/Mixed(tcp+udp)
// 监听器 ReCreate*、tunnels 补丁（PatchTunnel）、入站监听器注册表
// （PatchInboundListeners）、GetPorts、genAddr/portIsZero；
// ReCreateRedir/TProxy/Tun/ShadowSocks/Vmess/Tuic + GetTunConf/GetTuicConf/Cleanup
// 为 [-] 桩（executor.ApplyConfig 调用面，见桩区注释）。
// 历史注：ParseListener 位于 listener/inbound 包（对齐上游 listener/parse.go，
// 移位原因见 inbound/parse.cj 头注）。

import std.collection.{ArrayList, HashMap, HashSet}
import std.convert.*
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.net
import mutsumi_schema.common.structure
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.http
import mutsumi_inbound.listener.mixed
import mutsumi_inbound.listener.redir
import mutsumi_inbound.listener.shadowsocks
import mutsumi_inbound.listener.tuic
import mutsumi_inbound.listener.socks
import mutsumi_inbound.listener.tunnel as LT
import mutsumi_log.log

// === 全局状态（上游包级变量）===

var allowLan = false
var bindAddress = "*"

var socksListener: Option<socks.Listener> = None
var socksUDPListener: Option<socks.UDPListener> = None
var httpListener: Option<http.Listener> = None
var mixedListener: Option<mixed.Listener> = None
var mixedUDPLister: Option<socks.UDPListener> = None

let tunnelTCPListeners = HashMap<String, LT.Listener>()
let tunnelUDPListeners = HashMap<String, LT.PacketConn>()
let inboundListeners = HashMap<String, constant.InboundListener>()

// lock for recreate function
let socksMux = Mutex()
let httpMux = Mutex()
let mixedMux = Mutex()
let tunnelMux = Mutex()
let inboundMux = Mutex()

// === Ports（上游 Ports struct，json tag [-]）===

public struct Ports {
    public let Port: Int64
    public let SocksPort: Int64
    public let RedirPort: Int64 // [-] redir 未移植，恒 0
    public let TProxyPort: Int64 // [-] tproxy 未移植，恒 0
    public let MixedPort: Int64

    public init(Port: Int64, SocksPort: Int64, RedirPort: Int64, TProxyPort: Int64, MixedPort: Int64) {
        this.Port = Port
        this.SocksPort = SocksPort
        this.RedirPort = RedirPort
        this.TProxyPort = TProxyPort
        this.MixedPort = MixedPort
    }
}

// === 地址/开关访问（上游 AllowLan/BindAddress/SetAllowLan/SetBindAddress）===

public func AllowLan(): Bool {
    return allowLan
}

public func BindAddress(): String {
    return bindAddress
}

public func SetAllowLan(al: Bool): Unit {
    allowLan = al
}

public func SetBindAddress(host: String): Unit {
    bindAddress = host
}

// === ReCreate*（上游各 ReCreate 函数）===

public func ReCreateHTTP(port: Int64, tunnel: constant.Tunnel): Unit {
    httpMux.lock()
    try {
        let addr = genAddr(bindAddress, port, allowLan)

        if (httpListener.isSome()) {
            let l = httpListener.getOrThrow()
            if (l.RawAddress() == addr) {
                return
            }
            l.Close()
            httpListener = None
        }

        if (portIsZero(addr)) {
            return
        }

        let (lOpt, errOpt) = http.New(addr, tunnel, Array<inbound.Addition>())
        if (errOpt.isSome()) {
            log.Errorln("Start HTTP server error: ${errOpt.getOrThrow().message}")
            return
        }
        httpListener = lOpt

        log.Infoln("HTTP proxy listening at: ${lOpt.getOrThrow().Address()}")
    } finally {
        httpMux.unlock()
    }
}

public func ReCreateSocks(port: Int64, tunnel: constant.Tunnel): Unit {
    socksMux.lock()
    try {
        let addr = genAddr(bindAddress, port, allowLan)

        var shouldTCPIgnore = false
        var shouldUDPIgnore = false

        if (socksListener.isSome()) {
            let l = socksListener.getOrThrow()
            if (l.RawAddress() != addr) {
                l.Close()
                socksListener = None
            } else {
                shouldTCPIgnore = true
            }
        }

        if (socksUDPListener.isSome()) {
            let l = socksUDPListener.getOrThrow()
            if (l.RawAddress() != addr) {
                l.Close()
                socksUDPListener = None
            } else {
                shouldUDPIgnore = true
            }
        }

        if (shouldTCPIgnore && shouldUDPIgnore) {
            return
        }

        if (portIsZero(addr)) {
            return
        }

        let (tcpOpt, tcpErr) = socks.New(addr, tunnel, Array<inbound.Addition>())
        if (tcpErr.isSome()) {
            log.Errorln("Start SOCKS server error: ${tcpErr.getOrThrow().message}")
            return
        }
        let tcpListener = tcpOpt.getOrThrow()

        let (udpOpt, udpErr) = socks.NewUDP(addr, tunnel, Array<inbound.Addition>())
        if (udpErr.isSome()) {
            tcpListener.Close()
            log.Errorln("Start SOCKS server error: ${udpErr.getOrThrow().message}")
            return
        }

        socksListener = tcpOpt
        socksUDPListener = udpOpt

        log.Infoln("SOCKS proxy listening at: ${tcpListener.Address()}")
    } finally {
        socksMux.unlock()
    }
}

public func ReCreateMixed(port: Int64, tunnel: constant.Tunnel): Unit {
    mixedMux.lock()
    try {
        let addr = genAddr(bindAddress, port, allowLan)

        var shouldTCPIgnore = false
        var shouldUDPIgnore = false

        if (mixedListener.isSome()) {
            let l = mixedListener.getOrThrow()
            if (l.RawAddress() != addr) {
                l.Close()
                mixedListener = None
            } else {
                shouldTCPIgnore = true
            }
        }

        if (mixedUDPLister.isSome()) {
            let l = mixedUDPLister.getOrThrow()
            if (l.RawAddress() != addr) {
                l.Close()
                mixedUDPLister = None
            } else {
                shouldUDPIgnore = true
            }
        }

        if (shouldTCPIgnore && shouldUDPIgnore) {
            return
        }

        if (portIsZero(addr)) {
            return
        }

        let (tcpOpt, tcpErr) = mixed.New(addr, tunnel, Array<inbound.Addition>())
        if (tcpErr.isSome()) {
            log.Errorln("Start Mixed(http+socks) server error: ${tcpErr.getOrThrow().message}")
            return
        }
        let tcpListener = tcpOpt.getOrThrow()

        let (udpOpt, udpErr) = socks.NewUDP(addr, tunnel, Array<inbound.Addition>())
        if (udpErr.isSome()) {
            tcpListener.Close()
            log.Errorln("Start Mixed(http+socks) server error: ${udpErr.getOrThrow().message}")
            return
        }

        mixedListener = tcpOpt
        mixedUDPLister = udpOpt

        log.Infoln("Mixed(http+socks) proxy listening at: ${tcpListener.Address()}")
    } finally {
        mixedMux.unlock()
    }
}

// PatchTunnel：按 tunnels 配置增量启停 tunnel 监听（上游 lo.Map/Union/Difference
// 展开为命令式差集运算）。key 形如 "addr/target/proxy"，TCP/UDP 分表。
public func PatchTunnel(tunnels: Array<LC.Tunnel>, tunnel: constant.Tunnel): Unit {
    tunnelMux.lock()
    try {
        let oldTCP = HashSet<String>()
        for (k in tunnelTCPListeners.keys()) {
            oldTCP.add(k)
        }
        let oldUDP = HashSet<String>()
        for (k in tunnelUDPListeners.keys()) {
            oldUDP.add(k)
        }

        let newTCP = HashSet<String>()
        let newUDP = HashSet<String>()
        for (t in tunnels) {
            for (network in t.Network) {
                let key = "${t.Address}/${t.Target}/${t.Proxy}"
                if (network == "tcp") {
                    newTCP.add(key)
                } else if (network == "udp") {
                    newUDP.add(key)
                }
            }
        }

        // 关闭旧且不在新
        let needCloseTCP = ArrayList<String>()
        for (k in oldTCP) {
            if (!newTCP.contains(k)) {
                needCloseTCP.add(k)
            }
        }
        for (k in needCloseTCP) {
            if (let Some(l) <- tunnelTCPListeners.get(k)) {
                l.Close()
            }
            tunnelTCPListeners.remove(k)
        }

        let needCloseUDP = ArrayList<String>()
        for (k in oldUDP) {
            if (!newUDP.contains(k)) {
                needCloseUDP.add(k)
            }
        }
        for (k in needCloseUDP) {
            if (let Some(l) <- tunnelUDPListeners.get(k)) {
                l.Close()
            }
            tunnelUDPListeners.remove(k)
        }

        // 新建新且不在旧
        let lc = inbound.NewListenConfig()
        let needCreateTCP = ArrayList<String>()
        for (k in newTCP) {
            if (!oldTCP.contains(k)) {
                needCreateTCP.add(k)
            }
        }
        for (k in needCreateTCP) {
            let parts = k.split("/")
            let (addr, target, proxy) = (parts[0], parts[1], parts[2])
            let (lOpt, errOpt) = LT.NewWithProxy(addr, target, proxy, lc, tunnel, Array<inbound.Addition>())
            if (errOpt.isSome()) {
                log.Errorln("Start tunnel ${target} error: ${errOpt.getOrThrow().message}")
                continue
            }
            tunnelTCPListeners.add(k, lOpt.getOrThrow())
            log.Infoln("Tunnel(tcp/${target}) proxy ${proxy} listening at: ${lOpt.getOrThrow().Address()}")
        }

        let needCreateUDP = ArrayList<String>()
        for (k in newUDP) {
            if (!oldUDP.contains(k)) {
                needCreateUDP.add(k)
            }
        }
        for (k in needCreateUDP) {
            let parts = k.split("/")
            let (addr, target, proxy) = (parts[0], parts[1], parts[2])
            let (lOpt, errOpt) = LT.NewUDPWithProxy(addr, target, proxy, lc, tunnel, Array<inbound.Addition>())
            if (errOpt.isSome()) {
                log.Errorln("Start tunnel ${target} error: ${errOpt.getOrThrow().message}")
                continue
            }
            tunnelUDPListeners.add(k, lOpt.getOrThrow())
            log.Infoln("Tunnel(udp/${target}) proxy ${proxy} listening at: ${lOpt.getOrThrow().Address()}")
        }
    } finally {
        tunnelMux.unlock()
    }
}

// PatchInboundListeners：按新配置增量启停入站监听器（上游 map 比对展开）。
public func PatchInboundListeners(newListenerMap: HashMap<String, constant.InboundListener>,
    tunnel: constant.Tunnel, dropOld: Bool): Unit {
    inboundMux.lock()
    try {
        for ((name, newListener) in newListenerMap) {
            if (let Some(oldListener) <- inboundListeners.get(name)) {
                if (!oldListener.Config().Equal(newListener.Config())) {
                    oldListener.Close()
                } else {
                    continue
                }
            }
            try {
                newListener.Listen(tunnel)
            } catch (e: Exception) {
                log.Errorln("Listener ${name} listen err: ${e.message}")
                continue
            }
            inboundListeners.add(name, newListener)
        }

        if (dropOld) {
            let toRemove = ArrayList<String>()
            for ((name, oldListener) in inboundListeners) {
                if (!newListenerMap.contains(name)) {
                    oldListener.Close()
                    toRemove.add(name)
                }
            }
            for (n in toRemove) {
                inboundListeners.remove(n)
            }
        }
    } finally {
        inboundMux.unlock()
    }
}

// === GetPorts（上游 GetPorts；ss/vmess 段 [-]）===

public func GetPorts(): Ports {
    var httpPort: Int64 = 0
    var socksPort: Int64 = 0
    var mixedPort: Int64 = 0

    if (httpListener.isSome()) {
        httpPort = addrPort(httpListener.getOrThrow().Address())
    }
    if (socksListener.isSome()) {
        socksPort = addrPort(socksListener.getOrThrow().Address())
    }
    if (mixedListener.isSome()) {
        mixedPort = addrPort(mixedListener.getOrThrow().Address())
    }

    return Ports(httpPort, socksPort, 0, 0, mixedPort)
}

// === [-] 桩区：redir/tproxy/tun/shadowsocks/vmess/tuic 监听器 ===
// 真实实现依赖 SO_ORIGINAL_DST/IP_TRANSPARENT//dev/net/tun/加密/TLS，
// 依赖组件到位后逐个放开；本段仅对齐 executor.ApplyConfig 调用面：
// 关闭语义（port 0/config 空/!Enable）静默通过，启用语义 Warnln 不支持。

var lastTunConf = LC.Tun() // 上游 LastTunConf（GetTunConf 兜底）

var redirListener: Option<redir.Listener> = None
let redirMux = Mutex()

// ReCreateRedir 重建 Redir 透明代理监听器（legacy redir-port）。
public func ReCreateRedir(port: Int64, tunnel: constant.Tunnel): Unit {
    redirMux.lock()
    try {
        match (redirListener) {
            case Some(old) =>
                old.Close()
                redirListener = None
            case None => ()
        }
        if (port == 0) {
            return
        }
        let (l, err) = redir.NewRedir("0.0.0.0:${port}", tunnel, Array<inbound.Addition>())
        if (err.isSome()) {
            log.Errorln("Start Redir server error: ${err.getOrThrow().message}")
            return
        }
        redirListener = l
    } finally {
        redirMux.unlock()
    }
}

var tproxyListener: Option<constant.Listener> = None
var tproxyUdpListener: Option<redir.UdpListener> = None
let tproxyMux = Mutex()

// ReCreateTProxy 重建 TProxy 透明代理监听器（legacy tproxy-port）。
public func ReCreateTProxy(port: Int64, tunnel: constant.Tunnel): Unit {
    tproxyMux.lock()
    try {
        match (tproxyListener) {
            case Some(old) =>
                old.Close()
                tproxyListener = None
            case None => ()
        }
        match (tproxyUdpListener) {
            case Some(old) =>
                old.Close()
                tproxyUdpListener = None
            case None => ()
        }
        if (port == 0) {
            return
        }
        let (ul, uerr) = redir.NewTproxyUdp("0.0.0.0:${port}", "0.0.0.0", port, tunnel,
            Array<inbound.Addition>())
        if (uerr.isSome()) {
            log.Warnln("Start TProxy UDP error: ${uerr.getOrThrow().message}")
        } else {
            tproxyUdpListener = ul
        }
        let (l, err) = redir.NewTproxy("0.0.0.0:${port}", tunnel, Array<inbound.Addition>())
        if (err.isSome()) {
            log.Errorln("Start TProxy server error: ${err.getOrThrow().message}")
            return
        }
        if (let Some(li) <- l) {
            tproxyListener = Some(li)
        }
    } finally {
        tproxyMux.unlock()
    }
}

// lastSsConfig/lastVmessConfig：上游 ports.ShadowSocksConfig/VmessConfig 的
// 回读承载（GetGeneral 读取）。
var lastSsConfig = ""
var lastVmessConfig = ""

// ssListener/ssMux：legacy ss-config 入站监听器（上游 closeSsListener/ssListener）。
var ssListener: Option<shadowsocks.Listener> = None
let ssMux = Mutex()

// ReCreateShadowSocks 重建 legacy ss-config 入站监听器（上游 listener.go 同名函数）。
public func ReCreateShadowSocks(shadowSocksConfig: String, tunnel: constant.Tunnel): Unit {
    ssMux.lock()
    try {
        match (ssListener) {
            case Some(old) =>
                old.Close()
                ssListener = None
            case None =>
                ()
        }
        lastSsConfig = shadowSocksConfig
        if (shadowSocksConfig == "") {
            return
        }
        let cfg = try {
            structure.Unmarshal<LC.ShadowsocksServer>(shadowSocksConfig)
        } catch (e: Exception) {
            log.Errorln("Parse ShadowSocks config error: ${e.message}")
            return
        }
        let (lOpt, err) = shadowsocks.New(cfg, inbound.NewListenConfig(), tunnel,
            Array<inbound.Addition>())
        if (err.isSome()) {
            log.Errorln("Start ShadowSocks server error: ${err.getOrThrow().message}")
            return
        }
        if (lOpt.isNone()) {
            return
        }
        let l = lOpt.getOrThrow()
        ssListener = Some(l)
        let addrs = ArrayList<String>()
        for (a in l.AddressList()) {
            addrs.add(a.toString())
        }
        log.Infoln("ShadowSocks proxy listening at: ${String.join(addrs.toArray(), delimiter: ",")}")
    } finally {
        ssMux.unlock()
    }
}

// GetSsConfig 返回最近一次 ReCreateShadowSocks 的配置（GetGeneral 回读）。
public func GetSsConfig(): String {
    return lastSsConfig
}

// ReCreateVmess 重建 Vmess 入站监听器（[-] 桩）。
public func ReCreateVmess(vmessConfig: String, tunnel: constant.Tunnel): Unit {
    lastVmessConfig = vmessConfig
    if (vmessConfig == "") {
        return
    }
    log.Warnln("Vmess listener is not supported yet (config ignored)")
}

// GetVmessConfig 返回最近一次 ReCreateVmess 的配置（GetGeneral 回读）。
public func GetVmessConfig(): String {
    return lastVmessConfig
}

var tuicListener: Option<constant.Listener> = None
let tuicMux = Mutex()

// ReCreateTuic 重建 Tuic 入站监听器。
public func ReCreateTuic(config: LC.TuicServer, tunnel: constant.Tunnel): Unit {
    tuicMux.lock()
    try {
        match (tuicListener) {
            case Some(old) =>
                old.Close()
                tuicListener = None
            case None => ()
        }
        if (!config.Enable) {
            return
        }
        let (l, err) = tuic.New(config, inbound.NewListenConfig(), tunnel,
            Array<inbound.Addition>())
        if (err.isSome()) {
            log.Errorln("Start Tuic server error: ${err.getOrThrow().message}")
            return
        }
        if (let Some(li) <- l) {
            tuicListener = Some(li)
        }
    } finally {
        tuicMux.unlock()
    }
}

// ReCreateTun 重建 Tun 监听器（M2e：FdTun + tunnel 路由）。
public func ReCreateTun(tunConf: LC.Tun, tunnel: constant.Tunnel): Unit {
    lastTunConf = tunConf
    recreateTunImpl(tunConf, tunnel)
}

// GetTunConf 返回 Tun 配置（[-] 桩：tunLister 恒 None，返回 LastTunConf）。
public func GetTunConf(): LC.Tun {
    return lastTunConf
}

// GetTuicConf 返回 Tuic 配置（[-] 桩：tuicListener 恒 None，返回 Enable=false）。
public func GetTuicConf(): LC.TuicServer {
    return LC.TuicServer()
}

// Cleanup 关闭 Tun 监听器（上游 closeTunListener）。
public func Cleanup(): Unit {
    cleanupTunImpl()
}

// === 内部工具（上游 portIsZero/genAddr）===

func portIsZero(addr: String): Bool {
    let hp = try {
        net.SplitHostPort(addr)
    } catch (_: Exception) {
        return true
    }
    if (hp.Port == "0" || hp.Port == "") {
        return true
    }
    return false
}

func genAddr(host: String, port: Int64, allowLan: Bool): String {
    if (allowLan) {
        if (host == "*") {
            return ":${port}"
        }
        return "${host}:${port}"
    }

    return "127.0.0.1:${port}"
}

// addrPort：从 "host:port" 提取端口，失败返回 0。
func addrPort(addr: String): Int64 {
    let hp = try {
        net.SplitHostPort(addr)
    } catch (_: Exception) {
        return 0
    }
    match (Int64.tryParse(hp.Port)) {
        case Some(v) =>
            v
        case None =>
            0
    }
}

package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/redir.go 与 tproxy.go（Linux TCP）。

import std.collection.ArrayList
import std.convert.*

import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_inbound.listener.redir
import mutsumi_log.log

public class RedirOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()

    public init() {
    }

    public func Name(): String {
        return this.Base.NameStr
    }

    public func Equal(config: constant.InboundConfig): Bool {
        match (config as ConfigStringer) {
            case Some(cs) => return this.ConfigString() == cs.ConfigString()
            case None => return false
        }
    }

    public func ConfigString(): String {
        return "redir{${this.Base.ConfigString()}}"
    }
}

public class TproxyOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()

    public init() {
    }

    public func Name(): String {
        return this.Base.NameStr
    }

    public func Equal(config: constant.InboundConfig): Bool {
        match (config as ConfigStringer) {
            case Some(cs) => return this.ConfigString() == cs.ConfigString()
            case None => return false
        }
    }

    public func ConfigString(): String {
        return "tproxy{${this.Base.ConfigString()}}"
    }
}

public class RedirLike <: constant.InboundListener {
    private let base: Base
    private let cfg: constant.InboundConfig
    private let tproxy: Bool
    private var listeners: ArrayList<redir.Listener> = ArrayList<redir.Listener>()
    private var udpListeners: ArrayList<redir.UdpListener> = ArrayList<redir.UdpListener>()

    init(base: Base, cfg: constant.InboundConfig, tproxy: Bool) {
        this.base = base
        this.cfg = cfg
        this.tproxy = tproxy
    }

    public func Config(): constant.InboundConfig {
        return this.cfg
    }

    public func Close(): Unit {
        for (l in this.listeners) {
            l.Close()
        }
        for (l in this.udpListeners) {
            l.Close()
        }
    }

    public func Address(): String {
        let parts = ArrayList<String>()
        for (l in this.listeners) {
            parts.add(l.Address())
        }
        return String.join(parts.toArray(), delimiter: ",")
    }

    public func Listen(tunnel: constant.Tunnel): Unit {
        for (part in this.base.RawAddress().split(",")) {
            let addr = part.trimAscii()
            if (addr.isEmpty()) {
                continue
            }
            let (l, err) = if (this.tproxy) {
                redir.NewTproxy(addr, tunnel, this.base.Additions())
            } else {
                redir.NewRedir(addr, tunnel, this.base.Additions())
            }
            if (err.isSome()) {
                throw err.getOrThrow()
            }
            if (let Some(li) <- l) {
                this.listeners.add(li)
            }
            if (this.tproxy) {
                let hp = net.SplitHostPort(addr)
                var host = hp.Host
                if (host == "") { host = "0.0.0.0" }
                if (let Some(port) <- Int64.tryParse(hp.Port)) {
                    let (ul, uerr) = redir.NewTproxyUdp(addr, host, port, tunnel,
                        this.base.Additions())
                    if (uerr.isSome()) {
                        log.Warnln("TPROXY UDP ${addr} unavailable: ${uerr.getOrThrow().message}")
                    } else if (let Some(u) <- ul) {
                        this.udpListeners.add(u)
                    }
                }
            }
        }
        log.Infoln("${if (this.tproxy) { "TPROXY" } else { "REDIR" }}[${this.base.Name()}] " +
            "proxy listening at: ${this.Address()}")
    }

    public func Name(): String {
        return this.base.Name()
    }

    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

public func NewRedir(options: RedirOption): RedirLike {
    return RedirLike(Base(options.Base), options, false)
}

public func NewTproxy(options: TproxyOption): RedirLike {
    return RedirLike(Base(options.Base), options, true)
}
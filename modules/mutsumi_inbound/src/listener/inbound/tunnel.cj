package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/tunnel.go。
// 差异：Close errors.Join → 日志；Network 为 ArrayList<String>（structure 解码）。

import std.collection.ArrayList

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.tunnel as LT
import mutsumi_log.log

public class TunnelOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["network"]
    public var Network: ArrayList<String> = ArrayList<String>()
    @Tag["target"]
    public var Target: String = ""

    public init() {
    }

    // Name implements C.InboundConfig
    public func Name(): String {
        return this.Base.NameStr
    }

    // Equal implements C.InboundConfig
    public func Equal(config: constant.InboundConfig): Bool {
        match (config as ConfigStringer) {
            case Some(cs) =>
                return this.ConfigString() == cs.ConfigString()
            case None =>
                return false
        }
    }

    public func ConfigString(): String {
        return "tunnel{${this.Base.ConfigString()},network=[${String.join(this.Network.toArray(), delimiter: ",")}],target=${this.Target}}"
    }
}

public class Tunnel <: constant.InboundListener {
    private let base: Base
    private let config: TunnelOption
    private let ttl = ArrayList<LT.Listener>()
    private let tul = ArrayList<LT.PacketConn>()

    init(options: TunnelOption) {
        this.base = Base(options.Base)
        this.config = options
    }

    // Config implements constant.InboundListener
    public func Config(): constant.InboundConfig {
        return this.config
    }

    // Close implements constant.InboundListener
    public func Close(): Unit {
        for (l in this.ttl) {
            l.Close()
        }
        for (l in this.tul) {
            l.Close()
        }
    }

    // Address implements constant.InboundListener
    public func Address(): String {
        let addrList = ArrayList<String>()
        for (l in this.ttl) {
            addrList.add("tcp://${l.Address()}")
        }
        for (l in this.tul) {
            addrList.add("udp://${l.Address()}")
        }
        return String.join(addrList.toArray(), delimiter: ",")
    }

    // Listen implements constant.InboundListener
    public func Listen(tunnel: constant.Tunnel): Unit {
        let lc = this.base.ListenConfig()
        for (addr in this.base.RawAddress().split(",")) {
            for (network in this.config.Network) {
                match (network) {
                    case "tcp" =>
                        let (ttl, err) = LT.NewWithProxy(addr, this.config.Target, this.base.config.SpecialProxy,
                            lc, tunnel, this.base.Additions())
                        if (err.isSome()) {
                            throw err.getOrThrow()
                        }
                        this.ttl.add(ttl.getOrThrow())
                    case "udp" =>
                        let (tul, err) = LT.NewUDPWithProxy(addr, this.config.Target, this.base.config.SpecialProxy,
                            lc, tunnel, this.base.Additions())
                        if (err.isSome()) {
                            throw err.getOrThrow()
                        }
                        this.tul.add(tul.getOrThrow())
                    case _ =>
                        log.Warnln("unknown network type: ${network}, passed")
                }
            }
        }
        log.Infoln("Tunnel[${this.base.Name()}](${this.config.Target})proxy listening at: ${this.Address()}")
    }

    // Name implements constant.InboundListener
    public func Name(): String {
        return this.base.Name()
    }

    // RawAddress implements constant.InboundListener
    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

public func NewTunnel(options: TunnelOption): Tunnel {
    return Tunnel(options)
}

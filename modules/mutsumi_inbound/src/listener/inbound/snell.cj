package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/snell.go（v1–v6）。
// 差异：restls/jls-config 两段 [-]（见 listener/snell/server.cj 头注释）；
// shadow-tls 自批 154-G 起接线。
// obfs-opts 是嵌套段（上游 tip 起，与出站同形），版本缺省 0 → v4 也在这里归一化，
// 因为归一化后的 Version 会进 ConfigString 参与 Equal 比较（重注入判定）。

import std.collection.ArrayList
import std.sort.sort

import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.snell
import mutsumi_log.log

// SnellObfsOption：simple-obfs 选项（inbound tag "obfs-opts"）。
public class SnellObfsOption {
    @Tag["mode,omitempty"]
    public var Mode: String = ""
    @Tag["host,omitempty"]
    public var Host: String = ""

    public init() {
    }

    public func ConfigString(): String {
        return "{mode=${this.Mode},host=${this.Host}}"
    }
}

public class SnellOption <: constant.InboundConfig & ConfigStringer {
    @Tag[",squash"]
    public var Base: BaseOption = BaseOption()
    @Tag["psk"]
    public var Psk: String = ""
    @Tag["version,omitempty"]
    public var Version: Int64 = 0
    @Tag["mode,omitempty"]
    public var Mode: String = ""
    @Tag["udp,omitempty"]
    public var UDP: Bool = false
    @Tag["obfs-opts,omitempty"]
    public var ObfsOpts: SnellObfsOption = SnellObfsOption()
    @Tag["shadow-tls,omitempty"]
    public var ShadowTLS: LC.ShadowTLS = LC.ShadowTLS()

    public init() {
    }

    public func Name(): String {
        return this.Base.NameStr
    }

    public func Equal(config: constant.InboundConfig): Bool {
        match (config as ConfigStringer) {
            case Some(cs) =>
                return this.ConfigString() == cs.ConfigString()
            case None =>
                return false
        }
    }

    public func ConfigString(): String {
        // shadow-tls 整段参与比较（对照 inbound/shadowsocks.cj 的 stls= 段）
        let hsKeys = ArrayList<String>()
        for (k in this.ShadowTLS.HandshakeForServerName.keys()) {
            hsKeys.add(k)
        }
        let hsKeyArr = hsKeys.toArray()
        sort(hsKeyArr)
        return "snell{${this.Base.ConfigString()},psk=${this.Psk}," +
            "version=${this.Version},mode=${this.Mode},udp=${this.UDP}," +
            "obfs-opts=${this.ObfsOpts.ConfigString()}," +
            "stls=${this.ShadowTLS.Enable}:${this.ShadowTLS.Version}:${this.ShadowTLS.Password}" +
            ":${this.ShadowTLS.Handshake.Dest}:${this.ShadowTLS.Handshake.Proxy}" +
            ":${this.ShadowTLS.StrictMode}:${this.ShadowTLS.WildcardSNI}" +
            ":${this.ShadowTLS.Users.size}:${String.join(hsKeyArr, delimiter: ",")}}"
    }
}

public class Snell <: constant.InboundListener {
    private let base: Base
    private let config: SnellOption
    private var l: Option<snell.Listener> = None

    init(options: SnellOption) {
        this.base = Base(options.Base)
        this.config = options
    }

    public func Config(): constant.InboundConfig {
        return this.config
    }

    public func Close(): Unit {
        match (this.l) {
            case Some(li) =>
                li.Close()
            case None =>
                ()
        }
    }

    public func Address(): String {
        let addrList = ArrayList<String>()
        match (this.l) {
            case Some(li) =>
                for (addr in li.AddressList()) {
                    addrList.add(addr.toString())
                }
            case None =>
                ()
        }
        return String.join(addrList.toArray(), delimiter: ",")
    }

    public func Listen(tunnel: constant.Tunnel): Unit {
        let vs = LC.SnellServer()
        vs.Enable = true
        vs.Listen = this.base.RawAddress()
        vs.Psk = this.config.Psk
        vs.Version = this.config.Version
        vs.Mode = this.config.Mode
        vs.ObfsMode = this.config.ObfsOpts.Mode
        vs.ObfsHost = this.config.ObfsOpts.Host
        vs.Udp = this.config.UDP
        vs.ShadowTLS = this.config.ShadowTLS
        let (li, err) = snell.New(vs, this.base.ListenConfig(), tunnel, this.base.Additions())
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        this.l = li
        log.Infoln("Snell[${this.base.Name()}] proxy listening at: ${this.Address()}")
    }

    public func Name(): String {
        return this.base.Name()
    }

    public func RawAddress(): String {
        return this.base.RawAddress()
    }
}

// NewSnell：对照上游 inbound.NewSnell——版本缺省 0 → v4（写回 option，故参与 Equal），
// 越界版本在入站构造期即拒绝（与 listener/snell/server.cj 的 New 同文案）。
public func NewSnell(options: SnellOption): Snell {
    if (options.Version == 0) {
        options.Version = 4
    }
    if (options.Version < 1 || options.Version > 6) {
        throw IllegalArgumentException("snell inbound version ${options.Version} is not supported")
    }
    return Snell(options)
}
package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/base.go。
// 差异：
//   - Go BaseOption 内嵌 + 接口提升；Cangjie 组合 + 显式委托（squash 由
//     structure 解码器 @Tag[",squash"] 支持）；
//   - optionToString（json.Marshal）→ 各 Option 类实现 ConfigString() 规范串
//     （Equal 比较用，含类型前缀防跨类型误判）；
//   - Close 的 errors.Join 返回值 → constant.InboundListener.Close 为 Unit，
//     错误仅记日志。

import std.collection.ArrayList

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.utils
import mutsumi_schema.common.json.Tag
import mutsumi_contract.constant

// ConfigStringer：Equal 比较所需的规范串协议。
public interface ConfigStringer {
    func ConfigString(): String
}

// BaseOption：listener 通用选项（对齐 Go BaseOption，inbound tag）。
public class BaseOption <: constant.InboundConfig & ConfigStringer {
    @Tag["name"]
    public var NameStr: String = ""
    @Tag["listen,omitempty"]
    public var Listen: String = ""
    @Tag["port,omitempty"]
    public var Port: String = ""
    @Tag["rule,omitempty"]
    public var SpecialRules: String = ""
    @Tag["proxy,omitempty"]
    public var SpecialProxy: String = ""
    @Tag["routing-mark,omitempty"]
    public var RoutingMark: Int64 = 0

    public init() {
    }

    // Name implements C.InboundConfig
    public func Name(): String {
        return this.NameStr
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
        return "base{name=${this.NameStr},listen=${this.Listen},port=${this.Port},rule=${this.SpecialRules},proxy=${this.SpecialProxy},routing-mark=${this.RoutingMark}}"
    }

    public func Additions(): Array<inbound.Addition> {
        return [
            inbound.WithInName(this.NameStr),
            inbound.WithSpecialRules(this.SpecialRules),
            inbound.WithSpecialProxy(this.SpecialProxy)
        ]
    }

    public func ListenConfig(): constant.InboundListenConfig {
        let lc = inbound.NewListenConfig()
        lc.SetRouteMark(Int32(this.RoutingMark))
        return lc
    }
}

// Base：InboundListener 的公共实现（组合进 Socks/HTTP/Mixed/Tunnel）。
public class Base {
    let config: BaseOption
    let name: String
    let specialRules: String
    let listenAddr: netip.Addr
    let ports: utils.IntRanges<UInt16>

    public init(options: BaseOption) {
        if (options.Listen == "") {
            options.Listen = "0.0.0.0"
        }
        let addrOpt = netip.ParseAddr(options.Listen)
        if (addrOpt.isNone()) {
            throw Exception("invalid listen address ${options.Listen}")
        }
        this.config = options
        this.name = options.NameStr
        this.listenAddr = addrOpt.getOrThrow().Unmap()
        this.specialRules = options.SpecialRules
        this.ports = utils.NewUInt16Ranges(options.Port)
    }

    // Config implements constant.InboundListener
    public func Config(): constant.InboundConfig {
        return this.config
    }

    // Address implements constant.InboundListener
    public func Address(): String {
        return this.RawAddress()
    }

    // Close implements constant.InboundListener
    public func Close(): Unit {
    }

    // Name implements constant.InboundListener
    public func Name(): String {
        return this.name
    }

    // RawAddress implements constant.InboundListener
    public func RawAddress(): String {
        if (this.ports.isEmpty()) {
            return net.JoinHostPort(this.listenAddr.toString(), "0")
        }
        let address = ArrayList<String>()
        this.ports.Range({ port: UInt16 =>
            address.add(net.JoinHostPort(this.listenAddr.toString(), "${Int64(port)}"))
            return true
        })
        return String.join(address.toArray(), delimiter: ",")
    }

    // Listen implements constant.InboundListener
    public func Listen(tunnel: constant.Tunnel): Unit {
    }

    public func Additions(): Array<inbound.Addition> {
        return this.config.Additions()
    }

    public func ListenConfig(): constant.InboundListenConfig {
        return this.config.ListenConfig()
    }
}

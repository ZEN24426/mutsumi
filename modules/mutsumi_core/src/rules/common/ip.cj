package mutsumi_core.rules.common

// 对齐 mihomo rules/common/{ipcidr,ipsuffix}.go。

import mutsumi_base.common.netip
import mutsumi_contract.constant

// === IPCIDR / SrcIPCIDR ===

public class IPCIDR <: constant.Rule {
    private let ipnet: netip.Prefix
    private let adapterV: String
    private let isSourceIP: Bool
    private let noResolveIP: Bool

    public init(s: String, adapter: String, isSourceIP: Bool, noResolve: Bool) {
        let p = netip.ParsePrefix(s)
        if (p.isNone()) {
            throw IllegalArgumentException("payloadRule error")
        }
        this.ipnet = p.getOrThrow()
        this.adapterV = adapter
        this.isSourceIP = isSourceIP
        this.noResolveIP = noResolve
    }

    public func RuleType(): constant.RuleType {
        if (isSourceIP) {
            return constant.RuleType.SrcIPCIDR
        }
        return constant.RuleType.IPCIDR
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        if (!noResolveIP && !isSourceIP && helper.ResolveIP.isSome()) {
            helper.ResolveIP.getOrThrow()()
        }

        var ip = metadata.DstIP
        if (isSourceIP) {
            ip = metadata.SrcIP
        }
        return (ip.IsValid() && ipnet.Contains(ip.WithZone("")), adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return ipnet.toString()
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

// === IPSuffix / SrcIPSuffix ===

public class IPSuffix <: constant.Rule {
    private let ipBytes: Array<Byte>
    private let bits: Int64
    private let payloadV: String
    private let adapterV: String
    private let isSourceIP: Bool
    private let noResolveIP: Bool

    public init(payload: String, adapter: String, isSrc: Bool, noResolveIP: Bool) {
        let p = netip.ParsePrefix(payload)
        if (p.isNone()) {
            throw IllegalArgumentException("payloadRule error")
        }
        let ipnet = p.getOrThrow()
        this.payloadV = payload
        this.ipBytes = ipnet.addr.AsSlice()
        this.bits = ipnet.Bits()
        this.adapterV = adapter
        this.isSourceIP = isSrc
        this.noResolveIP = noResolveIP
    }

    public func RuleType(): constant.RuleType {
        if (isSourceIP) {
            return constant.RuleType.SrcIPSuffix
        }
        return constant.RuleType.IPSuffix
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        if (!noResolveIP && !isSourceIP && helper.ResolveIP.isSome()) {
            helper.ResolveIP.getOrThrow()()
        }

        var ip = metadata.DstIP
        if (isSourceIP) {
            ip = metadata.SrcIP
        }

        let mIPBytes = ip.AsSlice()
        if (ipBytes.size != mIPBytes.size) {
            return (false, "")
        }

        let size = mIPBytes.size
        let bits = this.bits

        var i = bits / 8
        while (i > 0) {
            if (ipBytes[size - i] != mIPBytes[size - i]) {
                return (false, "")
            }
            i -= 1
        }

        if (bits % 8 != 0) {
            let shift: UInt8 = UInt8(8 - bits % 8)
            let idx = size - bits / 8 - 1
            if (UInt8(ipBytes[idx]) << shift != UInt8(mIPBytes[idx]) << shift) {
                return (false, "")
            }
        }

        return (true, adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return payloadV
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

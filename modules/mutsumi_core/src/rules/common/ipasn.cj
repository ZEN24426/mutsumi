package mutsumi_core.rules.common

// 对齐 mihomo rules/common/ipasn.go：IP-ASN/SrcIP-ASN 规则。

import mutsumi_core.component.geodata
import mutsumi_core.component.mmdb
import mutsumi_contract.constant
import mutsumi_log.log.Errorln

public class IPASN <: constant.Rule {
    private let asn: String
    private let adapterV: String
    private let noResolveIP: Bool
    private let isSourceIP: Bool

    init(asn: String, adapter: String, isSrc: Bool, noResolveIP: Bool) {
        this.asn = asn
        this.adapterV = adapter
        this.noResolveIP = noResolveIP
        this.isSourceIP = isSrc
    }

    public func RuleType(): constant.RuleType {
        if (isSourceIP) {
            return constant.RuleType.SrcIPASN
        }
        return constant.RuleType.IPASN
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        if (!noResolveIP && !isSourceIP && helper.ResolveIP.isSome()) {
            helper.ResolveIP.getOrThrow()()
        }
        var ip = metadata.DstIP
        if (isSourceIP) {
            ip = metadata.SrcIP
        }
        if (!ip.IsValid()) {
            return (false, "")
        }
        let (asn, aso) = mmdb.ASNInstance().LookupASN(ip.AsSlice())
        if (isSourceIP) {
            metadata.SrcIPASN = asn + " " + aso
        } else {
            metadata.DstIPASN = asn + " " + aso
        }
        return (this.asn == asn, adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return asn
    }

    public func GetASN(): String {
        return asn
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

// NewIPASN 对齐 NewIPASN（失败抛异常）。
public func NewIPASN(asn: String, adapter: String, isSrc: Bool, noResolveIP: Bool): IPASN {
    match (geodata.InitASN()) {
        case Some(err) =>
            Errorln("can't initial ASN: ${err.message}")
            throw err
        case None =>
            ()
    }
    return IPASN(asn, adapter, isSrc, noResolveIP)
}

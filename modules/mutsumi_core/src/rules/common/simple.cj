package mutsumi_core.rules.common

// 对齐 mihomo rules/common/{port,dscp,uid,network_type,in_name,in_type,in_user,rematch_name}.go。

import std.collection.ArrayList
import std.convert.*

import mutsumi_base.common.utils.{IntRanges, NewIntRanges, ToUpper}
import mutsumi_contract.constant
import mutsumi_log.log.Warnln

// === Port（SrcPort/DstPort/InPort） ===

public class Port <: constant.Rule {
    private let adapterV: String
    private let portV: String
    private let ruleTypeV: constant.RuleType
    private let portRangesV: IntRanges<UInt16>

    public init(port: String, adapter: String, ruleType: constant.RuleType) {
        let ranges = NewIntRanges<UInt16>(port) { s =>
            UInt16.tryParse(s)
        }
        if (ranges.isEmpty()) {
            throw IllegalArgumentException("payloadRule error")
        }
        this.adapterV = adapter
        this.portV = port
        this.ruleTypeV = ruleType
        this.portRangesV = ranges
    }

    public func RuleType(): constant.RuleType {
        return ruleTypeV
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        var targetPort = metadata.DstPort
        if (ruleTypeV == constant.RuleType.InPort) {
            targetPort = metadata.InPort
        } else if (ruleTypeV == constant.RuleType.SrcPort) {
            targetPort = metadata.SrcPort
        }
        return (portRangesV.Check(targetPort), adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return portV
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

// === DSCP ===

public class DSCP <: constant.Rule {
    private let rangesV: IntRanges<UInt8>
    private let payloadV: String
    private let adapterV: String

    public init(dscp: String, adapter: String) {
        let ranges = NewIntRanges<UInt8>(dscp) { s =>
            UInt8.tryParse(s)
        }
        for (r in ranges.Segments()) {
            if (r.End() > 63) {
                throw IllegalArgumentException("DSCP couldn't be negative or exceed 63")
            }
        }
        this.payloadV = dscp
        this.rangesV = ranges
        this.adapterV = adapter
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.DSCP
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        return (rangesV.Check(metadata.DSCP), adapterV)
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

// === Uid ===

public class Uid <: constant.Rule {
    private let uidsV: IntRanges<UInt32>
    private let oUidV: String
    private let adapterV: String

    public init(oUid: String, adapter: String) {
        // 对齐 GOOS 限制：目标平台 HarmonyOS（linux 内核）支持
        let ranges = NewIntRanges<UInt32>(oUid) { s =>
            UInt32.tryParse(s)
        }
        if (ranges.isEmpty()) {
            throw IllegalArgumentException("payloadRule error")
        }
        this.adapterV = adapter
        this.oUidV = oUid
        this.uidsV = ranges
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.Uid
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        if (helper.FindProcess.isSome()) {
            helper.FindProcess.getOrThrow()()
        }
        if (metadata.Uid != 0) {
            if (uidsV.Check(metadata.Uid)) {
                return (true, adapterV)
            }
        }
        Warnln("[UID] could not get uid from ${metadata.toString()}")
        return (false, "")
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return oUidV
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

// === NetworkType ===

public class NetworkType <: constant.Rule {
    private let networkV: constant.NetWork
    private let adapterV: String

    public init(network: String, adapter: String) {
        this.adapterV = adapter
        match (ToUpper(network)) {
            case "TCP" =>
                this.networkV = constant.NetWork.TCP
            case "UDP" =>
                this.networkV = constant.NetWork.UDP
            case _ =>
                throw IllegalArgumentException("unsupported network type, only TCP/UDP")
        }
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.Network
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        return (networkV == metadata.NetWork, adapterV)
    }

    public func Adapter(): String {
        return adapterV
    }

    public func Payload(): String {
        return networkV.toString()
    }

    public func ProviderNames(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

// === InName ===

public class InName <: constant.Rule {
    private let namesV: Array<String>
    private let adapterV: String
    private let payloadV: String

    public init(iNames: String, adapter: String) {
        let names = splitNonEmpty(iNames)
        this.namesV = names[0]
        this.adapterV = adapter
        this.payloadV = iNames
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        for (name in namesV) {
            if (metadata.InName == name) {
                return (true, adapterV)
            }
        }
        return (false, "")
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.InName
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

// === InType ===

public class InType <: constant.Rule {
    private let typesV: Array<constant.Type>
    private let adapterV: String
    private let payloadV: String

    public init(iTypes: String, adapter: String) {
        let parts = splitNonEmpty(iTypes)
        let tps = ArrayList<constant.Type>()
        for (tp in parts[0]) {
            let utp = ToUpper(tp)
            if (utp == "SOCKS") {
                tps.add(constant.ParseType("SOCKS4"))
                tps.add(constant.ParseType("SOCKS5"))
            } else {
                // 无 CheckProxyType：ParseType 未知类型直接抛异常，这里转译错误信息（对齐 Go 报错文案）
                try {
                    tps.add(constant.ParseType(utp))
                } catch (e: Exception) {
                    throw IllegalArgumentException("unsupported in type: ${utp}")
                }
            }
        }
        this.typesV = tps.toArray()
        this.adapterV = adapter
        this.payloadV = ToUpper(iTypes)
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        for (tp in typesV) {
            if (metadata.Type == tp) {
                return (true, adapterV)
            }
        }
        return (false, "")
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.InType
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

// === InUser ===

public class InUser <: constant.Rule {
    private let usersV: Array<String>
    private let adapterV: String
    private let payloadV: String

    public init(iUsers: String, adapter: String) {
        let users = splitNonEmpty(iUsers)
        this.usersV = users[0]
        this.adapterV = adapter
        this.payloadV = iUsers
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        for (user in usersV) {
            if (metadata.InUser == user) {
                return (true, adapterV)
            }
        }
        return (false, "")
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.InUser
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

// === RematchName ===

public class RematchName <: constant.Rule {
    private let namesV: Array<String>
    private let adapterV: String
    private let payloadV: String

    public init(iNames: String, adapter: String) {
        let names = splitNonEmpty(iNames)
        this.namesV = names[0]
        this.adapterV = adapter
        this.payloadV = iNames
    }

    public func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): (Bool, String) {
        for (name in namesV) {
            if (metadata.RematchName == name) {
                return (true, adapterV)
            }
        }
        return (false, "")
    }

    public func RuleType(): constant.RuleType {
        return constant.RuleType.RematchName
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

// splitNonEmpty：按 '/' 切分并去除空白；空段抛错。
func splitNonEmpty(s: String): (Array<String>, Bool) {
    let parts = s.split("/")
    let out = ArrayList<String>()
    for (p in parts) {
        let t = trimSpaces(p)
        if (t.size == 0) {
            throw IllegalArgumentException("in name/user/type couldn't be empty")
        }
        out.add(t)
    }
    return (out.toArray(), true)
}

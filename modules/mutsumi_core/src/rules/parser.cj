package mutsumi_core.rules

// 对齐 mihomo rules/parser.go：ParseRule 规则类型全分发。

import std.collection.HashMap

import mutsumi_contract.constant
import mutsumi_core.rules.common as RC
import mutsumi_core.rules.logic
import mutsumi_core.rules.provider as RP

public func ParseRule(tp: String, payload: String, target: String, params: Array<String>,
    subRules: HashMap<String, Array<constant.Rule>>): constant.Rule {
    if (tp != "MATCH" && payload == "") { // only MATCH allowed doesn't contain payload
        throw IllegalArgumentException("missing subsequent parameters: ${tp}")
    }

    match (tp) {
        case "DOMAIN" =>
            return RC.Domain(payload, target)
        case "DOMAIN-SUFFIX" =>
            return RC.DomainSuffix(payload, target)
        case "DOMAIN-KEYWORD" =>
            return RC.DomainKeyword(payload, target)
        case "DOMAIN-REGEX" =>
            return RC.DomainRegex(payload, target)
        case "DOMAIN-WILDCARD" =>
            return RC.DomainWildcard(payload, target)
        case "GEOSITE" =>
            return RC.NewGEOSITE(payload, target)
        case "GEOIP" =>
            return newGeoip(payload, target, params)
        case "SRC-GEOIP" =>
            return RC.NewGEOIP(payload, target, true, true)
        case "IP-ASN" =>
            return newIpAsn(payload, target, params)
        case "SRC-IP-ASN" =>
            return RC.NewIPASN(payload, target, true, true)
        case "IP-CIDR" | "IP-CIDR6" =>
            return newIpCidr(payload, target, params)
        case "SRC-IP-CIDR" =>
            return RC.IPCIDR(payload, target, true, true)
        case "IP-SUFFIX" =>
            return newIpSuffix(payload, target, params)
        case "SRC-IP-SUFFIX" =>
            return RC.IPSuffix(payload, target, true, true)
        case "SRC-PORT" =>
            return RC.Port(payload, target, constant.RuleType.SrcPort)
        case "DST-PORT" =>
            return RC.Port(payload, target, constant.RuleType.DstPort)
        case "IN-PORT" =>
            return RC.Port(payload, target, constant.RuleType.InPort)
        case "DSCP" =>
            return RC.DSCP(payload, target)
        case "PROCESS-NAME" =>
            return RC.Process(payload, target, constant.RuleType.ProcessName)
        case "PROCESS-PATH" =>
            return RC.Process(payload, target, constant.RuleType.ProcessPath)
        case "PROCESS-NAME-REGEX" =>
            return RC.Process(payload, target, constant.RuleType.ProcessNameRegex)
        case "PROCESS-PATH-REGEX" =>
            return RC.Process(payload, target, constant.RuleType.ProcessPathRegex)
        case "PROCESS-NAME-WILDCARD" =>
            return RC.Process(payload, target, constant.RuleType.ProcessNameWildcard)
        case "PROCESS-PATH-WILDCARD" =>
            return RC.Process(payload, target, constant.RuleType.ProcessPathWildcard)
        case "NETWORK" =>
            return RC.NetworkType(payload, target)
        case "UID" =>
            return RC.Uid(payload, target)
        case "IN-TYPE" =>
            return RC.InType(payload, target)
        case "IN-USER" =>
            return RC.InUser(payload, target)
        case "IN-NAME" =>
            return RC.InName(payload, target)
        case "REMATCH-NAME" =>
            return RC.RematchName(payload, target)
        case "SUB-RULE" =>
            return logic.Logic.NewSubRule(payload, target, subRules, ParseRule)
        case "AND" =>
            return logic.Logic.NewAND(payload, target, ParseRule)
        case "OR" =>
            return logic.Logic.NewOR(payload, target, ParseRule)
        case "NOT" =>
            return logic.Logic.NewNOT(payload, target, ParseRule)
        case "RULE-SET" =>
            return newRuleSet(payload, target, params)
        case "MATCH" =>
            return RC.MatchRule(target)
        case _ =>
            throw IllegalArgumentException("unsupported rule type: ${tp}")
    }
}

// 三参规则构造辅助（match 臂不支持 => {} 块语法，提取函数承载多语句）。
func newIpCidr(payload: String, target: String, params: Array<String>): constant.Rule {
    let (isSrc, noResolve) = RC.ParseParams(params)
    return RC.IPCIDR(payload, target, isSrc, noResolve)
}

func newGeoip(payload: String, target: String, params: Array<String>): constant.Rule {
    let (isSrc, noResolve) = RC.ParseParams(params)
    return RC.NewGEOIP(payload, target, isSrc, noResolve)
}

func newIpAsn(payload: String, target: String, params: Array<String>): constant.Rule {
    let (isSrc, noResolve) = RC.ParseParams(params)
    return RC.NewIPASN(payload, target, isSrc, noResolve)
}

func newIpSuffix(payload: String, target: String, params: Array<String>): constant.Rule {
    let (isSrc, noResolve) = RC.ParseParams(params)
    return RC.IPSuffix(payload, target, isSrc, noResolve)
}

func newRuleSet(payload: String, target: String, params: Array<String>): constant.Rule {
    let (isSrc, noResolve) = RC.ParseParams(params)
    return RP.RuleSet(payload, target, isSrc, noResolve)
}

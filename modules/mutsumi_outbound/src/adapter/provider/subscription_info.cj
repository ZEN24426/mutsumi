package mutsumi_outbound.adapter.provider

// 对照 mihomo adapter/provider/subscription_info.go。
// 差异：strconv ParseInt/ParseFloat → Int64.parse/Float64.parse + try/catch。

import std.convert.*

import mutsumi_log.log.Warnln

public class SubscriptionInfo {
    public var Upload: Int64 = 0
    public var Download: Int64 = 0
    public var Total: Int64 = 0
    public var Expire: Int64 = 0

    public init() {
    }
}

public func NewSubscriptionInfo(userinfo: String): SubscriptionInfo {
    let si = SubscriptionInfo()
    let cleaned = userinfo.toAsciiLower().replace(" ", "")

    for (field in cleaned.split(";")) {
        let eq = field.indexOf("=")
        if (eq.isNone()) {
            continue
        }
        let i = eq.getOrThrow()
        let name = field[0..i]
        let value = field[(i + 1)..field.size]

        let pv = parseValue(value)
        if (pv.isNone()) {
            Warnln("[Provider] get subscription-userinfo: failed to parse value '${value}'")
            continue
        }
        let intValue = pv.getOrThrow()

        match (name) {
            case "upload" =>
                si.Upload = intValue
            case "download" =>
                si.Download = intValue
            case "total" =>
                si.Total = intValue
            case "expire" =>
                si.Expire = intValue
            case _ =>
                ()
        }
    }
    return si
}

func parseValue(value: String): Option<Int64> {
    let iv = Int64.tryParse(value)
    if (iv.isSome()) {
        return iv
    }
    let fv = Float64.tryParse(value)
    if (fv.isSome()) {
        return Some(Int64(fv.getOrThrow()))
    }
    return None
}

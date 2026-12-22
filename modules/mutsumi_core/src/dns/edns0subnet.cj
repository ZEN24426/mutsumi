// EDNS0 Client Subnet 注入（对照 mihomo dns/edns0_subnet.go）
package mutsumi_core.dns

import mutsumi_base.common.dnsmsg
import mutsumi_base.common.netip
import std.collection.ArrayList

// SetEdns0Subnet 向 message 注入/覆盖 EDNS0 Client Subnet；override=false 且已存在时返回 false 不修改
public func SetEdns0Subnet(message: dnsmsg.Msg, clientSubnet: netip.Prefix, override: Bool): Bool {
    var optRecord: Option<dnsmsg.OPT> = None
    var subnetOption: Option<dnsmsg.EDNS0_SUBNET> = None

    // 对照 Go：optRecord/subnetOption 每轮迭代都被重新赋值
    // （非 OPT 记录会把 optRecord 置回 nil，非 SUBNET 选项会把 subnetOption 置回 nil）
    var found = false
    for (record in message.Extra) {
        optRecord = record as dnsmsg.OPT
        if (let Some(opt) <- optRecord) {
            for (option in opt.Option) {
                subnetOption = option as dnsmsg.EDNS0_SUBNET
                if (subnetOption.isSome()) {
                    if (!override) {
                        return false
                    }
                    found = true
                    break
                }
            }
        }
        if (found) {
            break
        }
    }
    if (optRecord.isNone()) {
        let opt = dnsmsg.OPT()
        opt.Hdr = dnsmsg.RR_Header(".", dnsmsg.TypeOPT, 0, 0)
        message.Extra.add(opt)
        optRecord = Some(opt)
    }
    if (subnetOption.isNone()) {
        let subnet = dnsmsg.EDNS0_SUBNET()
        optRecord.getOrThrow().Option.add(subnet)
        subnetOption = Some(subnet)
    }
    let subnet = subnetOption.getOrThrow()
    subnet.Code = dnsmsg.EDNS0SUBNET
    if (clientSubnet.addr.Is4()) {
        subnet.Family = 1
    } else {
        subnet.Family = 2
    }
    subnet.SourceNetmask = UInt8(clientSubnet.Bits())
    // 对照 Go AsSlice()：v4 存 4 字节、v6 存 16 字节
    if (clientSubnet.addr.Is4()) {
        subnet.Address = clientSubnet.addr.As4()
    } else {
        subnet.Address = clientSubnet.addr.As16()
    }
    return true
}

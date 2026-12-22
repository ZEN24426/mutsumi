package mutsumi_inbound.adapter.inbound

// 对齐 mihomo adapter/inbound/util.go。
// 批 178：parseSocksAddr / trimFQDN 已下沉 `transport/socks5/metadata.cj`（边 3），本件只剩
// HTTP 形状与网段判定两件。
// 差异：parseHTTPAddr 上游收 *http.Request（net/http 依赖），MiaoMeng 无
// http 栈 [-]，改为收 host/port 两个文本参数（调用侧 listener/http 自行从
// 请求行/URL 提取）；其余语义（FQDN 尾点裁剪、默认端口 80、SetRemoteAddress）一致。

import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5



// parseHTTPAddr：host/port → Metadata（上游收 http.Request 的适配版）。
public func parseHTTPAddr(host: String, port: String): constant.Metadata {
    var portV = port
    if (portV == "") {
        portV = "80"
    }

    // trim FQDN (#737)
    let metadata = constant.Metadata()
    metadata.SetRemoteAddress(net.JoinHostPort(socks5.trimFQDN(host), portV))
    return metadata
}

func prefixesContains(prefixes: Array<netip.Prefix>, addr: netip.Addr): Bool {
    if (prefixes.size == 0) {
        return false
    }
    if (!addr.IsValid()) {
        return false
    }
    let a = addr.Unmap() // Prefix.Contains 对带 zone 的 IPv6 返回 false，此处统一剥离
    for (prefix in prefixes) {
        if (prefix.Contains(a)) {
            return true
        }
    }
    return false
}

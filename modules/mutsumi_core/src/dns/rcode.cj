// RCode 客户端（对照 mihomo dns/rcode.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg

// NewRCodeClient 按 addr 构造固定 RCode 应答客户端
public func NewRCodeClient(addr: String): RcodeClient {
    let rcode: Int64 = match (addr) {
        case "success" => dnsmsg.RcodeSuccess
        case "format_error" => dnsmsg.RcodeFormatError
        case "server_failure" => dnsmsg.RcodeServerFailure
        case "name_error" => dnsmsg.RcodeNameError
        case "not_implemented" => dnsmsg.RcodeNotImplemented
        case "refused" => dnsmsg.RcodeRefused
        case _ => throw Exception("unsupported RCode type: ${addr}")
    }
    return RcodeClient(rcode, "rcode://" + addr)
}

public class RcodeClient <: DnsClient {
    public let rcode: Int64
    public let addr: String

    public init(rcode: Int64, addr: String) {
        this.rcode = rcode
        this.addr = addr
    }

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        m.Response = true
        m.Rcode = rcode
        return (Some(m), None)
    }

    public func Address(): String {
        return addr
    }

    public func ResetConnection(): Unit {}
}

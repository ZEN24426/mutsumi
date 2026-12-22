// Tailscale DNS 客户端注册表（对照 mihomo dns/tailscale.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import std.collection.HashMap
import std.sync.{AtomicInt64, Mutex}

// TailscaleResolverEntry 注册表条目（id 用于注销时的一致性校验）
class TailscaleResolverEntry {
    let id: Int64
    let client: DnsClient

    init(id: Int64, client: DnsClient) {
        this.id = id
        this.client = client
    }
}

let tailscaleResolverID: AtomicInt64 = AtomicInt64(0)
let tailscaleResolverMu: Mutex = Mutex()
let tailscaleResolvers: HashMap<String, TailscaleResolverEntry> = HashMap<String, TailscaleResolverEntry>()

// RegisterTailscaleDnsClient 注册 Tailscale DNS 客户端，返回注销闭包
public func RegisterTailscaleDnsClient(name: String, client: DnsClient): () -> Unit {
    let id = tailscaleResolverID.fetchAdd(1)
    tailscaleResolverMu.lock()
    tailscaleResolvers.add(name, TailscaleResolverEntry(id, client))
    tailscaleResolverMu.unlock()

    return { =>
        tailscaleResolverMu.lock()
        match (tailscaleResolvers.get(name)) {
            case Some(entry) =>
                if (entry.id == id) {
                    tailscaleResolvers.remove(name)
                }
            case None =>
                ()
        }
        tailscaleResolverMu.unlock()
    }
}

// TailscaleClient 按 name 转发到已注册的 Tailscale DNS 客户端
public class TailscaleClient <: DnsClient {
    let name: String

    init(name: String) {
        this.name = name
    }

    public func Address(): String {
        return "tailscale://" + name
    }

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        tailscaleResolverMu.lock()
        let entry = tailscaleResolvers.get(name)
        tailscaleResolverMu.unlock()
        match (entry) {
            case Some(e) =>
                return e.client.ExchangeContext(ctx, m)
            case None =>
                return (None, Some(Exception("proxy \"${name}\" does not provide Tailscale DNS")))
        }
    }

    public func ResetConnection(): Unit {}
}

// NewTailscaleClient 对照 Go newTailscaleClient
public func NewTailscaleClient(name: String): TailscaleClient {
    return TailscaleClient(name)
}

// EasyTier DNS 客户端注册表（对照 mihomo dns/easytier.go）
package mutsumi_core.dns

import mutsumi_base.common.context
import mutsumi_base.common.dnsmsg
import std.collection.HashMap
import std.sync.{AtomicInt64, Mutex}

// EasyTierResolverEntry 注册表条目（id 用于注销时的一致性校验）
class EasyTierResolverEntry {
    let id: Int64
    let client: DnsClient

    init(id: Int64, client: DnsClient) {
        this.id = id
        this.client = client
    }
}

let easyTierResolverID: AtomicInt64 = AtomicInt64(0)
let easyTierResolverMu: Mutex = Mutex()
let easyTierResolvers: HashMap<String, EasyTierResolverEntry> = HashMap<String, EasyTierResolverEntry>()

// RegisterEasyTierDnsClient 注册 EasyTier DNS 客户端，返回注销闭包
public func RegisterEasyTierDnsClient(name: String, client: DnsClient): () -> Unit {
    let id = easyTierResolverID.fetchAdd(1)
    easyTierResolverMu.lock()
    easyTierResolvers.add(name, EasyTierResolverEntry(id, client))
    easyTierResolverMu.unlock()

    return { =>
        easyTierResolverMu.lock()
        match (easyTierResolvers.get(name)) {
            case Some(entry) =>
                if (entry.id == id) {
                    easyTierResolvers.remove(name)
                }
            case None =>
                ()
        }
        easyTierResolverMu.unlock()
    }
}

// EasyTierClient 按 name 转发到已注册的 EasyTier DNS 客户端
public class EasyTierClient <: DnsClient {
    let name: String

    init(name: String) {
        this.name = name
    }

    public func Address(): String {
        return "easytier://" + name
    }

    public func ExchangeContext(ctx: context.Context, m: dnsmsg.Msg): (Option<dnsmsg.Msg>, Option<Exception>) {
        easyTierResolverMu.lock()
        let entry = easyTierResolvers.get(name)
        easyTierResolverMu.unlock()
        match (entry) {
            case Some(e) =>
                return e.client.ExchangeContext(ctx, m)
            case None =>
                return (None, Some(Exception("proxy \"${name}\" does not provide EasyTier DNS")))
        }
    }

    public func ResetConnection(): Unit {}
}

// NewEasyTierClient 对照 Go newEasyTierClient
public func NewEasyTierClient(name: String): EasyTierClient {
    return EasyTierClient(name)
}

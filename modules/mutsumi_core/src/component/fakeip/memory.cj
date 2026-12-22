// memoryStore：fakeip 内存存储（对照 mihomo component/fakeip/memory.go）
package mutsumi_core.component.fakeip

import mutsumi_base.common.lru
import mutsumi_base.common.netip

// MemoryStore 双向 LRU 存储
public class MemoryStore <: Store {
    private let cacheIP: lru.LruCache<String, netip.Addr>
    private let cacheHost: lru.LruCache<netip.Addr, String>

    init(size: Int64) {
        cacheIP = lru.LruCache<String, netip.Addr>([lru.WithSize<String, netip.Addr>(size)])
        cacheHost = lru.LruCache<netip.Addr, String>([lru.WithSize<netip.Addr, String>(size)])
    }

    public func GetByHost(host: String): Option<netip.Addr> {
        match (cacheIP.Get(host)) {
            case Some(ip) =>
                // 确保 ip --> host 在链表头部
                cacheHost.Get(ip)
                return Some(ip)
            case None =>
                return None
        }
    }

    public func PutByHost(host: String, ip: netip.Addr): Unit {
        cacheIP.Set(host, ip)
    }

    public func GetByIP(ip: netip.Addr): Option<String> {
        match (cacheHost.Get(ip)) {
            case Some(host) =>
                // 确保 host --> ip 在链表头部
                cacheIP.Get(host)
                return Some(host)
            case None =>
                return None
        }
    }

    public func PutByIP(ip: netip.Addr, host: String): Unit {
        cacheHost.Set(ip, host)
    }

    public func DelByIP(ip: netip.Addr): Unit {
        match (cacheHost.Get(ip)) {
            case Some(host) =>
                cacheIP.Delete(host)
            case None =>
                ()
        }
        cacheHost.Delete(ip)
    }

    public func Exist(ip: netip.Addr): Bool {
        return cacheHost.Exist(ip)
    }

    // CloneTo 仅支持 MemoryStore -> MemoryStore
    public func CloneTo(store: Store): Unit {
        if (let Some(ms) <- (store as MemoryStore)) {
            cacheIP.CloneTo(ms.cacheIP)
            cacheHost.CloneTo(ms.cacheHost)
        }
    }

    public func FlushFakeIP(): Option<Exception> {
        cacheIP.Clear()
        cacheHost.Clear()
        return None
    }
}

func newMemoryStore(size: Int64): MemoryStore {
    return MemoryStore(size)
}

// fakeip Pool：无存储依赖的 fake-ip 生成器（对照 mihomo component/fakeip/pool.go）
// Persistence（cachefileStore）依赖 profile/cachefile（bbolt），本批标 [-] 仅保留 memory store；
// StoreState/restoreState 因此为 no-op 语义（store 恒为 memoryStore）。
package mutsumi_core.component.fakeip

import mutsumi_base.common.netip
import std.sync.Mutex

// store 抽象存储（对照 Go store 接口）
public interface Store {
    func GetByHost(host: String): Option<netip.Addr>
    func PutByHost(host: String, ip: netip.Addr): Unit
    func GetByIP(ip: netip.Addr): Option<String>
    func PutByIP(ip: netip.Addr, host: String): Unit
    func DelByIP(ip: netip.Addr): Unit
    func Exist(ip: netip.Addr): Bool
    func CloneTo(store: Store): Unit
    func FlushFakeIP(): Option<Exception>
}

// Pool 对照 Go Pool
public class Pool {
    private let gateway: netip.Addr
    private let first: netip.Addr
    private let last: netip.Addr
    private var offset: netip.Addr
    private var cycle: Bool
    private let mux: Mutex = Mutex()
    private let ipnet: netip.Prefix
    private let pstore: Store

    // Lookup 返回 host 对应的 fake ip（RFC4343 大小写不敏感）
    public func Lookup(host0: String): netip.Addr {
        let host = host0.toAsciiLower()
        mux.lock()
        let cached = pstore.GetByHost(host)
        if (cached.isSome()) {
            mux.unlock()
            return cached.getOrThrow()
        }
        let ip = get(host)
        pstore.PutByHost(host, ip)
        mux.unlock()
        return ip
    }

    // LookBack 返回 fake ip 对应的 host
    public func LookBack(ip: netip.Addr): Option<String> {
        mux.lock()
        let r = pstore.GetByIP(ip)
        mux.unlock()
        return r
    }

    // Exist 判断 ip 是否在池中
    public func Exist(ip: netip.Addr): Bool {
        mux.lock()
        let r = pstore.Exist(ip)
        mux.unlock()
        return r
    }

    // Gateway 返回网关 ip
    public func Gateway(): netip.Addr {
        return gateway
    }

    // Broadcast 返回最后一个 ip
    public func Broadcast(): netip.Addr {
        return last
    }

    // IPNet 返回原始前缀
    public func IPNet(): netip.Prefix {
        return ipnet
    }

    // CloneFrom 从旧池克隆缓存
    public func CloneFrom(o: Pool) {
        mux.lock()
        o.mux.lock()
        o.pstore.CloneTo(pstore)
        // 仅当两池覆盖相同范围时分配状态才有意义
        if (o.first == first && o.last == last) {
            offset = o.offset
            cycle = o.cycle
        }
        o.mux.unlock()
        mux.unlock()
    }

    // get 分配下一个 fake ip（须持锁）
    private func get(host: String): netip.Addr {
        offset = offset.Next()
        if (!(offset < last)) {
            cycle = true
            offset = first
        }
        if (cycle || pstore.Exist(offset)) {
            pstore.DelByIP(offset)
        }
        pstore.PutByIP(offset, host)
        return offset
    }

    // FlushFakeIP 清空池
    public func FlushFakeIP(): Option<Exception> {
        let err = pstore.FlushFakeIP()
        if (err.isNone()) {
            cycle = false
            offset = first.Prev()
        }
        return err
    }

    // StoreState 持久化分配状态（仅 cachefileStore 有意义，本实现 no-op）
    public func StoreState(): Unit {}

    init(gateway: netip.Addr, first: netip.Addr, last: netip.Addr, ipnet: netip.Prefix, store: Store) {
        this.gateway = gateway
        this.first = first
        this.last = last
        this.offset = first.Prev()
        this.cycle = false
        this.ipnet = ipnet
        this.pstore = store
    }
}

// Options 对照 Go Options
public struct Options {
    public let IPNet: netip.Prefix
    // Size 内存最大条目数（Persistence 恒 false 时生效）
    public let Size: Int64
    // Persistence 本实现不支持（[-]：依赖 profile/cachefile/bbolt），恒按 false 处理
    public let Persistence: Bool

    public init(ipNet: netip.Prefix, size: Int64, persistence: Bool) {
        IPNet = ipNet
        Size = size
        Persistence = persistence
    }
}

// PrefixLastIP 返回前缀最后一个地址（对照 netipx.PrefixLastIP：addr | ~mask）
func prefixLastIP(p: netip.Prefix): netip.Addr {
    let masked = p.Masked()
    let addr = masked.addr
    let bits = p.Bits()
    if (addr.Is4()) {
        // v4：4 字节
        let b = addr.As4()
        var out = Array<UInt8>(4, repeat: 0)
        let hostBits = 32 - bits
        for (idx in 0..4) {
            let hb = hostBits - (3 - idx) * 8
            if (hb >= 8) {
                out[idx] = 0xFF
            } else if (hb > 0) {
                out[idx] = b[idx] | (UInt8((1 << hb) - 1) & 0xFF)
            } else {
                out[idx] = b[idx]
            }
        }
        return netip.AddrFrom4(out)
    } else {
        // v6：16 字节
        let b = addr.As16()
        var out = Array<UInt8>(16, repeat: 0)
        let hostBits = 128 - bits
        for (idx in 0..16) {
            let hb = hostBits - (15 - idx) * 8
            if (hb >= 8) {
                out[idx] = 0xFF
            } else if (hb > 0) {
                out[idx] = b[idx] | (UInt8((1 << hb) - 1) & 0xFF)
            } else {
                out[idx] = b[idx]
            }
        }
        return netip.AddrFrom16(out)
    }
}

// NewPool 构造 Pool（对照 Go fakeip.New）
public func NewPool(options: Options): (Option<Pool>, Option<Exception>) {
    let hostAddr = options.IPNet.Masked().addr
    let gateway = hostAddr.Next()
    // 默认从 198.18.0.4 开始
    let first = gateway.Next().Next().Next()
    let last = prefixLastIP(options.IPNet)
    if (!options.IPNet.IsValid() || !first.IsValid() || !(first < last)) {
        return (None, Some(Exception("ipnet don't have valid ip")))
    }
    let store = newMemoryStore(options.Size)
    return (Some(Pool(gateway, first, last, options.IPNet, store)), None)
}

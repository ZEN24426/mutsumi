package mutsumi_core.component.nat

// 对齐 mihomo component/nat/table.go。
// 实现 constant/adapters.cj 的 NatTable 接口
// （GetOrCreate 返回 GetOrCreateResult，GetForLocalConn 返回 Option<PacketConn>，
// GetOrCreateLockForLocalConn 返回 utils.CondEntry）。

import mutsumi_base.common.net
import mutsumi_base.common.utils
import mutsumi_base.common.xsync
import mutsumi_contract.constant

class natEntry {
    var PacketSender: constant.PacketSender
    let LocalUDPConnMap = xsync.New<String, net.PacketConn>()
    let LocalLockMap = xsync.New<String, utils.Cond>()

    init(packetSender: constant.PacketSender) {
        this.PacketSender = packetSender
    }
}

public class Table <: constant.NatTable {
    let mapping = xsync.New<String, natEntry>()

    public init() {
    }

    public func GetOrCreate(key: String, maker: () -> constant.PacketSender): constant.GetOrCreateResult {
        let (item, loaded) = mapping.LoadOrStoreFn(key, { => natEntry(maker()) })
        return constant.GetOrCreateResult(item.getOrThrow().PacketSender, loaded)
    }

    public func Delete(key: String): Unit {
        mapping.Delete(key)
    }

    public func GetForLocalConn(lAddr: String, rAddr: String): Option<net.PacketConn> {
        match (getEntry(lAddr)) {
            case Some(entry) =>
                return entry.LocalUDPConnMap.Load(rAddr)
            case None =>
                return None
        }
    }

    public func AddForLocalConn(lAddr: String, rAddr: String, conn: net.PacketConn): Bool {
        match (getEntry(lAddr)) {
            case Some(entry) =>
                entry.LocalUDPConnMap.Store(rAddr, conn)
                return true
            case None =>
                return false
        }
    }

    public func RangeForLocalConn(lAddr: String, f: (String, net.PacketConn) -> Bool): Unit {
        match (getEntry(lAddr)) {
            case Some(entry) =>
                entry.LocalUDPConnMap.Range(f)
            case None =>
                ()
        }
    }

    public func GetOrCreateLockForLocalConn(lAddr: String, key: String): utils.CondEntry {
        match (getEntry(lAddr)) {
            case Some(entry) =>
                let (cond, loaded) = entry.LocalLockMap.LoadOrStoreFn(key, { => utils.Cond() })
                return utils.CondEntry(cond, loaded)
            case None =>
                return utils.CondEntry(None, false)
        }
    }

    public func DeleteForLocalConn(lAddr: String, key: String): Unit {
        match (getEntry(lAddr)) {
            case Some(entry) =>
                entry.LocalUDPConnMap.Delete(key)
            case None =>
                ()
        }
    }

    public func DeleteLockForLocalConn(lAddr: String, key: String): Unit {
        match (getEntry(lAddr)) {
            case Some(entry) =>
                entry.LocalLockMap.Delete(key)
            case None =>
                ()
        }
    }

    func getEntry(key: String): Option<natEntry> {
        return mapping.Load(key)
    }
}

// New：构造 NAT 表。
public func New(): Table {
    return Table()
}

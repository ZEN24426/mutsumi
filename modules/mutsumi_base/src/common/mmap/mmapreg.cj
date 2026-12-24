package mutsumi_base.common.mmap

// 进程内规则镜像映射注册表（对标 slab.cj 的 Live() 诊断面）。
// 每个映射自带引用计数：低 62 位为持有者数，bit62 为 retired 标志。
// TryPin/Unpin 与 Retire 全走 CAS：retire 后 refs 归零即确定性
// madvise(MADV_DONTNEED) + munmap + close，无定时宽限、无 ABA 窗口。

import std.collection.ArrayList
import std.sync.{AtomicInt64, AtomicReference, Mutex}

private let RefMask: Int64 = (Int64(1) << 62) - 1
private let RetiredBit: Int64 = Int64(1) << 62

private let regionSerial = AtomicInt64(1)

private class RegionSnapshot {
    let arr: Array<MMapRegion>

    init(arr: Array<MMapRegion>) {
        this.arr = arr
    }
}

public class MMapRegion {
    public let id: Int64
    public let name: String
    public let fd: Int32
    public let base: CPointer<UInt8>
    public let mapLen: Int64
    private let state: AtomicInt64 = AtomicInt64(1)
    private let finalized: AtomicInt64 = AtomicInt64(0)

    init(name: String, fd: Int32, base: CPointer<UInt8>, mapLen: Int64) {
        this.id = regionSerial.fetchAdd(1)
        this.name = name
        this.fd = fd
        this.base = base
        this.mapLen = mapLen
    }

    public func TryPin(): Bool {
        while (true) {
            let cur = state.load()
            if ((cur & RetiredBit) != 0) {
                return false
            }
            if (state.compareAndSwap(cur, cur + 1)) {
                return true
            }
        }
        return false
    }

    public func Unpin(): Unit {
        while (true) {
            let cur = state.load()
            if ((cur & RefMask) == 0) {
                return
            }
            let next = cur - 1
            if (state.compareAndSwap(cur, next)) {
                if ((next & RetiredBit) != 0 && (next & RefMask) == 0) {
                    finalize()
                }
                return
            }
        }
        return
    }

    // 放弃 owner 持有的一枚引用并置 retired；在途读者归零时由最后一个 Unpin 收尾。
    public func Retire(): Unit {
        while (true) {
            let cur = state.load()
            if ((cur & RetiredBit) != 0) {
                return
            }
            let next = (cur | RetiredBit) - 1
            if (state.compareAndSwap(cur, next)) {
                if ((next & RefMask) == 0) {
                    finalize()
                }
                return
            }
        }
        return
    }

    private func finalize(): Unit {
        if (!finalized.compareAndSwap(0, 1)) {
            return
        }
        MRuleRegistry.UnmapNow(this)
    }
}

public class MRuleRegistry {
    private static let mu: Mutex = Mutex()
    private static let liveList: ArrayList<MMapRegion> = ArrayList<MMapRegion>()
    private static let activeRef: AtomicReference<RegionSnapshot> =
        AtomicReference<RegionSnapshot>(RegionSnapshot(Array<MMapRegion>()))

    private static func refreshLocked(): Unit {
        let arr = liveList.toArray()
        activeRef.store(RegionSnapshot(arr))
    }

    public static func Map(name: String, fd: Int32, base: CPointer<UInt8>, mapLen: Int64): MMapRegion {
        let r = MMapRegion(name, fd, base, mapLen)
        mu.lock()
        try {
            liveList.add(r)
            refreshLocked()
        } finally {
            mu.unlock()
        }
        return r
    }

    // Retire 归零后的最终回收：摘注册表 → madvise → munmap → close。
    static func UnmapNow(r: MMapRegion): Unit {
        let removed = { =>
            mu.lock()
            try {
                var i = liveList.size - 1
                while (i >= 0) {
                    if (liveList[i].id == r.id) {
                        liveList.remove(at: i)
                        break
                    }
                    i -= 1
                }
                refreshLocked()
            } finally {
                mu.unlock()
            }
        }
        removed()
        AdviseDrop(r.base, r.mapLen)
        UnmapRegion(r.base, r.mapLen)
        if (r.fd >= 0) {
            CloseFd(r.fd)
        }
    }

    public static func Live(): Int64 {
        mu.lock()
        let n = liveList.size
        mu.unlock()
        return n
    }

    public static func LiveFds(): Array<Int32> {
        mu.lock()
        let out = ArrayList<Int32>()
        for (r in liveList) {
            out.add(r.fd)
        }
        mu.unlock()
        return out.toArray()
    }

    public static func LiveNames(): Array<String> {
        mu.lock()
        let out = ArrayList<String>()
        for (r in liveList) {
            out.add(r.name)
        }
        mu.unlock()
        return out.toArray()
    }

    // PinAll：一次连接入口把所有当前活跃镜像 TryPin 一遍；TryPin 失败说明该镜像
    // 已 retired，跳过即可（获取方随后会从新 StrategyNode 重取）。
    public static func PinAll(): Array<MMapRegion> {
        let snapshot = activeRef.load().arr
        if (snapshot.size == 0) {
            return snapshot
        }
        let out = ArrayList<MMapRegion>()
        for (r in snapshot) {
            if (r.TryPin()) {
                out.add(r)
            }
        }
        return out.toArray()
    }

    public static func UnpinAll(pinned: Array<MMapRegion>): Unit {
        for (r in pinned) {
            r.Unpin()
        }
    }

    // DrainAll：等待所有映射退休，返回超时后剩余数量（0 = 已清空）。
    public static func DrainAll(timeoutMs: Int64): Int64 {
        var waited: Int64 = 0
        while (true) {
            if (Live() == 0) {
                return 0
            }
            if (waited >= timeoutMs) {
                return Live()
            }
            sleep(Duration.millisecond)
            waited += 1
        }
        return Live()
    }
}

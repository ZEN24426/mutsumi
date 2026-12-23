package mutsumi_base.common.pool

// 堆外固定尺寸 Slab 内存池（malloc/free 管理 CPointer<UInt8> 块）。
// 数据面热路径只借用/归还这里的堆外块，不分配托管 Array，也不触碰
// acquireArrayRawData/releaseArrayRawData（Cangjie 1.2.1 std.net 高并发
// 崩溃的根因正是 MCC_AcquireRawData 与移动 GC 的交互）。
//
// 并发安全：free 列表与 all 列表全部由 Mutex 保护；Borrow/Release 成对
// 使用（调用方 finally 归还），RawSlab.inUse 拦双归还，Live() 供泄漏
// 断言。块对象本身复用，稳态下 Borrow 不产生新的托管堆分配。

import std.collection.ArrayList
import std.sync.Mutex

@C
foreign func malloc(size: UIntNative): CPointer<UInt8>

@C
foreign func free(ptr: CPointer<UInt8>): Unit

public let RawSlabSize: Int64 = 32 * 1024

public class RawSlab {
    public let ptr: CPointer<UInt8>
    public let size: Int64
    var inUse: Bool = false

    init(ptr: CPointer<UInt8>, size: Int64) {
        this.ptr = ptr
        this.size = size
    }
}

public class RawSlabPool {
    public let blockSize: Int64
    private let mu: Mutex = Mutex()
    private let freeList: ArrayList<RawSlab> = ArrayList<RawSlab>()
    private let all: ArrayList<RawSlab> = ArrayList<RawSlab>()

    public init(blockSize: Int64) {
        if (blockSize <= 0) {
            throw IllegalArgumentException("raw slab pool: invalid block size ${blockSize}")
        }
        this.blockSize = blockSize
    }

    public func Borrow(): RawSlab {
        mu.lock()
        try {
            if (freeList.size > 0) {
                let s = freeList.remove(at: freeList.size - 1)
                s.inUse = true
                return s
            }
            let p = unsafe { malloc(UIntNative(blockSize)) }
            if (p.isNull()) {
                throw Exception("raw slab pool: malloc ${blockSize} failed")
            }
            let s = RawSlab(p, blockSize)
            s.inUse = true
            all.add(s)
            return s
        } finally {
            mu.unlock()
        }
    }

    public func Release(s: RawSlab): Unit {
        mu.lock()
        try {
            if (!s.inUse) {
                throw Exception("raw slab pool: release of non-borrowed slab")
            }
            s.inUse = false
            freeList.add(s)
        } finally {
            mu.unlock()
        }
    }

    // 已归还（空闲）块数
    public func Cached(): Int64 {
        mu.lock()
        let n = freeList.size
        mu.unlock()
        return n
    }

    // 累计分配块数（高水位）
    public func Total(): Int64 {
        mu.lock()
        let n = all.size
        mu.unlock()
        return n
    }

    // 借出未归还块数（泄漏断言用）
    public func Live(): Int64 {
        mu.lock()
        let n = all.size - freeList.size
        mu.unlock()
        return n
    }
}

public let DefaultRawSlabPool: RawSlabPool = RawSlabPool(RawSlabSize)

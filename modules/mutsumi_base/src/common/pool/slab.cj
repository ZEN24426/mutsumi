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
import std.sync.{AtomicInt64, Mutex}

@C
foreign func malloc(size: UIntNative): CPointer<UInt8>

@C
foreign func free(ptr: CPointer<UInt8>): Unit

public let RawSlabSize: Int64 = 32 * 1024

public class RawSlab {
    public let ptr: CPointer<UInt8>
    public let size: Int64
    // 归属分片号；-1 = 不属于任何分片（单独 new 出来的块）。
    // ShardedSlabPool 靠它把块还回原来那把锁，不能随机还。
    public var poolIdx: Int64 = -1
    var inUse: Bool = false

    init(ptr: CPointer<UInt8>, size: Int64) {
        this.ptr = ptr
        this.size = size
    }

    // 只读切片视图：共享底层地址，不能独立 Release。用于精确长度读取
    // （SlabConn.ReadSlab 按 slab.size 截断，视图让调用方只消费所需字节）。
    public func Slice(offset: Int64, length: Int64): RawSlab {
        if (offset < 0 || length < 0 || offset + length > size) {
            throw IllegalArgumentException("raw slab: slice out of range")
        }
        let p = unsafe { ptr + offset }
        return RawSlab(p, length)
    }
}

public class RawSlabPool {
    public let blockSize: Int64
    public let idx: Int64
    private let mu: Mutex = Mutex()
    private let freeList: ArrayList<RawSlab> = ArrayList<RawSlab>()
    private let all: ArrayList<RawSlab> = ArrayList<RawSlab>()

    public init(blockSize: Int64, idx: Int64) {
        if (blockSize <= 0) {
            throw IllegalArgumentException("raw slab pool: invalid block size ${blockSize}")
        }
        this.blockSize = blockSize
        this.idx = idx
    }

    public func Borrow(): RawSlab {
        mu.lock()
        try {
            if (freeList.size > 0) {
                let s = freeList.remove(at: freeList.size - 1)
                s.inUse = true
                s.poolIdx = idx
                return s
            }
            let p = unsafe { malloc(UIntNative(blockSize)) }
            if (p.isNull()) {
                throw Exception("raw slab pool: malloc ${blockSize} failed")
            }
            let s = RawSlab(p, blockSize)
            s.inUse = true
            s.poolIdx = idx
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

public let DefaultRawSlabPool: RawSlabPool = RawSlabPool(RawSlabSize, -1)

// 分片堆外池：把"一根全局锁"摊成 N 根。
// 实测（Step1 G2）单锁池在 4 纤程并发时 Borrow+Release 从 27.5ns 涨到
// 127.8ns，128 纤程 152.2ns 且聚合只有 ~6.5M ops/s —— 中继每搬 32KB 就要
// 一对 Borrow/Release，256 并发下这根锁是尾部延迟的放大器。
// 归还按 RawSlab.poolIdx 回到取出的那片，绝不跨片还。
public class ShardedSlabPool {
    public let blockSize: Int64
    private let shards: Array<RawSlabPool>
    private let mask: Int64
    private let cursor: AtomicInt64 = AtomicInt64(0)

    public init(blockSize: Int64, shardCount: Int64) {
        if (blockSize <= 0 || shardCount <= 0 || (shardCount & (shardCount - 1)) != 0) {
            throw IllegalArgumentException("sharded slab pool: bad geometry ${blockSize}/${shardCount}")
        }
        this.blockSize = blockSize
        this.mask = shardCount - 1
        let t = ArrayList<RawSlabPool>()
        for (i in 0..shardCount) {
            t.add(RawSlabPool(blockSize, i))
        }
        this.shards = t.toArray()
    }

    public func Borrow(): RawSlab {
        let i = cursor.fetchAdd(1) & mask
        return shards[i].Borrow()
    }

    public func Release(s: RawSlab): Unit {
        let i = s.poolIdx
        if (i >= 0 && i < shards.size) {
            shards[i].Release(s)
            return
        }
        // 不属于本池的块：退回全局池，绝不静默丢（丢了就是内存泄漏）
        DefaultRawSlabPool.Release(s)
    }

    public func Live(): Int64 {
        var n: Int64 = 0
        for (sh in shards) {
            n += sh.Live()
        }
        return n
    }

    public func Total(): Int64 {
        var n: Int64 = 0
        for (sh in shards) {
            n += sh.Total()
        }
        return n
    }

    public func Cached(): Int64 {
        var n: Int64 = 0
        for (sh in shards) {
            n += sh.Cached()
        }
        return n
    }
}

// 中继专用堆外池（32KB 块 / 32 分片）
public let RelaySlabPool: ShardedSlabPool = ShardedSlabPool(RawSlabSize, 32)

// FFI 边界小缓冲池（密钥/nonce/长度槽/短地址结构），分片避免热路径争锁。
public let TinySlabSize: Int64 = 1024
public let TinySlabPool: ShardedSlabPool = ShardedSlabPool(TinySlabSize, 32)

// 小包收发/AEAD 暂存池（QUIC/UDP 小包）。
public let SmallSlabSize: Int64 = 4096
public let SmallSlabPool: ShardedSlabPool = ShardedSlabPool(SmallSlabSize, 32)

// 大块暂存池（最大 UDP 数据报与非 MTU 分片）。
public let LargeSlabSize: Int64 = 96 * 1024
public let LargeSlabPool: ShardedSlabPool = ShardedSlabPool(LargeSlabSize, 16)

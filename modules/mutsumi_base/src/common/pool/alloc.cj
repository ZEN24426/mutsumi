package mutsumi_base.common.pool

import std.sync.Mutex
import std.collection.{ArrayList, HashMap}

public let RelayBufferSize: Int64 = 32 * 1024

public let UDPBufferSize: Int64 = 16 * 1024

public interface Allocator {
    func Get(size: Int64): Array<Byte>
    func Put(buf: Array<Byte>): Option<Exception>
}

class BufNode {
    let buf: Array<Byte>
    let next: Option<BufNode>

    init(buf: Array<Byte>, next: Option<BufNode>) {
        this.buf = buf
        this.next = next
    }
}

class FreeStack {
    let mu: Mutex = Mutex()
    var head: Option<BufNode> = None
    var count: Int64 = 0
    static let MaxFree: Int64 = 256

    init() {
    }

    func push(buf: Array<Byte>): Unit {
        mu.lock()
        if (count < FreeStack.MaxFree) {
            head = Some(BufNode(buf, head))
            count += 1
        }
        mu.unlock()
    }

    func pop(): Option<Array<Byte>> {
        mu.lock()
        let h = head
        match (h) {
            case Some(n) =>
                head = n.next
                count -= 1
                mu.unlock()
                return Some(n.buf)
            case None =>
                mu.unlock()
                return None
        }
    }
}

// 固定档位：命中即按下标取栈，绕过全局 mapMu 的 HashMap 查找。
let tierSizes: Array<Int64> = [2048, 4096, 8192, 16384, 32768, 65536]

func tierIndex(n: Int64): Int64 {
    match (n) {
        case 2048 => 0
        case 4096 => 1
        case 8192 => 2
        case 16384 => 3
        case 32768 => 4
        case 65536 => 5
        case _ => -1
    }
}

class DefaultAllocatorImpl <: Allocator {
    let mapMu: Mutex = Mutex()
    let free: HashMap<Int64, FreeStack> = HashMap<Int64, FreeStack>()
    let tiers: Array<FreeStack>

    init() {
        let t = ArrayList<FreeStack>()
        for (_ in 0..tierSizes.size) {
            t.add(FreeStack())
        }
        tiers = t.toArray()
    }

    func stackFor(n: Int64): FreeStack {
        let ti = tierIndex(n)
        if (ti >= 0) {
            return tiers[ti]
        }
        mapMu.lock()
        let st = free.get(n)
        match (st) {
            case Some(s) =>
                mapMu.unlock()
                return s
            case None =>
                let s = FreeStack()
                free.add(n, s)
                mapMu.unlock()
                return s
        }
    }

    public func Get(size: Int64): Array<Byte> {
        if (size < 0) {
            throw IllegalArgumentException("alloc.Get: len out of range")
        }
        if (size == 0) {
            return Array<Byte>(0, repeat: 0)
        }
        if (size > 65536) {
            return Array<Byte>(size, repeat: 0)
        }
        let st = stackFor(size)
        let buf = st.pop()
        match (buf) {
            case Some(b) =>
                return b
            case None =>
                return Array<Byte>(size, repeat: 0)
        }
    }

    public func Put(buf: Array<Byte>): Option<Exception> {
        let n: Int64 = Int64(buf.size)
        if (n == 0 || n > 65536) {
            return None
        }
        let st = stackFor(n)
        st.push(buf)
        return None
    }
}

public let DefaultAllocator: Allocator = DefaultAllocatorImpl()

public func NewAllocator(): Allocator {
    return DefaultAllocatorImpl()
}

public func Get(size: Int64): Array<Byte> {
    return DefaultAllocator.Get(size)
}

public func Put(buf: Array<Byte>): Option<Exception> {
    return DefaultAllocator.Put(buf)
}

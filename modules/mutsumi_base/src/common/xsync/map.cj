package mutsumi_base.common.xsync

import std.sync.Mutex
import std.collection.{HashMap, ArrayList}

class Shard<K, V> where K <: Hashable & Equatable<K> {
    let mu: Mutex = Mutex()
    let m: HashMap<K, V> = HashMap<K, V>()

    init() {
    }
}

// 对照 Go xsync ComputeOp（mihomo common/xsync/map.go）：
// CancelOp 不改动（不存在则不创建，存在则不更新）；
// UpdateOp 写入新值；DeleteOp 删除条目。
public enum ComputeOp {
    | CancelOp
    | UpdateOp
    | DeleteOp
}

public class Map<K, V> where K <: Hashable & Equatable<K> {
    let shards: Array<Shard<K, V>> = Array<Shard<K, V>>(16, { _ => Shard<K, V>() })

    public init() {
    }

    func shardFor(key: K): Shard<K, V> {
        let h = key.hashCode()
        let idx = ((h % 16) + 16) % 16
        return shards[idx]
    }

    public func Load(key: K): Option<V> {
        let s = shardFor(key)
        s.mu.lock()
        let r = s.m.get(key)
        s.mu.unlock()
        return r
    }

    public func Store(key: K, value: V): Unit {
        let s = shardFor(key)
        s.mu.lock()
        s.m.add(key, value)
        s.mu.unlock()
    }

    public func LoadOrStore(key: K, value: V): (Option<V>, Bool) {
        let s = shardFor(key)
        s.mu.lock()
        let existing = s.m.get(key)
        match (existing) {
            case Some(v) =>
                s.mu.unlock()
                return (Some(v), true)
            case None =>
                s.m.add(key, value)
                s.mu.unlock()
                return (Some(value), false)
        }
    }

    // LoadAndStore：返回旧值（存在时），同时存储新值（对照 Go xsync Map.LoadAndStore）
    public func LoadAndStore(key: K, value: V): (Option<V>, Bool) {
        let s = shardFor(key)
        s.mu.lock()
        let existing = s.m.get(key)
        s.m.add(key, value)
        s.mu.unlock()
        return (existing, existing.isSome())
    }

    // LoadOrStoreFn：mihomo 扩展（common/xsync/map_extra.go）——
    // 不存在时用 valueFn 计算并存储；valueFn 在分片锁内执行（对齐 Go「compute 期间锁 bucket」语义）
    public func LoadOrStoreFn(key: K, valueFn: () -> V): (Option<V>, Bool) {
        let s = shardFor(key)
        s.mu.lock()
        let existing = s.m.get(key)
        if (existing.isSome()) {
            s.mu.unlock()
            return (existing, true)
        }
        let v = valueFn()
        s.m.add(key, v)
        s.mu.unlock()
        return (Some(v), false)
    }

    // LoadOrCompute：对照 Go xsync v4 LoadOrCompute——
    // valueFn 返回 (值, cancel)；cancel=true 时不存储返回 (None, false)
    public func LoadOrCompute(key: K, valueFn: () -> (V, Bool)): (Option<V>, Bool) {
        let s = shardFor(key)
        s.mu.lock()
        let existing = s.m.get(key)
        if (existing.isSome()) {
            s.mu.unlock()
            return (existing, true)
        }
        let (v, cancel) = valueFn()
        if (cancel) {
            s.mu.unlock()
            return (None, false)
        }
        s.m.add(key, v)
        s.mu.unlock()
        return (Some(v), false)
    }

    // Compute：原子读-改-写（对照 Go xsync Map.Compute）。
    // oldValue=None 表示键不存在（Go 以零值表达；Cangjie 无零值故用 Option）。
    // valueFn 在分片锁内执行，阻塞同分片其他写操作。
    // 返回 (操作后键的值, 操作后键是否存在)：UpdateOp→(新值,true)；
    // DeleteOp→(旧值,false)；CancelOp→保持原状 (旧值 Option, 是否存在)。
    public func Compute(key: K, valueFn: (Option<V>) -> (V, ComputeOp)): (Option<V>, Bool) {
        let s = shardFor(key)
        s.mu.lock()
        let existing = s.m.get(key)
        let (newValue, op) = valueFn(existing)
        var result: (Option<V>, Bool) = (None, false)
        match (op) {
            case UpdateOp =>
                s.m.add(key, newValue)
                result = (Some(newValue), true)
            case DeleteOp =>
                if (existing.isSome()) {
                    s.m.remove(key)
                }
                result = (existing, false)
            case CancelOp =>
                result = (existing, existing.isSome())
        }
        s.mu.unlock()
        return result
    }

    // ToPlainMap：内容快照拷贝（对照 Go xsync 顶层 ToPlainMap；此处作为成员方法）
    public func ToPlainMap(): HashMap<K, V> {
        let pm = HashMap<K, V>()
        this.Range({ k, v =>
            pm.add(k, v)
            return true
        })
        return pm
    }

    public func LoadAndDelete(key: K): (Option<V>, Bool) {
        let s = shardFor(key)
        s.mu.lock()
        let existing = s.m.get(key)
        match (existing) {
            case Some(v) =>
                s.m.remove(key)
                s.mu.unlock()
                return (Some(v), true)
            case None =>
                s.mu.unlock()
                return (None, false)
        }
    }

    public func Delete(key: K): Unit {
        let s = shardFor(key)
        s.mu.lock()
        s.m.remove(key)
        s.mu.unlock()
    }

    public func Range(f: (K, V) -> Bool): Unit {
        for (i in 0..16) {
            let s = shards[i]
            s.mu.lock()
            if (s.m.size == 0) {
                // 空分片直接跳过：16 次「加锁 + 建 ArrayList」是代理渲染的主要空转
                s.mu.unlock()
                continue
            }
            let entries = ArrayList<(K, V)>()
            let it = s.m.iterator()
            var goOn = true
            while (goOn) {
                match (it.next()) {
                    case Some(kv) =>
                        entries.add(kv)
                    case None =>
                        goOn = false
                }
            }
            s.mu.unlock()
            for (kv in entries) {
                let (k, v) = kv
                if (!f(k, v)) {
                    return
                }
            }
        }
    }

    public func Size(): Int64 {
        var total: Int64 = 0
        for (i in 0..16) {
            let s = shards[i]
            s.mu.lock()
            total += s.m.size
            s.mu.unlock()
        }
        return total
    }

    public func Clear(): Unit {
        for (i in 0..16) {
            let s = shards[i]
            s.mu.lock()
            s.m.clear()
            s.mu.unlock()
        }
    }
}

public func New<K, V>(): Map<K, V> where K <: Hashable & Equatable<K> {
    return Map<K, V>()
}

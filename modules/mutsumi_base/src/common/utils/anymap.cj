package mutsumi_base.common.utils

import std.collection.{HashMap, ArrayList}
import mutsumi_base.common.orderedmap.{OrderedMap, Pair}

// "AnyMap" 辅助：把 HashMap<String, Any> 与 OrderedMap<String, Any> 统一为 Any 操作。
// 背景：yaml 解析器有无序（HashMap，默认）与保序（OrderedMap，nameserver-policy 等有序
// 优先级表需要）两种产出模式；structure 解码器与 config 包需要在两种形态间无差别读写。

/// 创建一个空 map：ordered=false 返回 HashMap，true 返回 OrderedMap（均以 Any 装载）
public func NewAnyMap(ordered: Bool): Any {
    if (ordered) {
        return OrderedMap<String, Any>()
    }
    return HashMap<String, Any>()
}

/// 判断 v 是否为受支持的 map 形态（HashMap<String,Any> 或 OrderedMap<String,Any>）
public func IsAnyMap(v: Any): Bool {
    return v is HashMap<String, Any> || v is OrderedMap<String, Any>
}

/// 写入键值（存在则覆盖；OrderedMap 覆盖时保持原位置）。m 必须为受支持形态，否则抛异常。
public func AnyMapSet(m: Any, k: String, v: Any): Unit {
    if (m is HashMap<String, Any>) {
        (m as HashMap<String, Any>).getOrThrow().add(k, v)
        return
    }
    if (m is OrderedMap<String, Any>) {
        let _ = (m as OrderedMap<String, Any>).getOrThrow().Set(k, v)
        return
    }
    throw IllegalArgumentException("anymap: unsupported map type")
}

/// 读取键值；不存在返回 None。m 必须为受支持形态，否则抛异常。
public func AnyMapGet(m: Any, k: String): Option<Any> {
    if (m is HashMap<String, Any>) {
        return (m as HashMap<String, Any>).getOrThrow().get(k)
    }
    if (m is OrderedMap<String, Any>) {
        return (m as OrderedMap<String, Any>).getOrThrow().Get(k)
    }
    throw IllegalArgumentException("anymap: unsupported map type")
}

/// 判断键是否存在。m 必须为受支持形态，否则抛异常。
public func AnyMapContains(m: Any, k: String): Bool {
    if (m is HashMap<String, Any>) {
        return (m as HashMap<String, Any>).getOrThrow().contains(k)
    }
    if (m is OrderedMap<String, Any>) {
        return (m as OrderedMap<String, Any>).getOrThrow().Get(k).isSome()
    }
    throw IllegalArgumentException("anymap: unsupported map type")
}

/// 键值对数量。m 必须为受支持形态，否则抛异常。
public func AnyMapLen(m: Any): Int64 {
    if (m is HashMap<String, Any>) {
        return (m as HashMap<String, Any>).getOrThrow().size
    }
    if (m is OrderedMap<String, Any>) {
        return (m as OrderedMap<String, Any>).getOrThrow().Len()
    }
    throw IllegalArgumentException("anymap: unsupported map type")
}

/// 遍历所有键值对（OrderedMap 按插入序）。m 必须为受支持形态，否则抛异常。
public func AnyMapPairs(m: Any): Array<(String, Any)> {
    if (m is HashMap<String, Any>) {
        let hm = (m as HashMap<String, Any>).getOrThrow()
        let out = ArrayList<(String, Any)>()
        for ((k, v) in hm) {
            out.add((k, v))
        }
        return out.toArray()
    }
    if (m is OrderedMap<String, Any>) {
        let om = (m as OrderedMap<String, Any>).getOrThrow()
        let out = ArrayList<(String, Any)>()
        var cur = om.Oldest()
        while (cur.isSome()) {
            let p = cur.getOrThrow()
            out.add((p.Key, p.Value))
            cur = p.Next()
        }
        return out.toArray()
    }
    throw IllegalArgumentException("anymap: unsupported map type")
}

/// 取 OrderedMap 的最旧键值对（仅 OrderedMap 形态；HashMap 抛异常）
public func AnyMapOldest(m: Any): Option<Pair<String, Any>> {
    if (m is OrderedMap<String, Any>) {
        return (m as OrderedMap<String, Any>).getOrThrow().Oldest()
    }
    throw IllegalArgumentException("anymap: Oldest requires OrderedMap")
}

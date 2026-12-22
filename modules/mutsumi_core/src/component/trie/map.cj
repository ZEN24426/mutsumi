package mutsumi_core.component.trie

// 对齐 mihomo component/trie/domain_map.go：
// 带值的不可变域名 pattern 索引。Lookup 优先精确标签，其次单段通配，再次后缀通配。
// Go 的 nil/零值语义映射为空实例（IsEmpty，Lookup 返回 (None, false)）。

import std.collection.{ArrayList, HashMap}
import std.unicode.*
import mutsumi_base.common.utils

let domainMapSelectOverflow: Byte = 255

public class DomainMap<T> {
    let set: DomainSet
    var selectDeltas: Array<Byte> = Array<Byte>(0, repeat: 0)
    var leafRanks: Array<Int32> = Array<Int32>(0, repeat: 0)
    var values: Array<T> = []

    // 空映射（对齐 Go 零值/nil）
    public init() {
        this.set = DomainSet()
    }

    // 完整构造（builder/bin 内部使用；set 必须非空）
    init(set: DomainSet, values: Array<T>) {
        this.set = set
        this.values = values
        this.leafRanks = indexRank64(set.leaves)
        initSelectDeltas()
    }

    public func IsEmpty(): Bool {
        return values.size == 0
    }

    // Set 返回底层只读域名集合（Go 方法名 DomainSet 因遮蔽类型改名）。
    public func Set(): DomainSet {
        return set
    }

    // Lookup 返回最特定匹配值及是否命中。
    // 存储的零/空值同样是命中。与 DomainSet.Has 一样不做查询语法校验。
    // Cangjie 无零值：Go 的 (T, bool) 映射为 (Option<T>, Bool)。
    public func Lookup(domain: String): (Option<T>, Bool) {
        if (IsEmpty()) {
            return (None, false)
        }
        let nodeId = matchInternal(0, domain)
        if (nodeId < 0) {
            return (None, false)
        }
        let r = rank64(set.leaves, leafRanks, nodeId)
        return (Some(values[r]), true)
    }

    // Foreach 以未指定顺序遍历已存储的域名 pattern 及关联值。
    // 返回 false 停止迭代。空映射不调用 fn。
    public func Foreach(fn: (String, T) -> Bool): Unit {
        if (IsEmpty()) {
            return
        }
        set.keysInternal({ key: String, nodeId: Int64 =>
            let r = rank64(set.leaves, leafRanks, nodeId)
            // 内部键已反转、后缀通配带 '+' 尾标；去尾标再反转即还原 pattern
            return fn(utils.Reverse(trimComplexWildcardSuffix(key)), values[r])
        })
    }

    // init 的 selectDeltas 部分：为每个节点缓存子边起点相对 selects 锚点的偏移
    private func initSelectDeltas(): Unit {
        selectDeltas = Array<Byte>(set.labels.size, repeat: 0)
        for (ordinal in 0..selectDeltas.size) {
            let position = selectIthOne(set.labelBitmap, set.ranks, set.selects, ordinal)
            let delta = position - Int64(set.selects[ordinal >> 5])
            if (delta < 0 || delta >= Int64(domainMapSelectOverflow)) {
                selectDeltas[ordinal] = domainMapSelectOverflow
            } else {
                selectDeltas[ordinal] = UInt8(delta)
            }
        }
    }

    private func childStart(ordinal: Int64): Int64 {
        let delta = selectDeltas[ordinal]
        if (delta == domainMapSelectOverflow) {
            return selectIthOne(set.labelBitmap, set.ranks, set.selects, ordinal) + 1
        }
        return Int64(set.selects[ordinal >> 5]) + Int64(delta) + 1
    }

    // match 每步递归消费一个域名标签（对齐 DomainTrie.search）。
    // 每个分支持有独立剩余前缀，失败匹配不会消耗它。
    func matchInternal(nodeIdIn: Int64, domain: String): Int64 {
        if (domain == "") {
            if (getBit(set.leaves, nodeIdIn) != 0) {
                return nodeIdIn
            }
            return -1
        }
        var bitmapIndex: Int64 = 0
        var nid = nodeIdIn
        if (nid > 0) {
            // 从父节点进入子层：跳过 '+'/'*' 边找 '.' 边（dot 通配转移）
            bitmapIndex = childStart(nid - 1)
            while (getBit(set.labelBitmap, bitmapIndex) == 0 && set.labels[bitmapIndex - nid] < DOMAIN_STEP_BYTE) {
                bitmapIndex += 1
            }
            if (getBit(set.labelBitmap, bitmapIndex) != 0 || set.labels[bitmapIndex - nid] != DOMAIN_STEP_BYTE) {
                return -1
            }
            nid = bitmapIndex - nid + 1
            bitmapIndex = childStart(nid - 1)
        }
        let db = domain.toArray()
        // separator = 最后一个 '.'；part 为其后缀
        var separator: Int64 = -1
        for (idx in 0..db.size) {
            if (db[idx] == DOMAIN_STEP_BYTE) {
                separator = idx
            }
        }
        var pb = Array<Byte>(db.size - (separator + 1), repeat: 0)
        for (idx in 0..pb.size) {
            pb[idx] = db[separator + 1 + idx]
        }
        // 非 ASCII 归一化（对齐 Has：byteReverse(ToLower(Reverse(part)))），
        // 使 revLowerAt 恰好读到 rune 反转+小写后的正序字节
        var hasNonAscii = false
        for (idx in 0..pb.size) {
            if (pb[idx] >= 0x80) {
                hasNonAscii = true
                break
            }
        }
        if (hasNonAscii) {
            let s = String.fromUtf8(pb)
            let lowered = utils.Reverse(s).toLower()
            pb = byteReverseBytes(lowered.toArray())
        }
        let remaining: String = if (separator >= 0) { String.fromUtf8(db[0..separator]) } else { "" }

        // 静态标签精确匹配
        var staticNode = nid
        var staticIndex = bitmapIndex
        var staticFailed = false
        for (offset in 0..pb.size) {
            let label = revLowerAt(pb, offset)
            while (getBit(set.labelBitmap, staticIndex) == 0 && set.labels[staticIndex - staticNode] < label) {
                staticIndex += 1
            }
            if (getBit(set.labelBitmap, staticIndex) != 0 || set.labels[staticIndex - staticNode] != label || label == COMPLEX_WILDCARD_BYTE) {
                staticNode = -1
                staticFailed = true
                break
            }
            staticNode = staticIndex - staticNode + 1
            if (offset + 1 < pb.size) {
                staticIndex = childStart(staticNode - 1)
            }
        }
        if (!staticFailed) {
            let terminal = matchInternal(staticNode, remaining)
            if (terminal >= 0) {
                return terminal
            }
        }

        // 静态匹配失败后的通配边：'*' 单段（剩余递归），'+' 直接命中
        var idx2 = bitmapIndex
        while (getBit(set.labelBitmap, idx2) == 0) {
            let label = set.labels[idx2 - nid]
            let childId = idx2 - nid + 1
            if (label == WILDCARD_BYTE) {
                let partIsWildcard = pb.size == 1 && pb[0] == WILDCARD_BYTE
                if (!partIsWildcard) {
                    let terminal = matchInternal(childId, remaining)
                    if (terminal >= 0) {
                        return terminal
                    }
                }
            } else if (label == COMPLEX_WILDCARD_BYTE) {
                return childId
            }
            if (label > COMPLEX_WILDCARD_BYTE) {
                break
            }
            idx2 += 1
        }
        return -1
    }
}

// DomainMapBuilder 收集 pattern 与值。Insert 与 Build 不得并发。
public class DomainMapBuilder<T> {
    private let setBuilder: DomainSetBuilder = DomainSetBuilder()
    private var valueKeys: HashMap<String, T> = HashMap<String, T>()

    public init() {}

    // Insert 接受与 DomainTrie.Insert 相同的 pattern。
    // 每个展开终点的最后一次插入生效；+.domain 同时赋精确与后缀值。
    public func Insert(domain: String, value: T): Option<Exception> {
        let begin = setBuilder.keys.size
        match (setBuilder.Insert(domain)) {
            case Some(e) => return Some(e)
            case None => ()
        }
        for (i in begin..setBuilder.keys.size) {
            valueKeys.add(setBuilder.keys[i], value)
        }
        return None
    }

    public func IsEmpty(): Bool {
        return setBuilder.IsEmpty()
    }

    // Reset 丢弃待构建的 pattern 与值，不影响已构建映射。
    public func Reset(): Unit {
        setBuilder.Reset()
        valueKeys = HashMap<String, T>() // 换新实例：Build 的快照引用旧 map（对齐 Go 置 nil）
    }

    // Build 消费 builder 输入构建不可变映射；空 builder 返回空映射。
    // builder 可复用，不影响此前构建的映射。
    public func Build(): DomainMap<T> {
        let ks = setBuilder.keys.toArray()
        let vk = valueKeys
        Reset()
        if (ks.size == 0) {
            return DomainMap<T>()
        }
        let values = ArrayList<T>()
        let set = buildDomainSet(ks, Some({ key: String =>
            values.add(vk.get(key).getOrThrow())
        }))
        return DomainMap<T>(set, values.toArray())
    }
}

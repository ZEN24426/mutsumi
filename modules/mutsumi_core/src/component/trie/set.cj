package mutsumi_core.component.trie

// 对齐 mihomo component/trie/domain_set.go：
// succinct DomainSet（改自 openacid/succinct sskv）。
// 内部键为"rune 反转 + 后缀通配以 '+' 结尾"的字符串。
// Go 的 nil *DomainSet 语义映射为空实例（Has 返回 false）。

import std.collection.ArrayList
import std.sort.sort
import std.unicode.*
import mutsumi_base.common.utils

// DomainSet 不可变域名 pattern 集合。
// 注意：不可声明 <: constant.DomainMatcher —— trie import constant 会与
// constant→dialer→resolver→trie 构成循环依赖；跨包 extend 亦被编译器禁止。
// 需要其作为 DomainMatcher 使用时，在引用方包内包一层适配类（见 config/config.cj）。
public class DomainSet {
    var leaves: Array<UInt64> = Array<UInt64>(0, repeat: 0)
    var labelBitmap: Array<UInt64> = Array<UInt64>(0, repeat: 0)
    var labels: Array<Byte> = Array<Byte>(0, repeat: 0)
    var ranks: Array<Int32> = Array<Int32>(0, repeat: 0)
    var selects: Array<Int32> = Array<Int32>(0, repeat: 0)

    public init() {}

    public func IsEmpty(): Bool {
        return labelBitmap.size == 0
    }

    // init 构建 rank/select 预计算缓存（bin 读入后重建）
    func initIndex(): Unit {
        let (sel, rks) = indexSelect32R64(labelBitmap)
        selects = sel
        ranks = rks
    }

    // Has 查询 key 是否在集合中。key 不做语法校验（对齐 DomainSet.Has）。
    public func Has(key: String): Bool {
        if (labelBitmap.size == 0) {
            return false
        }
        // 非 ASCII 键归一化：集合以 rune 反转构建，仅 ASCII 时与字节反转一致。
        // 归一化为 ToLower(Reverse(key)) 再字节反转，使 revLowerAt 读到不变。
        // ASCII 热路径直接按 String 字节索引读取，不再分配 key.toArray()。
        let keyLen = key.size
        var hasNonAscii = false
        for (i in 0..keyLen) {
            if (key[i] >= 0x80) {
                hasNonAscii = true
                break
            }
        }
        var kbOpt: Option<Array<Byte>> = None
        if (hasNonAscii) {
            let lowered = utils.Reverse(key).toLower()
            kbOpt = Some(byteReverseBytes(lowered.toArray()))
        }
        let useStr = !hasNonAscii
        var nodeId: Int64 = 0
        var bmIdx: Int64 = 0
        let stack = ArrayList<(Int64, Int64)>() // (bmIdx, index)
        var i: Int64 = 0
        while (i < keyLen) {
            var restart = true
            while (restart) {
                restart = false
                let c = if (useStr) {
                    revLowerAtStr(key, i)
                } else {
                    revLowerAt(kbOpt.getOrThrow(), i)
                }
                // 标签扫描：对齐 Go `for ; ; bmIdx++`
                while (true) {
                    if (getBit(labelBitmap, bmIdx) != 0) {
                        // 本节点标签耗尽：回溯 wildcard 栈
                        var jumped = false
                        while (stack.size > 0) {
                            let cur = stack.get(stack.size - 1).getOrThrow()
                            stack.remove((stack.size - 1)..stack.size)
                            // 回退 wildcard，找下一节点
                            let nextNodeId = countZeros(labelBitmap, ranks, cur[0] + 1)
                            var j = cur[1]
                            while (j < keyLen) {
                                let cj = if (useStr) {
                                    revLowerAtStr(key, j)
                                } else {
                                    revLowerAt(kbOpt.getOrThrow(), j)
                                }
                                if (cj == DOMAIN_STEP_BYTE) {
                                    break
                                }
                                j += 1
                            }
                            if (j == keyLen) {
                                if (getBit(leaves, nextNodeId) != 0) {
                                    // wildcard 吃尽剩余 key 抵达终止节点
                                    return true
                                }
                                // 该节点非终止且此 wildcard 分支无剩余输入，尝试其余保存的 wildcard
                                continue
                            }
                            var nextBmIdx = selectIthOne(labelBitmap, ranks, selects, nextNodeId - 1) + 1
                            var dotFound = false
                            while (getBit(labelBitmap, nextBmIdx) == 0) {
                                if (labels[nextBmIdx - nextNodeId] == DOMAIN_STEP_BYTE) {
                                    bmIdx = nextBmIdx
                                    nodeId = nextNodeId
                                    i = j
                                    dotFound = true
                                    break
                                }
                                nextBmIdx += 1
                            }
                            if (dotFound) {
                                jumped = true
                                break
                            }
                        }
                        if (jumped) {
                            restart = true // goto RESTART
                            break
                        }
                        return false
                    }
                    let lbl = labels[bmIdx - nodeId]
                    if (lbl == COMPLEX_WILDCARD_BYTE) {
                        return true
                    } else if (lbl == WILDCARD_BYTE) {
                        stack.add((bmIdx, i))
                    } else if (lbl == c) {
                        break
                    }
                    bmIdx += 1
                }
                if (restart) {
                    continue
                }
                nodeId = bmIdx - nodeId + 1
                if (i == keyLen - 1) {
                    if (getBit(leaves, nodeId) != 0) {
                        // 全部输入在终止节点耗尽
                        return true
                    }
                    if (stack.size == 0) {
                        // 非终止节点无剩余输入，也无保存的 wildcard 分支
                        return false
                    }
                    bmIdx = selectIthOne(labelBitmap, ranks, selects, nodeId)
                    restart = true // goto RESTART（i 不变）
                    continue
                }
                bmIdx = selectIthOne(labelBitmap, ranks, selects, nodeId - 1) + 1
            }
            i += 1
        }
        return getBit(leaves, nodeId) != 0
    }

    // keys 遍历内部键（反转形态，后缀通配以 '+' 结尾）。
    func keysInternal(f: (String, Int64) -> Bool): Unit {
        if (labelBitmap.size == 0) {
            return
        }
        let currentKey = ArrayList<Byte>()
        traverse(0, 0, currentKey, f)
    }

    private func traverse(nodeId: Int64, bmIdxIn: Int64, currentKey: ArrayList<Byte>, f: (String, Int64) -> Bool): Bool {
        if (getBit(leaves, nodeId) != 0) {
            if (!f(String.fromUtf8(currentKey.toArray()), nodeId)) {
                return false
            }
        }
        var bmIdx = bmIdxIn
        while (true) {
            if (getBit(labelBitmap, bmIdx) != 0) {
                return true
            }
            let nextLabel = labels[bmIdx - nodeId]
            currentKey.add(nextLabel)
            let nextNodeId = bmIdx - nodeId + 1
            let nextBmIdx = selectIthOne(labelBitmap, ranks, selects, nextNodeId - 1) + 1
            if (!traverse(nextNodeId, nextBmIdx, currentKey, f)) {
                return false
            }
            currentKey.remove((currentKey.size - 1)..currentKey.size)
            bmIdx += 1
        }
        return true
    }

    // Foreach 以未指定顺序遍历已存储的域名 pattern。
    public func Foreach(f: (String) -> Bool): Unit {
        keysInternal({ key: String, _: Int64 =>
            // 内部键已反转、后缀通配带 '+' 尾标；去尾标再反转即还原 pattern
            return f(utils.Reverse(trimComplexWildcardSuffix(key)))
        })
    }

    // MatchDomain 实现 C.DomainMatcher
    public func MatchDomain(domain: String): Bool {
        return Has(domain)
    }
}

// DomainSetBuilder 增量收集域名 pattern。
// Go 零值可用语义映射为默认构造即可使用。
public class DomainSetBuilder {
    var keys: ArrayList<String> = ArrayList<String>()

    public init() {}

    // Insert 校验并加入域名 pattern，接受与 DomainTrie.Insert 相同的语法。
    public func Insert(domain: String): Option<Exception> {
        let (parts, err) = ValidAndSplitDomain(domain)
        match (err) {
            case Some(e) => return Some(e)
            case None => ()
        }
        if (parts[0] == complexWildcardStr) {
            let tail = parts[1..parts.size]
            insertParts(tail)
            insertParts(parts)
        } else {
            insertParts(parts)
        }
        return None
    }

    private func insertParts(parts: Array<String>): Unit {
        if (parts[0] == dotWildcardStr) {
            parts[0] = complexWildcardStr
        }
        keys.add(utils.Reverse(joinDomain(parts)))
    }

    public func IsEmpty(): Bool {
        return keys.size == 0
    }

    public func Reset(): Unit {
        keys.clear()
    }

    // Build 消费累计的域名并构建不可变 DomainSet（之后可复用 builder）。
    public func Build(): DomainSet {
        let ks = keys.toArray()
        keys.clear()
        return buildDomainSet(ks, None)
    }
}

// buildDomainSet 由反转键构建 succinct set。
// onTerminal 在每个终止键处回调（DomainMap 用它取值）。
func buildDomainSet(keysIn: Array<String>, onTerminal: Option<(String) -> Unit>): DomainSet {
    let ss = DomainSet()
    if (keysIn.size == 0) {
        return ss
    }
    // 确保相同前缀连续且按长度升序
    var keys = keysIn
    sort(keys)
    // 去重（Go slices.Compact）：构造循环每节点只消费一个终止键，重复会越界
    var w: Int64 = 1
    for (i in 1..keys.size) {
        if (keys[i] != keys[w - 1]) {
            keys[w] = keys[i]
            w += 1
        }
    }

    let kb = Array<Array<Byte>>(w, repeat: Array<Byte>(0, repeat: 0))
    for (i in 0..w) {
        kb[i] = keys[i].toArray()
    }

    let leavesList = ArrayList<UInt64>()
    let labelBitmapList = ArrayList<UInt64>()
    let labelsList = ArrayList<Byte>()
    var lIdx: Int64 = 0
    var nodeID: Int64 = 0
    var queue = ArrayList<(Int64, Int64)>() // qElt{s, e}
    queue.add((0, w))
    var next = ArrayList<(Int64, Int64)>()
    var col: Int64 = 0
    while (queue.size > 0) {
        for (qi in 0..queue.size) {
            var elt = queue[qi]
            if (col == kb[elt[0]].size) {
                match (onTerminal) {
                    case Some(f) => f(keys[elt[0]])
                    case None => ()
                }
                elt = (elt[0] + 1, elt[1])
                // 叶节点
                setBitList(leavesList, nodeID, 1)
            }
            var j = elt[0]
            while (j < elt[1]) {
                let frm = j
                let c0 = kb[j][col]
                while (j < elt[1] && kb[j][col] == c0) {
                    j += 1
                }
                next.add((frm, j))
                labelsList.add(c0)
                setBitList(labelBitmapList, lIdx, 0)
                lIdx += 1
            }
            setBitList(labelBitmapList, lIdx, 1)
            lIdx += 1
            nodeID += 1
        }
        queue = next
        next = ArrayList<(Int64, Int64)>()
        col += 1
    }

    ss.leaves = leavesList.toArray()
    ss.labelBitmap = labelBitmapList.toArray()
    ss.labels = labelsList.toArray()
    ss.initIndex()
    return ss
}

// revLowerAt 返回 key 从后往前第 i 个字节（ASCII 小写化）。
// 让 Has 无需物化反转 key 即可回向遍历。
func revLowerAt(kb: Array<Byte>, i: Int64): Byte {
    var c = kb[kb.size - 1 - i]
    if (c >= 65 && c <= 90) {
        c = c + 32
    }
    return c
}

func revLowerAtStr(key: String, i: Int64): Byte {
    var c = key[key.size - 1 - i]
    if (c >= 65 && c <= 90) {
        c = c + 32
    }
    return c
}

func byteReverseBytes(b: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(b.size, repeat: 0)
    for (i in 0..b.size) {
        out[i] = b[b.size - 1 - i]
    }
    return out
}

func trimComplexWildcardSuffix(s: String): String {
    let b = s.toArray()
    if (b.size > 0 && b[b.size - 1] == COMPLEX_WILDCARD_BYTE) {
        return String.fromUtf8(b[0..b.size - 1])
    }
    return s
}

func setBitList(bm: ArrayList<UInt64>, i: Int64, v: UInt64): Unit {
    while ((i >> 6) >= bm.size) {
        bm.add(0)
    }
    bm[i >> 6] = bm[i >> 6] | (v << UInt64(i & 63))
}

func getBit(bm: Array<UInt64>, i: Int64): UInt64 {
    return bm[i >> 6] & (UInt64(1) << UInt64(i & 63))
}

// countZeros 借助 rank 索引数 bitmap 第 i 位（不含）之前 0 的个数
func countZeros(bm: Array<UInt64>, ranks: Array<Int32>, i: Int64): Int64 {
    return i - rank64(bm, ranks, i)
}

// selectIthOne 借助 rank/select 索引返回第 i 个（0-based）1 的位置
func selectIthOne(bm: Array<UInt64>, _: Array<Int32>, selects: Array<Int32>, i: Int64): Int64 {
    return select32R64(bm, selects, i)
}

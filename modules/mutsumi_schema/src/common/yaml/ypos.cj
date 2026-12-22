package mutsumi_schema.common.yaml

import std.collection.ArrayList

public let STR_TAG: String = "!!str"
public let INT_TAG: String = "!!int"
public let FLOAT_TAG: String = "!!float"
public let BOOL_TAG: String = "!!bool"
public let NULL_TAG: String = "!!null"
public let SEQ_TAG: String = "!!seq"
public let MAP_TAG: String = "!!map"
public let BINARY_TAG: String = "!!binary"
public let TIMESTAMP_TAG: String = "!!timestamp"
public let MERGE_TAG: String = "!!merge"

// YPos：与 Unmarshal 值树并行的「位置树」，逐节点携带上游 go.yaml.in/yaml/v3
// Node 的三个报错字段——Line（值节点 start_mark 行，1 起）、Tag（!!str/!!int/
// !!bool/!!float/!!null/!!seq/!!map/!!binary/!!timestamp/!!merge）、
// Value（标量去引号后的原文；seq/map 恒为空串）。
// 值树是 HashMap/ArrayList 的通用值，解析完就丢掉了行列与 tag，而类型错文案
// （line N: cannot unmarshal !!seq into tunnel.TunnelMode）与重复键检测
// （同层键两两比对，含被覆盖的重复项）都必须依赖这些信息，故单独建树。
// 映射的 keys/vals 按文档顺序成对保存且**保留重复键**（OrderedMap 会覆盖）；
// 序列的元素保存在 items。锚点别名复用锚点节点本身（上游 d.alias 直接对
// n.Alias 递归，报错行是锚点定义行而非 *name 行）。
public class YPos {
    public let line: Int64
    public var tag: String
    public var raw: String
    // quoted：该标量节点是否带引号/块标量样式（上游 Node.Style）。带引号时
    // Node.indicatedString() 为真——tag 恒 !!str、resolve 结果恒为字符串，
    // 不再按内容猜隐式类型（port: "7890" 上游报 !!str 而非 !!int）。
    public var quoted: Bool = false
    public let keys: ArrayList<YPos> = ArrayList<YPos>()
    public let vals: ArrayList<YPos> = ArrayList<YPos>()
    public let items: ArrayList<YPos> = ArrayList<YPos>()

    public init(line!: Int64, tag!: String, raw!: String = "") {
        this.line = line
        this.tag = tag
        this.raw = raw
    }

    public func isMap(): Bool {
        return tag == MAP_TAG
    }

    public func isSeq(): Bool {
        return tag == SEQ_TAG
    }

    public func pairCount(): Int64 {
        return keys.size
    }

    // keyText：键节点原文（等价 Node.Key.Value）
    public func keyText(i: Int64): String {
        return (keys.get(i)).getOrThrow().raw
    }

    public func keyNode(i: Int64): YPos {
        return (keys.get(i)).getOrThrow()
    }

    public func valNode(i: Int64): YPos {
        return (vals.get(i)).getOrThrow()
    }

    public func addItem(n: YPos): Unit {
        items.add(n)
    }

    public func addPair(k: YPos, v: YPos): Unit {
        keys.add(k)
        vals.add(v)
    }

    // FindVal：按映射键原文定位值节点。先原文精确匹配（上游 struct 字段匹配大小写
    // 不敏感，但解码器的键取自值树，两处都可能出现），再退化为忽略大小写首命中。
    // 返回的 Int64 是文档序位次（供上层与自身遍历对齐），未找到返回 -1。
    public func FindVal(key: String): (Int64, Option<YPos>) {
        var i: Int64 = 0
        while (i < keys.size) {
            if ((keys.get(i)).getOrThrow().raw == key) {
                return (i, vals.get(i))
            }
            i += 1
        }
        i = 0
        while (i < keys.size) {
            if (equalFoldAscii((keys.get(i)).getOrThrow().raw, key)) {
                return (i, vals.get(i))
            }
            i += 1
        }
        return (-1, None)
    }
}

// NewNullPos：占位的空位置树根（解析失败/无文档时使用）。
public func NewNullPos(): YPos {
    return YPos(line: 0, tag: NULL_TAG)
}

private func equalFoldAscii(a: String, b: String): Bool {
    let ra = a.toRuneArray()
    let rb = b.toRuneArray()
    if (ra.size != rb.size) {
        return false
    }
    var i: Int64 = 0
    while (i < ra.size) {
        let x = UInt32(ra[i])
        let y = UInt32(rb[i])
        if (x == y) {
            i += 1
            continue
        }
        let upA = UInt32(r'A')
        let lowA = UInt32(r'Z')
        let step = UInt32(r'a') - upA
        var u = x
        var v = y
        if (u >= upA && u <= lowA) {
            u += step
        }
        if (v >= upA && v <= lowA) {
            v += step
        }
        if (u != v) {
            return false
        }
        i += 1
    }
    return true
}

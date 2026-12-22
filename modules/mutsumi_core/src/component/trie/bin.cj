package mutsumi_core.component.trie

// 对齐 mihomo component/trie/domain_set_bin.go + domain_map_bin.go：
// DomainSet / DomainMap 二进制序列化。
// 格式：BigEndian；DomainSet 落盘 leaves/labelBitmap/labels（不含 ranks/selects，读入重建）。

import std.collection.ArrayList
import mutsumi_base.common.io.{Reader, Writer, ReadFull, EOFException}

// === BigEndian 编解码辅助 ===

func putUint64be(v: UInt64): Array<Byte> {
    let b = Array<Byte>(8, repeat: 0)
    for (i in 0..8) {
        b[i] = UInt8((v >> UInt64((7 - i) * 8)) & 0xFF)
    }
    return b
}

func readUint64be(r: Reader): (UInt64, Option<Exception>) {
    let b = Array<Byte>(8, repeat: 0)
    let (_, err) = ReadFull(r, b, 0, 8)
    match (err) {
        case Some(e) => return (0, Some(e))
        case None => ()
    }
    var v: UInt64 = 0
    for (i in 0..8) {
        v = (v << 8) | UInt64(b[i])
    }
    return (v, None)
}

func writeAll(w: Writer, bs: Array<Byte>): Option<Exception> {
    let (n, err) = w.Write(bs, 0, bs.size)
    match (err) {
        case Some(e) => return Some(e)
        case None => ()
    }
    if (n != bs.size) {
        return Some(EOFException("short write"))
    }
    return None
}

// === DomainSet 序列化 ===

// WriteBin 将 DomainSet 以 BigEndian 写入 w。
// 布局：version(1) | leaves(len+words) | labelBitmap(len+words) | labels(len+bytes)
extend DomainSet {
    public func WriteBin(w: Writer): Option<Exception> {
        // version
        match (writeAll(w, [UInt8(1)])) {
            case Some(e) => return Some(e)
            case None => ()
        }
        // leaves
        match (writeAll(w, putUint64be(UInt64(leaves.size)))) {
            case Some(e) => return Some(e)
            case None => ()
        }
        for (d in leaves) {
            match (writeAll(w, putUint64be(d))) {
                case Some(e) => return Some(e)
                case None => ()
            }
        }
        // labelBitmap
        match (writeAll(w, putUint64be(UInt64(labelBitmap.size)))) {
            case Some(e) => return Some(e)
            case None => ()
        }
        for (d in labelBitmap) {
            match (writeAll(w, putUint64be(d))) {
                case Some(e) => return Some(e)
                case None => ()
            }
        }
        // labels
        match (writeAll(w, putUint64be(UInt64(labels.size)))) {
            case Some(e) => return Some(e)
            case None => ()
        }
        match (writeAll(w, labels)) {
            case Some(e) => return Some(e)
            case None => ()
        }
        return None
    }
}

// ReadDomainSetBin 从 r 读取 DomainSet；失败返回 (空集合, 异常)。
public func ReadDomainSetBin(r: Reader): (DomainSet, Option<Exception>) {
    // version
    let vb = Array<Byte>(1, repeat: 0)
    let (_, e0) = ReadFull(r, vb, 0, 1)
    match (e0) {
        case Some(e) => return (DomainSet(), Some(e))
        case None => ()
    }
    if (vb[0] != 1) {
        return (DomainSet(), Some(Exception("version is invalid")))
    }
    let ds = DomainSet()
    // leaves
    let (lv, e1) = readUint64be(r)
    match (e1) {
        case Some(e) => return (DomainSet(), Some(e))
        case None => ()
    }
    if (lv < 1) {
        return (DomainSet(), Some(Exception("length is invalid")))
    }
    let leaves = Array<UInt64>(Int64(lv), repeat: 0)
    for (i in 0..Int64(lv)) {
        let (d, e2) = readUint64be(r)
        match (e2) {
            case Some(e) => return (DomainSet(), Some(e))
            case None => ()
        }
        leaves[i] = d
    }
    // labelBitmap
    let (lb, e3) = readUint64be(r)
    match (e3) {
        case Some(e) => return (DomainSet(), Some(e))
        case None => ()
    }
    if (lb < 1) {
        return (DomainSet(), Some(Exception("length is invalid")))
    }
    let labelBitmap = Array<UInt64>(Int64(lb), repeat: 0)
    for (i in 0..Int64(lb)) {
        let (d, e4) = readUint64be(r)
        match (e4) {
            case Some(e) => return (DomainSet(), Some(e))
            case None => ()
        }
        labelBitmap[i] = d
    }
    // labels
    let (ll, e5) = readUint64be(r)
    match (e5) {
        case Some(e) => return (DomainSet(), Some(e))
        case None => ()
    }
    if (ll < 1) {
        return (DomainSet(), Some(Exception("length is invalid")))
    }
    let labels = Array<Byte>(Int64(ll), repeat: 0)
    let (_, e6) = ReadFull(r, labels, 0, Int64(ll))
    match (e6) {
        case Some(e) => return (DomainSet(), Some(e))
        case None => ()
    }
    ds.leaves = leaves
    ds.labelBitmap = labelBitmap
    ds.labels = labels
    ds.initIndex()
    return (ds, None)
}

// === DomainMap 序列化 ===

// WriteBin 将 DomainMap 写入 w；writeValue 序列化单个值。
// 空映射返回 "empty domainMap" 异常。
// 布局：domainSet | separator(0x00) | version(1) | values(len+elems)
extend<T> DomainMap<T> {
    public func WriteBin(w: Writer, writeValue: (Writer, T) -> Option<Exception>): Option<Exception> {
        if (IsEmpty()) {
            return Some(Exception("empty domainMap"))
        }
        match (Set().WriteBin(w)) {
            case Some(e) => return Some(e)
            case None => ()
        }
        match (writeAll(w, [UInt8(0)])) { // separator
            case Some(e) => return Some(e)
            case None => ()
        }
        match (writeAll(w, [UInt8(1)])) { // version
            case Some(e) => return Some(e)
            case None => ()
        }
        match (writeAll(w, putUint64be(UInt64(values.size)))) {
            case Some(e) => return Some(e)
            case None => ()
        }
        for (value in values) {
            match (writeValue(w, value)) {
                case Some(e) => return Some(e)
                case None => ()
            }
        }
        return None
    }
}

// ReadDomainMapBin 从 r 读取 DomainMap；readValue 反序列化单个值。
// 失败返回 (空映射, 异常)。
public func ReadDomainMapBin<T>(r: Reader, readValue: (Reader) -> (T, Option<Exception>)): (DomainMap<T>, Option<Exception>) {
    // domainSet
    let (set, e0) = ReadDomainSetBin(r)
    match (e0) {
        case Some(e) => return (DomainMap<T>(), Some(e))
        case None => ()
    }
    // separator
    let sep = Array<Byte>(1, repeat: 0)
    let (_, e1) = ReadFull(r, sep, 0, 1)
    match (e1) {
        case Some(e) => return (DomainMap<T>(), Some(e))
        case None => ()
    }
    if (sep[0] != 0) {
        return (DomainMap<T>(), Some(Exception("separator is invalid")))
    }
    // version
    let ver = Array<Byte>(1, repeat: 0)
    let (_, e2) = ReadFull(r, ver, 0, 1)
    match (e2) {
        case Some(e) => return (DomainMap<T>(), Some(e))
        case None => ()
    }
    if (ver[0] != 1) {
        return (DomainMap<T>(), Some(Exception("version is invalid")))
    }
    // values
    let (lenV, e3) = readUint64be(r)
    match (e3) {
        case Some(e) => return (DomainMap<T>(), Some(e))
        case None => ()
    }
    if (lenV < 1) {
        return (DomainMap<T>(), Some(Exception("length is invalid")))
    }
    let length = Int64(lenV)
    let vals = ArrayList<T>()
    for (i in 0..length) {
        let (v, e4) = readValue(r)
        match (e4) {
            case Some(e) => return (DomainMap<T>(), Some(e))
            case None => ()
        }
        vals.add(v)
    }
    return (DomainMap<T>(set, vals.toArray()), None)
}

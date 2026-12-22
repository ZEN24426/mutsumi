// HPACK 解码器（HTTP/2 头部压缩，RFC 7541）。
// 独立实现，参考 golang.org/x/net/http2/hpack 的解码语义；
// 仅实现解码侧（sniffer 只需要 Decoder），编码侧不移植 [-]。
// 关键语义对齐 x/net：
//   - NewDecoder(maxDynTableSize, emitFunc)：动态表上限 + 逐条回调；
//   - Write 可分片多次调用，未完成的指令缓存至下次；
//   - Huffman 解码错误（残码 >= 8 位 / 尾部非全 1 / 非法码）报错；
//   - 完整 EOS（30 位全 1）不入解码表，应报错（对齐 x/net 树实现）。
// 表格数据见 tables.cj（由 tracking/gen_hpack_tables.py 生成）。

package mutsumi_base.common.hpack

import std.collection.{ArrayList, HashMap}

public struct HeaderField {
    public let name: String
    public let value: String
    public let sensitive: Bool

    public init(name: String, value: String, sensitive: Bool) {
        this.name = name
        this.value = value
        this.sensitive = sensitive
    }

    // RFC 7541 §4.1：条目开销 = name + value 字节数 + 32
    public func size(): Int64 {
        return name.toArray().size + value.toArray().size + 32
    }

    public func toString(): String {
        return "HeaderField{name=${name}, value=${value}, sensitive=${sensitive}}"
    }
}

// Huffman 解码查找表：key = (码长 << 30) | 码值。
// 码长最大 30，码值 < 2^30，key 恒为正 Int64。
let huffmanLookup: HashMap<Int64, Byte> = buildHuffmanLookup()

func buildHuffmanLookup(): HashMap<Int64, Byte> {
    let m = HashMap<Int64, Byte>()
    for (i in 0..256) {
        let len = Int64(huffmanCodeLen[i])
        let code = Int64(huffmanCodes[i])
        m.add((len << 30) | code, UInt8(i))
    }
    return m
}

// huffmanDecode：RFC 7541 §5.2。逐位解码；
// 结尾残码必须少于 8 位且为全 1（EOS 前缀），否则抛异常。
public func huffmanDecode(v: Array<Byte>, offset: Int64, length: Int64): Array<Byte> {
    let out = ArrayList<Byte>()
    var code: Int64 = 0
    var codeLen: Int64 = 0
    let end = offset + length
    var i = offset
    while (i < end) {
        let b = UInt32(v[i])
        var bitIdx = 7
        while (bitIdx >= 0) {
            code = (code << 1) | Int64((b >> UInt32(bitIdx)) & 1)
            codeLen += 1
            if (codeLen > 30) {
                throw Exception("hpack: invalid Huffman-encoded data")
            }
            match (huffmanLookup.get((codeLen << 30) | code)) {
                case Some(s) =>
                    out.add(s)
                    code = 0
                    codeLen = 0
                case None => ()
            }
            bitIdx -= 1
        }
        i += 1
    }
    if (codeLen > 7) {
        // 不完整符号或超长填充（RFC 7541 §5.2）
        throw Exception("hpack: invalid Huffman-encoded data")
    }
    if (codeLen > 0 && code != (1 << codeLen) - 1) {
        // 尾部位必须是 EOS 的前缀（全 1）
        throw Exception("hpack: invalid Huffman-encoded data")
    }
    return out.toArray()
}

// dynamicTable：RFC 7541 §4.1 动态表。ents 追加在尾部（最新在末尾，
// HPACK 动态索引 62 = 最新条目）。std.collection.ArrayList 在 0.53.4
// 无 insert(index, e)，故用尾部追加 + 倒序索引。
class dynamicTable {
    var ents: ArrayList<HeaderField> = ArrayList<HeaderField>()
    var size: Int64 = 0
    var maxSize: Int64

    init(maxSize: Int64) {
        this.maxSize = maxSize
    }

    func setMaxSize(v: Int64): Unit {
        maxSize = v
        evict()
    }

    func add(f: HeaderField): Unit {
        ents.add(f)
        size += f.size()
        evict()
    }

    func evict(): Unit {
        while (size > maxSize && ents.size > 0) {
            let last = ents[ents.size - 1]
            size -= last.size()
            ents.remove(ents.size - 1..ents.size)
        }
    }

    // newest(i)：按“距最新的偏移”取条目（0 = 最新）。
    func newest(i: Int64): HeaderField {
        return ents[ents.size - 1 - i]
    }
}

// Decoder：流式 HPACK 头部块解码器。
// 未消费字节缓存在 buf 中，跨 Write 分片继续解析。
public class Decoder {
    let dynTab: dynamicTable
    var emitFunc: (HeaderField) -> Unit
    var closed: Bool = false
    var buf: ArrayList<Byte> = ArrayList<Byte>()
    let maxSizeLimit: Int64
    // 对齐 x/net 默认 maxStrLen = 4096 << 2
    let maxStrLen: Int64 = 4096 * 4

    public init(maxDynamicTableSize: UInt32, emitFunc: (HeaderField) -> Unit) {
        this.dynTab = dynamicTable(Int64(maxDynamicTableSize))
        this.maxSizeLimit = Int64(maxDynamicTableSize)
        this.emitFunc = emitFunc
    }

    // SetEmitFunc：替换头部字段回调（保留动态表状态——服务端按连接复用
    // 同一 Decoder 解码多流 HEADERS，RFC 7541 §2.3 动态表跨块共享）。
    public func SetEmitFunc(f: (HeaderField) -> Unit): Unit {
        this.emitFunc = f
    }

    public func Close(): Unit {
        closed = true
    }

    public func Write(p: Array<Byte>): Option<Exception> {
        return Write(p, 0, p.size)
    }

    public func Write(p: Array<Byte>, offset: Int64, length: Int64): Option<Exception> {
        if (closed) {
            return Some(Exception("hpack: Decoder is closed"))
        }
        let end = offset + length
        var i = offset
        while (i < end) {
            buf.add(p[i])
            i += 1
        }
        return parseBuffer()
    }

    // ---- 解析循环（RFC 7541 §6）----
    func parseBuffer(): Option<Exception> {
        var pos: Int64 = 0
        while (pos < buf.size) {
            let b = buf[pos]
            if ((b & 0x80) != 0) {
                // 6.1 索引表示
                match (readInteger(pos, 7)) {
                    case (Some(idx), newPos) =>
                        if (idx == 0) {
                            return Some(Exception("hpack: invalid indexed representation index 0"))
                        }
                        emitFunc(headerAt(idx))
                        pos = newPos
                    case (None, _) =>
                        return keep(pos)
                }
            } else if ((b & 0xC0) == 0x40) {
                // 6.2.1 字面量 + 增量索引
                match (readIndexedName(pos, 6)) {
                    case Some((name, newPos)) =>
                        match (readStringLiteral(newPos)) {
                            case Some((value, newPos2)) =>
                                let f = HeaderField(name, value, false)
                                dynTab.add(f)
                                emitFunc(f)
                                pos = newPos2
                            case None =>
                                return keep(pos)
                        }
                    case None =>
                        return keep(pos)
                }
            } else if ((b & 0xE0) == 0x20) {
                // 6.3 动态表大小更新
                match (readInteger(pos, 5)) {
                    case (Some(sz), newPos) =>
                        if (sz > maxSizeLimit) {
                            return Some(Exception("hpack: invalid dynamic table size update ${sz}"))
                        }
                        dynTab.setMaxSize(sz)
                        pos = newPos
                    case (None, _) =>
                        return keep(pos)
                }
            } else {
                // 6.2.2 无索引 / 6.2.3 永不索引（4 位前缀）
                match (readIndexedName(pos, 4)) {
                    case Some((name, newPos)) =>
                        match (readStringLiteral(newPos)) {
                            case Some((value, newPos2)) =>
                                emitFunc(HeaderField(name, value, false))
                                pos = newPos2
                            case None =>
                                return keep(pos)
                        }
                    case None =>
                        return keep(pos)
                }
            }
        }
        buf.clear()
        return None
    }

    // keep：保留自 pos 起的未完成字节，等待下一次 Write。
    func keep(pos: Int64): Option<Exception> {
        if (pos > 0) {
            let rest = ArrayList<Byte>()
            var i = pos
            while (i < buf.size) {
                rest.add(buf[i])
                i += 1
            }
            buf = rest
        }
        return None
    }

    // readInteger：RFC 7541 §5.1 前缀整数。返回 (值?, 新位置)；
    // 数据不足时值为 None（位置无意义）。
    func readInteger(pos: Int64, prefixBits: Int64): (Option<Int64>, Int64) {
        let mask = (1 << prefixBits) - 1
        let first = Int64(buf[pos]) & mask
        if (first < mask) {
            return (Some(first), pos + 1)
        }
        // first == mask：继续读后续字节
        var value = first
        var p = pos + 1
        var n: Int64 = 0
        while (true) {
            if (p >= buf.size) {
                return (None, p)
            }
            let m = buf[p]
            p += 1
            value += (Int64(m) & 0x7f) << n
            if ((m & 0x80) == 0) {
                return (Some(value), p)
            }
            n += 7
            if (n > 56) {
                throw Exception("hpack: integer overflow")
            }
        }
        throw Exception("hpack: unreachable")
    }

    // readIndexedName：字面量表示的名称部分（索引或字面量字符串）。
    // 返回 None 表示数据不足（或字符串/索引解码错误按需向上传播）。
    func readIndexedName(pos: Int64, prefixBits: Int64): Option<(String, Int64)> {
        match (readInteger(pos, prefixBits)) {
            case (Some(idx), newPos) =>
                if (idx != 0) {
                    return Some((headerAt(idx).name, newPos))
                }
                // idx == 0：名称为字面量字符串
                match (readStringLiteral(newPos)) {
                    case Some((name, p2)) =>
                        return Some((name, p2))
                    case None =>
                        return None
                }
            case (None, _) =>
                return None
        }
    }

    // readStringLiteral：RFC 7541 §5.2 字符串字面量（H 标志 + 长度前缀）。
    func readStringLiteral(pos: Int64): Option<(String, Int64)> {
        if (pos >= buf.size) {
            return None
        }
        let h = (buf[pos] & 0x80) != 0
        match (readInteger(pos, 7)) {
            case (Some(len), p) =>
                if (len > maxStrLen) {
                    throw Exception("hpack: string too long")
                }
                if (p + len > buf.size) {
                    return None
                }
                var raw: Array<Byte>
                if (h) {
                    raw = huffmanDecode(toArray(p, len), 0, len)
                    if (raw.size > maxStrLen) {
                        throw Exception("hpack: string too long")
                    }
                } else {
                    raw = toArray(p, len)
                }
                return Some((String.fromUtf8(raw), p + len))
            case (None, _) =>
                return None
        }
    }

    func toArray(pos: Int64, len: Int64): Array<Byte> {
        let out = Array<Byte>(len, { _ => 0 })
        var i: Int64 = 0
        while (i < len) {
            out[i] = buf[pos + i]
            i += 1
        }
        return out
    }

    // headerAt：HPACK 索引。1..61 静态表，62.. 动态表（62 = 最新条目）。
    func headerAt(idx: Int64): HeaderField {
        if (idx <= 0 || idx > 61 + dynTab.ents.size) {
            throw Exception("hpack: invalid index ${idx}")
        }
        if (idx <= 61) {
            return staticTable[idx - 1]
        }
        return dynTab.newest(idx - 62)
    }
}

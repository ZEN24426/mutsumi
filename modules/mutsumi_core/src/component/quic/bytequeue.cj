package mutsumi_core.component.quic

import std.collection.ArrayList

// 收侧字节队列：入队只持有已解码帧的数组引用（零拷贝），出队做一次精确分配 + 每片整体赋值。
// 用于替换 ArrayList<Byte> 的逐字节 add——HY2/TUIC 下载路径上每个字节原本要被四处单元素循环各摸一遍。
// SDK 1.0.6 的 ArrayList 没有 addAll，+= 对 ArrayList 非原地，
// 因此整体切片赋值 dst[a..b] = src（与 common/buf/buf.cj:210 同形）是唯一可用的批量原语。
public class ByteQueue {
    private var chunks: ArrayList<Array<Byte>> = ArrayList<Array<Byte>>()
    private var total: Int64 = 0

    public func Add(chunk: Array<Byte>): Unit {
        if (chunk.size > 0) {
            chunks.add(chunk)
            total += chunk.size
        }
    }

    public func Size(): Int64 {
        return total
    }

    // 取走全部字节并清空：队列不再持有 chunk 引用，大队不会像 ArrayList 那样留着容量。
    public func ReadAll(): Array<Byte> {
        if (total == 0) {
            return Array<Byte>(0, repeat: 0)
        }
        let out = Array<Byte>(total, repeat: 0)
        var pos: Int64 = 0
        for (chunk in chunks) {
            out[pos..(pos + chunk.size)] = chunk
            pos += chunk.size
        }
        Clear()
        return out
    }

    public func Clear(): Unit {
        chunks = ArrayList<Array<Byte>>()
        total = 0
    }
}

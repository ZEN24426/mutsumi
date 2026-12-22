package mutsumi_core.component.memory

// 对齐 mihomo component/memory/memory_linux.go。
// GetMemoryInfo 读 /proc/<pid>/statm 换算 RSS/VMS。
// 差异：pageSize 硬编码 4096（Cangjie std 无 Getpagesize；Linux x86_64/arm64
// 均 4096）；HOST_PROC 环境变量不支持（容器场景 [-]）。

import std.fs

public struct MemoryInfoStat {
    public let RSS: UInt64
    public let VMS: UInt64

    public init(rss: UInt64, vms: UInt64) {
        this.RSS = rss
        this.VMS = vms
    }
}

let pageSize: UInt64 = 4096

// GetMemoryInfo：返回 (info?, err)。statm 缺失或格式非法时 err 置位。
public func GetMemoryInfo(pid: Int32): (Option<MemoryInfoStat>, Option<Exception>) {
    let path = "/proc/${pid}/statm"
    let bytes: Array<Byte>
    try {
        bytes = fs.File.readFrom(path)
    } catch (e: Exception) {
        return (None, Some(e))
    }
    let content = String.fromUtf8(bytes)
    let fields = content.split(" ")
    if (fields.size < 2) {
        return (None, Some(Exception("invalid statm format: ${content}")))
    }
    let vms = match (parseUInt64(fields[0])) {
        case Some(v) => v
        case None => return (None, Some(Exception("invalid statm vms: ${fields[0]}")))
    }
    let rss = match (parseUInt64(fields[1])) {
        case Some(v) => v
        case None => return (None, Some(Exception("invalid statm rss: ${fields[1]}")))
    }
    return (Some(MemoryInfoStat(rss * pageSize, vms * pageSize)), None)
}

func parseUInt64(s: String): Option<UInt64> {
    if (s.size == 0) {
        return None
    }
    var v: UInt64 = 0
    for (c in s.toArray()) {
        if (c < 48 || c > 57) {
            return None
        }
        v = v * 10 + UInt64(c - 48)
    }
    return Some(v)
}

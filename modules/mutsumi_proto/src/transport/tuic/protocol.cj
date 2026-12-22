package mutsumi_proto.transport.tuic

// TUIC v5 协议编解码（对齐 mihomo transport/tuic/v5/protocol.go）。
// 命令：Authenticate(0x00)/Connect(0x01)/Packet(0x02)/Dissociate(0x03)/Heartbeat(0x04)。

import std.collection.{ArrayList, HashMap}
import std.convert.*
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.net
import mutsumi_base.common.netip

public let TuicVersion: Byte = 0x05

public class TuicAddress {
    public var Host: String = ""
    public var Port: UInt16 = 0

    public init(host: String, port: UInt16) {
        this.Host = host
        this.Port = port
    }

    public func String(): String {
        return net.JoinHostPort(this.Host, "${Int64(this.Port)}")
    }
}

// 解析 SOCKS5 风格地址（atyp + addr + port BE），返回 (addr, 新偏移)。
public func ReadTuicAddress(data: Array<Byte>, start: Int64): Option<(TuicAddress, Int64)> {
    if (start >= data.size) {
        return None
    }
    var pos = start
    let atyp = data[pos]
    pos += 1
    var host = ""
    if (atyp == 1) {
        if (pos + 4 > data.size) { return None }
        host = "${Int64(data[pos])}.${Int64(data[pos + 1])}.${Int64(data[pos + 2])}.${Int64(data[pos + 3])}"
        pos += 4
    } else if (atyp == 4) {
        if (pos + 16 > data.size) { return None }
        match (netip.AddrFromSlice(data[pos..pos + 16])) {
            case Some(ip) => host = ip.toString()
            case None => return None
        }
        pos += 16
    } else if (atyp == 3) {
        if (pos >= data.size) { return None }
        let n = Int64(data[pos])
        pos += 1
        if (pos + n > data.size) { return None }
        host = String.fromUtf8(data[pos..pos + n])
        pos += n
    } else {
        return None
    }
    if (pos + 2 > data.size) { return None }
    let port = UInt16((Int64(data[pos]) << 8) | Int64(data[pos + 1]))
    pos += 2
    return Some((TuicAddress(host, port), pos))
}

// 编码地址；无法解析时返回 false。
public func WriteTuicAddress(out: ArrayList<Byte>, addr: String): Bool {
    let hp = try { net.SplitHostPort(addr) } catch (_: Exception) { return false }
    let portOpt = Int64.tryParse(hp.Port)
    if (portOpt.isNone()) { return false }
    let port = Int64(portOpt.getOrThrow())
    if (port < 0 || port > 65535) { return false }
    match (netip.ParseAddr(hp.Host)) {
        case Some(ip) =>
            let raw = ip.AsSlice()
            if (raw.size == 4) {
                out.add(1)
            } else {
                out.add(4)
            }
            for (b in raw) { out.add(b) }
        case None =>
            let nb = hp.Host.toArray()
            if (nb.size > 255) { return false }
            out.add(3)
            out.add(UInt8(nb.size))
            for (b in nb) { out.add(b) }
    }
    out.add(UInt8((port >> 8) & 0xff))
    out.add(UInt8(port & 0xff))
    return true
}

public class TuicPacket {
    public var assocId: UInt16 = 0
    public var pktId: UInt16 = 0
    public var fragTotal: Int64 = 1
    public var fragId: Int64 = 0
    public var addr: String = ""
    public var data: Array<Byte> = Array<Byte>(0, repeat: 0)

    public init() {
    }
}

// Packet 命令（0x05 0x02 assoc u16 pkt u16 fragTotal u8 fragId u8 size u16 addr data）。
public func ParseTuicPacket(data: Array<Byte>): Option<TuicPacket> {
    if (data.size < 12) { return None }
    if (data[0] != TuicVersion || data[1] != 0x02) { return None }
    let p = TuicPacket()
    p.assocId = UInt16(Int64(data[2]) * 256 + Int64(data[3]))
    p.pktId = UInt16(Int64(data[4]) * 256 + Int64(data[5]))
    p.fragTotal = Int64(data[6])
    p.fragId = Int64(data[7])
    let size = Int64(data[8]) * 256 + Int64(data[9])
    match (ReadTuicAddress(data, 10)) {
        case Some((a, pos)) =>
            p.addr = a.String()
            if (pos + size > data.size) { return None }
            p.data = data[pos..pos + size]
            if (p.fragTotal == 0) { p.fragTotal = 1 }
            return Some(p)
        case None =>
            return None
    }
}

public func SerializeTuicPacket(p: TuicPacket): Option<Array<Byte>> {
    let out = ArrayList<Byte>()
    out.add(TuicVersion)
    out.add(0x02)
    out.add(UInt8((Int64(p.assocId) >> 8) & 0xff))
    out.add(UInt8(Int64(p.assocId) & 0xff))
    out.add(UInt8((Int64(p.pktId) >> 8) & 0xff))
    out.add(UInt8(Int64(p.pktId) & 0xff))
    out.add(UInt8(p.fragTotal & 0xff))
    out.add(UInt8(p.fragId & 0xff))
    out.add(UInt8((Int64(p.data.size) >> 8) & 0xff))
    out.add(UInt8(Int64(p.data.size) & 0xff))
    if (!WriteTuicAddress(out, p.addr)) {
        return None
    }
    for (b in p.data) { out.add(b) }
    return Some(out.toArray())
}

// Connect 命令：0x05 0x01 + addr。
public func ParseTuicConnect(data: Array<Byte>): Option<(String, Int64)> {
    if (data.size < 3) { return None }
    if (data[0] != TuicVersion || data[1] != 0x01) { return None }
    match (ReadTuicAddress(data, 2)) {
        case Some((a, pos)) => return Some((a.String(), pos))
        case None => return None
    }
}

// Authenticate：0x05 0x00 + UUID(16) + TOKEN(32)。
public class TuicAuth {
    public var uuid: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var token: Array<Byte> = Array<Byte>(0, repeat: 0)

    public init() {
    }
}

public func ParseTuicAuth(data: Array<Byte>): Option<TuicAuth> {
    if (data.size < 50) { return None }
    if (data[0] != TuicVersion || data[1] != 0x00) { return None }
    let a = TuicAuth()
    a.uuid = Array<Byte>(16, repeat: 0)
    for (i in 0..16) { a.uuid[i] = data[2 + i] }
    a.token = Array<Byte>(32, repeat: 0)
    for (i in 0..32) { a.token[i] = data[18 + i] }
    return Some(a)
}

public func ParseTuicDissociate(data: Array<Byte>): Option<UInt16> {
    if (data.size < 4) { return None }
    if (data[0] != TuicVersion || data[1] != 0x03) { return None }
    return Some(UInt16(Int64(data[2]) * 256 + Int64(data[3])))
}

// UUID 文本（带/不带连字符）规范化为 32 位小写 hex；失败返回 None。
public func NormalizeUuid(text: String): Option<String> {
    var s = ""
    for (b in text.toArray()) {
        if (b == 0x2d) { continue }
        if (b >= 0x41 && b <= 0x46) {
            s += String.fromUtf8([UInt8(b + 32)])
        } else if ((b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66)) {
            s += String.fromUtf8([b])
        } else {
            return None
        }
    }
    if (s.size != 32) { return None }
    return Some(s)
}

public func UuidBytes(hex: String): Option<Array<Byte>> {
    if (hex.size != 32) { return None }
    let out = Array<Byte>(16, repeat: 0)
    var i: Int64 = 0
    while (i < 16) {
        let h = hexNib(hex.toArray()[i * 2])
        let l = hexNib(hex.toArray()[i * 2 + 1])
        if (h < 0 || l < 0) { return None }
        out[i] = UInt8(h * 16 + l)
        i += 1
    }
    return Some(out)
}

func hexNib(b: Byte): Int64 {
    if (b >= 0x30 && b <= 0x39) { return Int64(b - 0x30) }
    if (b >= 0x61 && b <= 0x66) { return Int64(b - 0x61 + 10) }
    return -1
}

// 分片重组：键为 assocId/pktId。
public class TuicDefrag {
    private let parts: TuicDefragMap = TuicDefragMap()

    public init() {
    }

    // 返回重组完成的包（fragTotal==1 时直接返回）。
    public func Accept(p: TuicPacket): Option<TuicPacket> {
        if (p.fragTotal <= 1) {
            return Some(p)
        }
        let key = "${Int64(p.assocId)}:${Int64(p.pktId)}"
        return parts.Feed(key, p)
    }

    public func DropOld(): Unit {
        parts.DropOld()
    }
}
class TuicDefragEntry {
    var total: Int64 = 0
    var addr: String = ""
    var createdMs: Int64 = 0
    var parts: HashMap<Int64, Array<Byte>> = HashMap<Int64, Array<Byte>>()
}

public class TuicDefragMap {
    private let lock: Mutex = Mutex()
    private let entries: HashMap<String, TuicDefragEntry> = HashMap<String, TuicDefragEntry>()

    public init() {
    }

    public func Feed(key: String, p: TuicPacket): Option<TuicPacket> {
        lock.lock()
        try {
            var e = entries.get(key)
            if (e.isNone()) {
                let ne = TuicDefragEntry()
                ne.total = p.fragTotal
                ne.addr = p.addr
                ne.createdMs = DateTime.now().toUnixTimeStamp().toMilliseconds()
                entries.add(key, ne)
                e = Some(ne)
            }
            let ent = e.getOrThrow()
            if (ent.total != p.fragTotal) {
                ent.parts.clear()
                ent.total = p.fragTotal
            }
            let copy = Array<Byte>(p.data.size, repeat: 0)
            for (i in 0..p.data.size) { copy[i] = p.data[i] }
            ent.parts.add(p.fragId, copy)
            if (ent.parts.size < ent.total) {
                return None
            }
            let all = ArrayList<Byte>()
            var i: Int64 = 0
            while (i < ent.total) {
                match (ent.parts.get(i)) {
                    case Some(part) =>
                        for (b in part) { all.add(b) }
                    case None =>
                        return None
                }
                i += 1
            }
            entries.remove(key)
            let full = TuicPacket()
            full.assocId = p.assocId
            full.pktId = p.pktId
            full.fragTotal = 1
            full.fragId = 0
            full.addr = ent.addr
            full.data = all.toArray()
            return Some(full)
        } finally {
            lock.unlock()
        }
    }

    public func DropOld(): Unit {
        let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
        lock.lock()
        try {
            let dead = ArrayList<String>()
            for ((k, v) in entries) {
                if (now - v.createdMs > 8000) {
                    dead.add(k)
                }
            }
            for (k in dead) { entries.remove(k) }
        } finally {
            lock.unlock()
        }
    }
}


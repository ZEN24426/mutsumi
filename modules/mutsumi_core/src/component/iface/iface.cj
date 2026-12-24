// 对齐 mihomo component/iface/iface.go（191 行）完整版：
//   - anet 等效物：FFI getifaddrs 枚举接口/地址/掩码（probe-ifaddrs 探针实证，
//     2026-12-07：CPointer<T>.read()/read(offset) 为 FFI 读写唯一姿势——[]/-> 均不支持；
//     二级指针构造 = acquireArrayRawData(Array<CPointer<T>>).pointer；
//     @C struct 成员必须显式 init；acquireArrayRawData 需 unsafe 上下文；
//     CString 唯一构造路径 LibC.mallocCString（unsafe）；
//     UInt64.toString(base) 不存在（仅无参）；
//     libc 符号 getifaddrs/freeifaddrs 零 link-option 直接解析）
//   - 接口元数据（Index/MTU/HardwareAddr）：/sys/class/net/<name>/{ifindex,mtu,address}
//     （anet 在 Linux 走 netlink，Cangjie 无 netlink 绑定，/sys 等效降级；flags 取
//     getifaddrs ifa_flags——与内核 ifindex 同源）
//   - ResolveInterfaceByAddr：ifMapByAddr 精确匹配（上游 bart.Table LPM 兜底降级 [-]：
//     唯一消费面 listener/sing_tun/iface.go:72 属 sing_tun [-] 长期项，精确匹配语义等价）
//   - IsLocalIp：cache.ifMapByAddr 精确查（上游 iface.go:140 语义；旧降级实现
//     unspecified/loopback 短路 + UDP bind 探测已被本版替换）
//   - PickIPv4Addr/PickIPv6Addr：对照 iface.go:153-191 pickIPAddr（fallback 排除
//     link-local、destination 在子网内优先）
package mutsumi_core.component.iface

import std.collection.{ArrayList, HashMap}
import std.fs
import std.math.countOnes

import mutsumi_base.common.netip
import mutsumi_base.common.singledo
import mutsumi_base.common.pool.TinySlabPool

// ===== FFI getifaddrs =====

// ifaddrs（glibc net/if.h 布局：x86_64 下 next@0/name@8/flags@16/pad@20/
// addr@24/netmask@32/ifu@40/data@48；@C struct 由 cjc 按 C 布局排布）。
@C
struct ifaddrsRec {
    var ifa_next: CPointer<ifaddrsRec> = CPointer<ifaddrsRec>()
    var ifa_name: CString = unsafe { LibC.mallocCString("") }
    var ifa_flags: UInt32 = 0
    var ifa_addr: CPointer<UInt8> = CPointer<UInt8>()
    var ifa_netmask: CPointer<UInt8> = CPointer<UInt8>()
    var ifa_dstaddr: CPointer<UInt8> = CPointer<UInt8>()
    var ifa_data: CPointer<UInt8> = CPointer<UInt8>()
}

@C
foreign func getifaddrs(ifap: CPointer<CPointer<ifaddrsRec>>): Int32

@C
foreign func freeifaddrs(ifa: CPointer<ifaddrsRec>): Unit

// ===== 常量与错误 =====

// net.Flags 位（Linux if.h IFF_*）
public let FlagUp: UInt32 = 0x1
public let FlagBroadcast: UInt32 = 0x2
public let FlagLoopback: UInt32 = 0x8
public let FlagPointToPoint: UInt32 = 0x10
public let FlagMulticast: UInt32 = 0x1000

// 地址族（Linux socket.h）
let afInet: Int64 = 2
let afInet6: Int64 = 10

// ===== Interface（对照 net.Interface 等效聚合；引用语义对齐上游 *Interface map 共享）=====

public class Interface {
    public var Index: Int64 = 0
    public var MTU: Int64 = 0
    public var Name: String = ""
    // MAC 地址（/sys/class/net/<name>/address 解析；空数组=不可用）
    public var HardwareAddr: Array<UInt8> = Array<UInt8>(0, { _ => UInt8(0) })
    public var Flags: UInt32 = 0
    public var Addresses: Array<netip.Prefix> = Array<netip.Prefix>(0, { _ => netip.PrefixFrom(netip.Addr(), 0) })

    // PickIPv4Addr 对照 iface.go:153：accept = addr.Addr().Is4()
    public func PickIPv4Addr(destination: netip.Addr): (Option<netip.Prefix>, Option<Exception>) {
        return pickIPAddr(destination, { p: netip.Prefix => p.addr.Is4() })
    }

    // PickIPv6Addr 对照 iface.go:159：accept = addr.Addr().Is6()
    public func PickIPv6Addr(destination: netip.Addr): (Option<netip.Prefix>, Option<Exception>) {
        return pickIPAddr(destination, { p: netip.Prefix => p.addr.Is6() })
    }

    // pickIPAddr 对照 iface.go:165：首个非 link-local 作 fallback，
    // destination 有效时优先取包含它的子网；无候选报 ErrAddrNotFound。
    private func pickIPAddr(destination: netip.Addr, accept: (netip.Prefix) -> Bool): (Option<netip.Prefix>, Option<Exception>) {
        var fallback: Option<netip.Prefix> = None
        for (addrV in Addresses) {
            if (!accept(addrV)) {
                continue
            }
            if (fallback.isNone() && !addrV.addr.IsLinkLocalUnicast()) {
                fallback = Some(addrV)
                if (!destination.IsValid()) {
                    break
                }
            }
            if (destination.IsValid() && addrV.Contains(destination)) {
                return (Some(addrV), None)
            }
        }
        if (fallback.isNone()) {
            return (None, Some(Exception("addr not found")))
        }
        return (fallback, None)
    }
}

// ===== 缓存（对照 iface.go:29-98 ifaceCache + singledo 20s）=====

class ifaceCache {
    var ifMapByName: HashMap<String, Interface> = HashMap<String, Interface>()
    var ifMapByAddr: HashMap<netip.Addr, Interface> = HashMap<netip.Addr, Interface>()
}

let caches = singledo.NewSingle<ifaceCache>(Duration.second * 20)

func getCache(): (Option<ifaceCache>, Option<Exception>) {
    let (v, err, _) = caches.Do({ => buildCache() })
    return (v, err)
}

// rawIfEntry：单条 getifaddrs 记录（接口名 + flags + 可选地址前缀）
struct rawIfEntry {
    let name: String
    let flags: UInt32
    let prefix: Option<netip.Prefix> // AF_PACKET 等无地址记录为 None

    init(name: String, flags: UInt32, prefix: Option<netip.Prefix>) {
        this.name = name
        this.flags = flags
        this.prefix = prefix
    }
}

// readFFIByte：unsafe 读 CPointer<UInt8> 偏移字节（helper 收敛 unsafe 边界）。
func readFFIByte(p: CPointer<UInt8>, off: Int64): UInt8 {
    return unsafe { p.read(off) }
}

// readFFIBytes：读偏移起 len 字节。
func readFFIBytes(p: CPointer<UInt8>, off: Int64, len: Int64): Array<UInt8> {
    let out = Array<UInt8>(len, repeat: 0)
    for (i in 0..len) {
        out[i] = readFFIByte(p, off + i)
    }
    return out
}

// maskBits：netmask 地址字节 popcount（v4 偏移 4 起 4 字节 / v6 偏移 8 起 16 字节）。
func maskBits(p: CPointer<UInt8>, off: Int64, len: Int64): Int64 {
    var ones = 0
    for (i in 0..len) {
        ones += countOnes(UInt64(readFFIByte(p, off + i)))
    }
    return ones
}

// listIfaddrs：getifaddrs 链表遍历 → 记录数组（释放链表后返回纯 Cangjie 数据）。
func listIfaddrs(): (Array<rawIfEntry>, Option<Exception>) {
    // 二级指针存储放在堆外 TinySlab（不再钉住托管数组）。
    let slab = TinySlabPool.Borrow()
    try {
        let pOut = unsafe { CPointer<CPointer<ifaddrsRec>>(slab.ptr) }
        unsafe { pOut.write(CPointer<ifaddrsRec>()) }
        let rc = unsafe { getifaddrs(pOut) }
        if (rc != 0) {
            return (Array<rawIfEntry>(0, { _ => rawIfEntry("", 0, None) }), Some(Exception("getifaddrs failed: ${rc}")))
        }
        let head = unsafe { pOut.read() }
        try {
            let out = ArrayList<rawIfEntry>(0)
            var ifa = head
            while (ifa.isNotNull()) {
                let rec = unsafe { ifa.read() } // struct 值拷贝，释放链表前完成所有读取
                let name = unsafe { rec.ifa_name.toString() }
                var prefix: Option<netip.Prefix> = None
                if (rec.ifa_addr.isNotNull()) {
                    let family = Int64(readFFIByte(rec.ifa_addr, 0)) | (Int64(readFFIByte(rec.ifa_addr, 1)) << 8)
                    if (family == afInet) {
                        // sockaddr_in：port@2 / addr@4 起 4 字节
                        let ip = netip.AddrFrom4(readFFIBytes(rec.ifa_addr, 4, 4))
                        var bits = 32 // netmask 缺失（ptp）时 *net.IPAddr 语义：PrefixFrom(ip, ip.BitLen())
                        if (rec.ifa_netmask.isNotNull()) {
                            bits = maskBits(rec.ifa_netmask, 4, 4)
                        }
                        prefix = Some(netip.PrefixFrom(ip, bits))
                    } else if (family == afInet6) {
                        // sockaddr_in6：port@2 / flowinfo@4 / addr@8 起 16 字节
                        let ip = netip.AddrFrom16(readFFIBytes(rec.ifa_addr, 8, 16))
                        var bits = 128
                        if (rec.ifa_netmask.isNotNull()) {
                            bits = maskBits(rec.ifa_netmask, 8, 16)
                        }
                        prefix = Some(netip.PrefixFrom(ip, bits))
                    }
                }
                out.add(rawIfEntry(name, rec.ifa_flags, prefix))
                ifa = rec.ifa_next
            }
            return (out.toArray(), None)
        } finally {
            unsafe { freeifaddrs(head) }
        }
    } finally {
        TinySlabPool.Release(slab)
    }
}

// readSysNetFile：读 /sys/class/net/<name>/<leaf>（trim；失败返回 ""）。
func readSysNetFile(name: String, leaf: String): String {
    let path = "/sys/class/net/${name}/${leaf}"
    try {
        let data = fs.File.readFrom(path)
        return String.fromUtf8(data).trimAscii()
    } catch (e: Exception) {
        return ""
    }
}

// parseHwAddr："aa:bb:cc:dd:ee:ff" → 字节数组（空串/格式不符返回空数组）。
func parseHwAddr(s: String): Array<UInt8> {
    if (s.size == 0) {
        return Array<UInt8>(0, { _ => UInt8(0) })
    }
    let parts = s.split(":")
    let out = ArrayList<UInt8>(0)
    for (part in parts) {
        if (part.size != 2) {
            return Array<UInt8>(0, { _ => UInt8(0) })
        }
        var v = UInt32(0)
        var ok = true
        for (c in part.toArray()) {
            v = v * UInt32(16)
            if (c >= 0x30 && c <= 0x39) {
                v += UInt32(c) - UInt32(0x30)
            } else if (c >= 0x61 && c <= 0x66) {
                v += UInt32(c) - UInt32(0x61) + UInt32(10)
            } else if (c >= 0x41 && c <= 0x46) {
                v += UInt32(c) - UInt32(0x41) + UInt32(10)
            } else {
                ok = false
                break
            }
        }
        if (!ok || v > UInt32(255)) {
            return Array<UInt8>(0, { _ => UInt8(0) })
        }
        out.add(UInt8(v))
    }
    return out.toArray()
}

// buildCache：枚举 + 聚合（对照 iface.go:37-98 getCache 闭包体）。
func buildCache(): (ifaceCache, Option<Exception>) {
    let (entries, err) = listIfaddrs()
    if (err.isSome()) {
        return (ifaceCache(), err)
    }
    let cache = ifaceCache()
    // 按 name 分组（同接口多条记录：AF_PACKET + 各族地址）
    let byName = HashMap<String, ArrayList<rawIfEntry>>()
    for (e in entries) {
        match (byName.get(e.name)) {
            case Some(list) =>
                list.add(e)
            case None =>
                let list = ArrayList<rawIfEntry>(0)
                list.add(e)
                byName.add(e.name, list)
        }
    }
    for ((name, list) in byName) {
        let first = list[0]
        let ifaceObj = Interface()
        ifaceObj.Name = name
        ifaceObj.Flags = first.flags
        ifaceObj.Index = readSysInt(readSysNetFile(name, "ifindex"))
        ifaceObj.MTU = readSysInt(readSysNetFile(name, "mtu"))
        ifaceObj.HardwareAddr = parseHwAddr(readSysNetFile(name, "address"))
        let addrList = ArrayList<netip.Prefix>(0)
        for (e in list) {
            if (e.prefix.isSome()) {
                addrList.add(e.prefix.getOrThrow())
            }
        }
        ifaceObj.Addresses = addrList.toArray()
        cache.ifMapByName.add(name, ifaceObj)
        // interface down：只进 name 表（iface.go:86-88）
        if ((first.flags & FlagUp) == UInt32(0)) {
            continue
        }
        for (p in ifaceObj.Addresses) {
            cache.ifMapByAddr.add(p.addr, ifaceObj)
        }
    }
    return (cache, None)
}

// readSysInt：数字字符串 → Int64（空/非法返回 0）。
func readSysInt(s: String): Int64 {
    if (s.size == 0) {
        return 0
    }
    var v = Int64(0)
    var started = false
    for (c in s.toArray()) {
        if (c < 0x30 || c > 0x39) {
            return 0
        }
        v = v * 10 + Int64(c) - Int64(0x30)
        started = true
    }
    if (!started) {
        return 0
    }
    return v
}

// ===== 公共 API（对照 iface.go:100-151）=====

// Interfaces 返回全部接口（含 down）。
public func Interfaces(): (HashMap<String, Interface>, Option<Exception>) {
    let (cacheOpt, err) = getCache()
    if (err.isSome()) {
        return (HashMap<String, Interface>(), err)
    }
    return (cacheOpt.getOrThrow().ifMapByName, None)
}

// ResolveInterface 按名查接口（未找到报 "interface not found"）。
public func ResolveInterface(name: String): (Option<Interface>, Option<Exception>) {
    let (ifaces, err) = Interfaces()
    if (err.isSome()) {
        return (None, err)
    }
    match (ifaces.get(name)) {
        case Some(iface) =>
            return (Some(iface), None)
        case None =>
            return (None, Some(Exception("interface not found")))
    }
}

// ResolveInterfaceByAddr 按地址查接口（精确匹配；上游 bart LPM 兜底降级 [-]，
// 唯一消费面 sing_tun）。
public func ResolveInterfaceByAddr(addr: netip.Addr): (Option<Interface>, Option<Exception>) {
    let (cacheOpt, err) = getCache()
    if (err.isSome()) {
        return (None, err)
    }
    match (cacheOpt.getOrThrow().ifMapByAddr.get(addr)) {
        case Some(iface) =>
            return (Some(iface), None)
        case None =>
            return (None, Some(Exception("interface not found")))
    }
}

// IsLocalIp：addr 是否在某个 up 接口上（iface.go:140 ifMapByAddr 精确查）。
public func IsLocalIp(addr: netip.Addr): (Bool, Option<Exception>) {
    let (cacheOpt, err) = getCache()
    if (err.isSome()) {
        return (false, err)
    }
    return (cacheOpt.getOrThrow().ifMapByAddr.contains(addr), None)
}

// FlushCache 清空接口地址缓存。
public func FlushCache(): Unit {
    caches.Reset()
}

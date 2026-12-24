package mutsumi_core.component.process

// 对齐 mihomo component/process（process.go + process_linux.go 的 procfs 路径）。
//
// 平台降级说明（Linux Cangjie 实测约束）：
//   - netlink INET_DIAG 路径 [-]：std.net 无 AF_NETLINK socket，uid/inode 一律走
//     /proc/net/{tcp,tcp6,udp,udp6}（上游 android 分支的同款降级）；
//   - 进程名解析 resolveProcessNameByProcSearch：readlink(2) 经 libc FFI 补齐
//     （std.fs 无 readlink，fsprobe 实证）；进程属主用 /proc/<pid>/status 的
//     "Uid:" 首字段（real uid），等价上游 stat(pid).Uid 过滤且无架构相关偏移。
//
// /proc/net/tcp 行格式（proc(5)）：
//   sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ...

import std.collection.ArrayList
import std.fs
import std.sort.sort

import mutsumi_base.common.netip
import mutsumi_base.common.pool.{SmallSlabPool}
import mutsumi_base.common.utils
import mutsumi_contract.constant

// ===== libc FFI：readlink(2) =====

@C
foreign func readlink(path: CString, buf: CPointer<UInt8>, bufsiz: IntNative): IntNative

@C
foreign func free(p: CString): Unit

public let ErrInvalidNetwork: Exception = Exception("invalid network")
public let ErrPlatformNotSupport: Exception = Exception("not support on this platform")
public let ErrNotFound: Exception = Exception("process not found")
func errProcessNotFound(uid: UInt32, inode: UInt64): Exception {
    return Exception("process of uid(${uid}),inode(${inode}) not found")
}

// PackageNameResolver：进程→应用包名解析器（上游 Android/CMFA 路径注入点）。
// Cangjie 无 Go 的函数变量 nil 语义，改 Option 承载。
public type PackageNameResolver = (constant.Metadata) -> (String, Option<Exception>)

public var DefaultPackageNameResolver: Option<PackageNameResolver> = None

// FindPackageName：查 metadata 对应的应用包名（非 Android 平台一律不支持，
// 上游 DefaultPackageNameResolver 为 nil 时返回 ErrPlatformNotSupport）。
public func FindPackageName(metadata: constant.Metadata): (String, Option<Exception>) {
    match (DefaultPackageNameResolver) {
        case Some(resolver) =>
            return resolver(metadata)
        case None =>
            return ("", Some(ErrPlatformNotSupport))
    }
}

// FindProcessName：查 (network, srcIP, srcPort) 对应本机 socket 的 (uid, 进程路径)。
// 网络名取前缀：tcp* / udp*（对齐上游）。
public func FindProcessName(network: String, srcIP: netip.Addr, srcPort: Int64): (UInt32, String, Option<Exception>) {
    let (uid, inode, sockErr) = resolveSocketByProcFS(network, srcIP, srcPort)
    if (sockErr.isSome()) {
        return (0, "", sockErr)
    }
    let (name, blocked) = resolveProcessNameByProcSearch(inode, uid)
    if (name.size > 0) {
        return (uid, name, None)
    }
    // 上游 android 分支：inode 定位失败但 uid 已知时按 UID 兜底
    // （Android/OHOS 上 app 进程共享 UID 且 fd 目录不可读）。
    // blocked 守卫使 Linux root 场景不会误兜底（fd 可读时不进此路）。
    if (blocked && uid != 0) {
        let byUid = resolveProcessNameByUID(uid)
        if (byUid.size > 0) {
            return (uid, byUid, None)
        }
    }
    return (uid, "", Some(errProcessNotFound(uid, inode)))
}

// readLink：readlink(2)。失败返回 ("", false)。
func readLink(path: String): (String, Bool) {
    let slab = SmallSlabPool.Borrow()
    try {
        let cs = unsafe { LibC.mallocCString(path) }
        if (cs.isNull()) {
            return ("", false)
        }
        try {
            let n = unsafe { readlink(cs, slab.ptr, 4096) }
            var out = ""
            if (n > 0) {
                let len = Int64(n)
                let raw = Array<UInt8>(len, { _ => UInt8(0) })
                for (i in 0..len) {
                    raw[i] = unsafe { slab.ptr.read(i) }
                }
                out = String.fromUtf8(raw)
            }
            return (out, n > 0)
        } finally {
            unsafe { free(cs) }
        }
    } finally {
        SmallSlabPool.Release(slab)
    }
}

// listProcDir：列目录名。ok=false 表示不可读（EACCES/ENOENT）——上游 continue 语义。
func listProcDir(path: String): (Array<String>, Bool) {
    let out = ArrayList<String>()
    try {
        for (fi in fs.Directory.readFrom(path)) {
            out.add(fi.name)
        }
    } catch (e: Exception) {
        return (out.toArray(), false)
    }
    // 上游 os.ReadDir 返回按名排序的条目，inode 命中时取“排序后第一个”匹配的 pid/fd；
    // 仓颉 readFrom 是 getdents 原序，不排序会在多进程共享同一 socket 时给出不同进程名。
    let names = out.toArray()
    sort(names)
    return (names, true)
}

// readFileString：读文本文件，失败返回 ""。
func readFileString(path: String): String {
    try {
        return String.fromUtf8(fs.File.readFrom(path))
    } catch (e: Exception) {
        return ""
    }
}

// procRealUid：/proc/<pid>/status 的 "Uid:" 首字段（real uid）。
func procRealUid(pid: String): Option<UInt32> {
    let status = readFileString("/proc/${pid}/status")
    if (status.size == 0) {
        return None
    }
    for (rawLine in status.split("\n")) {
        let line = utils.TrimSpace(rawLine)
        if (!line.startsWith("Uid:")) {
            continue
        }
        let fields = splitFields(line[4..line.size])
        if (fields.size == 0) {
            return None
        }
        return parseUInt32(fields[0])
    }
    return None
}

// isPid：全数字（对齐上游 strings.IndexFunc(!unicode.IsDigit) == -1）。
func isPid(s: String): Bool {
    if (s.size == 0) {
        return false
    }
    for (c in s.toArray()) {
        if (c < 48 || c > 57) {
            return false
        }
    }
    return true
}

// splitCmdline：对照上游 process_linux.go splitCmdline（trim 空格、截到首个
// 控制/空白字符、取 basename）。
func splitCmdline(cmdline: String): String {
    let trimmed = utils.TrimSpace(cmdline)
    let bytes = trimmed.toArray()
    var idx: Int64 = -1
    for (i in 0..bytes.size) {
        let c = Int64(bytes[i])
        // unicode.IsControl || unicode.IsSpace 的 ASCII 等价（cmdline 实际只有 ASCII）
        if (c < 0x20 || c == 0x7f || c == 0x20) {
            idx = i
            break
        }
    }
    let head = if (idx < 0) {
        trimmed
    } else {
        trimmed[0..idx]
    }
    return baseNameOf(head)
}

// baseNameOf：path.Base 等价（最后一个 '/' 之后的部分）。
func baseNameOf(p: String): String {
    let bytes = p.toArray()
    var last: Int64 = -1
    for (i in 0..bytes.size) {
        if (bytes[i] == 47) {
            last = i
        }
    }
    if (last < 0) {
        return p
    }
    return p[last + 1..p.size]
}

// procNameOf：进程可执行路径。优先 readlink /proc/<pid>/exe（Linux），
// 失败退 /proc/<pid>/cmdline（Android/OHOS 下 exe 常被 SELinux 拒绝）。
func procNameOf(pid: String): String {
    let (exe, ok) = readLink("/proc/${pid}/exe")
    if (ok && exe.size > 0) {
        return exe
    }
    return splitCmdline(readFileString("/proc/${pid}/cmdline"))
}

// resolveProcessNameByProcSearch：对照上游同名函数——遍历 /proc 数字目录，
// 过滤属主 uid，readlink 每个 fd 找 "socket:[inode]"。
// 返回 (name, blocked)：blocked 表示存在 uid 匹配但 fd 目录不可读的进程，
// 供上层决定是否走 UID 兜底。上游 0976eb6a：f.Info() 失败仅 continue，
// 进程在扫描期间退出不会中断整次搜索——此处 status 读取失败同样 continue。
func resolveProcessNameByProcSearch(inode: UInt64, uid: UInt32): (String, Bool) {
    let (pids, ok) = listProcDir("/proc")
    if (!ok) {
        return ("", false)
    }
    let socketTarget = "socket:[${inode}]"
    var blocked = false

    for (pid in pids) {
        if (!isPid(pid)) {
            continue
        }
        match (procRealUid(pid)) {
            case Some(u) =>
                if (u != uid) {
                    continue
                }
            case None =>
                continue
        }

        let (fds, readable) = listProcDir("/proc/${pid}/fd")
        if (!readable) {
            blocked = true
            continue
        }
        for (fd in fds) {
            let (target, rok) = readLink("/proc/${pid}/fd/${fd}")
            if (!rok) {
                continue
            }
            if (target == socketTarget) {
                return (procNameOf(pid), blocked)
            }
        }
    }

    return ("", blocked)
}

// resolveProcessNameByUID：对照上游同名函数——inode 定位失败时按 uid 找任一进程。
func resolveProcessNameByUID(uid: UInt32): String {
    let (pids, ok) = listProcDir("/proc")
    if (!ok) {
        return ""
    }
    for (pid in pids) {
        if (!isPid(pid)) {
            continue
        }
        match (procRealUid(pid)) {
            case Some(u) =>
                if (u != uid) {
                    continue
                }
            case None =>
                continue
        }
        let name = procNameOf(pid)
        if (name.size > 0) {
            return name
        }
    }
    return ""
}

// resolveSocketByProcFS：扫描 /proc/net/{tcp,tcp6,udp,udp6}，返回 (uid, inode, err)。
// 精确 IP+端口优先，否则仅端口匹配（跳过 inode==0 的 TIME_WAIT）。
func resolveSocketByProcFS(network: String, ip: netip.Addr, srcPort: Int64): (UInt32, UInt64, Option<Exception>) {
    var proto = ""
    if (network.startsWith("tcp")) {
        proto = "tcp"
    } else if (network.startsWith("udp")) {
        proto = "udp"
    } else {
        return (0, 0, Some(ErrInvalidNetwork))
    }

    let targetPort = UInt16(srcPort)
    let unmapped = ip.Unmap()
    let files = ["/proc/net/${proto}", "/proc/net/${proto}6"]

    var bestUID: UInt32 = 0
    var bestInode: UInt64 = 0
    var found = false

    for (path in files) {
        let isV6 = path.endsWith("6")

        var matchIP: netip.Addr
        if (unmapped.Is4()) {
            if (isV6) {
                matchIP = netip.AddrFrom16(v4Mapped16(unmapped))
            } else {
                matchIP = unmapped
            }
        } else {
            if (!isV6) {
                continue
            }
            matchIP = unmapped
        }

        let (uid, inode, exact, err) = searchProcNetFileByPort(path, matchIP, targetPort)
        if (err.isSome()) {
            continue
        }
        if (exact) {
            return (uid, inode, None)
        }

        if (!found || (bestUID == 0 && uid != 0)) {
            bestUID = uid
            bestInode = inode
            found = true
        }
    }

    if (found) {
        return (bestUID, bestInode, None)
    }
    return (0, 0, Some(ErrNotFound))
}

// v4Mapped16：IPv4 → 16 字节 v4-mapped（::ffff:a.b.c.d），供 /proc/net/tcp6 比对。
func v4Mapped16(addr: netip.Addr): Array<Byte> {
    let b = addr.As4()
    let out = Array<Byte>(16, { _ => 0 })
    out[10] = 0xFF
    out[11] = 0xFF
    out[12] = b[0]
    out[13] = b[1]
    out[14] = b[2]
    out[15] = b[3]
    return out
}

// searchProcNetFileByPort：返回 (uid, inode, 精确, err)。
// 读文件失败或无命中 → err（上游 continue / ErrNotFound 语义）。
func searchProcNetFileByPort(path: String, targetIP: netip.Addr, targetPort: UInt16): (UInt32, UInt64, Bool, Option<Exception>) {
    let bytes: Array<Byte>
    try {
        bytes = fs.File.readFrom(path)
    } catch (e: Exception) {
        return (0, 0, false, Some(ErrNotFound))
    }
    let isV6 = path.endsWith("6")

    var bestUID: UInt32 = 0
    var bestInode: UInt64 = 0
    var found = false

    var first = true
    for (rawLine in String.fromUtf8(bytes).split("\n")) {
        if (first) {
            // 表头行
            first = false
            continue
        }
        let line = utils.TrimSpace(rawLine)
        if (line.size == 0) {
            continue
        }
        let fields = splitFields(line)
        if (fields.size < 10) {
            continue
        }

        let (lineIP, linePort, ok) = parseHexAddrPort(fields[1], isV6)
        if (!ok) {
            continue
        }
        if (linePort != targetPort) {
            continue
        }

        let lineUID = match (parseUInt32(fields[7])) {
            case Some(v) => v
            case None => continue
        }
        let lineInode = match (parseUInt64(fields[9])) {
            case Some(v) => v
            case None => continue
        }

        if (lineIP == targetIP) {
            return (lineUID, lineInode, true, None)
        }

        if (lineInode == 0) {
            continue
        }

        if (!found || (bestUID == 0 && lineUID != 0)) {
            bestUID = lineUID
            bestInode = lineInode
            found = true
        }
    }

    if (found) {
        return (bestUID, bestInode, false, None)
    }
    return (0, 0, false, Some(ErrNotFound))
}

// parseHexAddrPort：解析 /proc/net 的 "HEXADDR:HEXPORT"。
func parseHexAddrPort(s: String, isV6: Bool): (netip.Addr, UInt16, Bool) {
    let bytes = s.toArray()
    var colon: Int64 = -1
    for (i in 0..bytes.size) {
        if (bytes[i] == 58) { // ':'
            colon = i
            break
        }
    }
    if (colon < 0) {
        return (netip.Addr(), 0, false)
    }

    let port = match (parseHex16(String.fromUtf8(bytes[colon + 1..bytes.size]))) {
        case Some(v) => v
        case None => return (netip.Addr(), 0, false)
    }

    let addrHex = String.fromUtf8(bytes[0..colon])
    if (isV6) {
        match (parseHexIPv6(addrHex)) {
            case Some(a) => return (a, port, true)
            case None => return (netip.Addr(), 0, false)
        }
    }
    match (parseHexIPv4(addrHex)) {
        case Some(a) => return (a, port, true)
        case None => return (netip.Addr(), 0, false)
    }
}

// parseHexIPv4："0100A8C0"（小端 32 位）→ 192.168.0.1
func parseHexIPv4(s: String): Option<netip.Addr> {
    if (s.size != 8) {
        return None
    }
    let b = match (decodeHex(s)) {
        case Some(v) => v
        case None => return None
    }
    return Some(netip.AddrFrom4([b[3], b[2], b[1], b[0]]))
}

// parseHexIPv6：/proc/net/tcp6 的 32 位组小端排列（每组内 4 字节倒序）
func parseHexIPv6(s: String): Option<netip.Addr> {
    if (s.size != 32) {
        return None
    }
    let ip = Array<Byte>(16, { _ => 0 })
    let sb = s.toArray()
    for (i in 0..4) {
        let group = match (decodeHex(String.fromUtf8(sb[i * 8..(i + 1) * 8]))) {
            case Some(v) => v
            case None => return None
        }
        ip[i * 4 + 0] = group[3]
        ip[i * 4 + 1] = group[2]
        ip[i * 4 + 2] = group[1]
        ip[i * 4 + 3] = group[0]
    }
    return Some(netip.AddrFrom16(ip))
}

func decodeHex(s: String): Option<Array<Byte>> {
    if (s.size % 2 != 0) {
        return None
    }
    let chars = s.toArray()
    let out = Array<Byte>(s.size / 2, { _ => 0 })
    var i: Int64 = 0
    while (i + 1 < chars.size) {
        let hi = hexDigit(chars[i])
        let lo = hexDigit(chars[i + 1])
        if (hi < 0 || lo < 0) {
            return None
        }
        out[i / 2] = UInt8(hi * 16 + lo)
        i += 2
    }
    return Some(out)
}

func hexDigit(c: Byte): Int64 {
    if (c >= 48 && c <= 57) {
        return Int64(c - 48)
    }
    if (c >= 97 && c <= 102) {
        return Int64(c - 87)
    }
    if (c >= 65 && c <= 70) {
        return Int64(c - 55)
    }
    return -1
}

func parseHex16(s: String): Option<UInt16> {
    if (s.size == 0 || s.size > 4) {
        return None
    }
    var v: Int64 = 0
    for (c in s.toArray()) {
        let d = hexDigit(c)
        if (d < 0) {
            return None
        }
        v = v * 16 + d
    }
    if (v > 65535) {
        return None
    }
    return Some(UInt16(v))
}

func parseUInt32(s: String): Option<UInt32> {
    if (s.size == 0) {
        return None
    }
    var v: UInt32 = 0
    for (c in s.toArray()) {
        if (c < 48 || c > 57) {
            return None
        }
        v = v * 10 + UInt32(c - 48)
    }
    return Some(v)
}

// parseUInt64：inode 字段（十进制，可超 2^32）。溢出/非数字 → None
// （对齐上游 strconv.ParseUint 报错即 continue）。
func parseUInt64(s: String): Option<UInt64> {
    if (s.size == 0 || s.size > 20) {
        return None
    }
    var v: UInt64 = 0
    for (c in s.toArray()) {
        if (c < 48 || c > 57) {
            return None
        }
        let next = v * 10 + UInt64(c - 48)
        if (next < v) {
            return None
        }
        v = next
    }
    return Some(v)
}

// splitFields：按任意空白切分（对齐 strings.Fields）。
func splitFields(s: String): Array<String> {
    let bytes = s.toArray()
    let out = ArrayList<String>()
    var start: Int64 = -1
    for (i in 0..bytes.size) {
        let c = bytes[i]
        let isSpace = c == 32 || c == 9 || c == 10 || c == 13
        if (isSpace) {
            if (start >= 0) {
                out.add(String.fromUtf8(bytes[start..i]))
                start = -1
            }
        } else {
            if (start < 0) {
                start = i
            }
        }
    }
    if (start >= 0) {
        out.add(String.fromUtf8(bytes[start..bytes.size]))
    }
    return out.toArray()
}
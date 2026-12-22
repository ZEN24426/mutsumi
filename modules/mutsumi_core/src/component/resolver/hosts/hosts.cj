package mutsumi_core.component.resolver.hosts

// 对照 mihomo component/resolver/hosts/hosts.go（拷改自 Go std net/hosts.go）。
// 差异：
//   - Go 的流式 file 抽象（64KB 缓冲逐行）简化为整文件读取
//     （hosts 文件极小，行为等价）。
//   - Go stat/open 错误分类（ErrNotExist/ErrPermission 才继续）在
//     Cangjie std.fs 无对应错误类别，统一按“文件不可用”处理
//     （清空缓存表），与 Go 的 NotExist 分支行为一致。
//   - mtime/size 缓存与 5s 过期逻辑保留；时间戳为 Unix 毫秒。

import std.collection.{ArrayList, HashMap}
import std.fs
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.netip

let hostsFilePath: String = "/etc/hosts"

// cacheMaxAgeMs 缓存有效期（对照 Go 5s）
let cacheMaxAgeMs: Int64 = 5000

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

// parseLiteralIP 解析字面 IP 为规范化字符串，失败返回 ""
func parseLiteralIP(addr: String): String {
    match (netip.ParseAddr(addr)) {
        case Some(ip) =>
            return ip.toString()
        case None =>
            return ""
    }
}

// byName 表项：地址列表 + 规范名
class ByName {
    var addrs: ArrayList<String> = ArrayList<String>()
    var canonicalName: String = ""
}

// hosts 缓存状态（对照 Go 包级 hosts struct）
class HostsState {
    // 键为主机名（小写、绝对域名形式）
    var byName: HashMap<String, ByName> = HashMap<String, ByName>()
    // 键为字面 IP，值为主机名列表
    var byAddr: HashMap<String, ArrayList<String>> = HashMap<String, ArrayList<String>>()
    var expireMs: Int64 = 0
    var path: String = ""
    var mtimeMs: Int64 = 0
    var size: Int64 = 0
}

private let hostsMutex: Mutex = Mutex()
private let hostsState: HostsState = HostsState()

// statFile 返回 (mtimeMs, size)；失败返回 (0, 0, err)
func statFile(path: String): (Int64, Int64, Option<Exception>) {
    try {
        let f = fs.File(path, fs.OpenMode.Read)
        let info = f.info
        let mt = info.lastModificationTime.toUnixTimeStamp().toMilliseconds()
        let sz = info.size
        f.close()
        return (mt, sz, None)
    } catch (e: Exception) {
        return (0, 0, Some(e))
    }
}

// readFile 整文件读取；失败返回 None
func readFile(path: String): Option<String> {
    try {
        let bytes = fs.File.readFrom(path)
        return Some(String.fromUtf8(bytes))
    } catch (e: Exception) {
        return None
    }
}

// readHosts 按需重建缓存（对照 Go readHosts）
func readHosts(): Unit {
    let now = nowMs()
    let hp = hostsFilePath

    if (now < hostsState.expireMs && hostsState.path == hp && hostsState.byName.size > 0) {
        return
    }
    let (mtime, size, statErr) = statFile(hp)
    if (statErr.isNone() && hostsState.path == hp && hostsState.mtimeMs == mtime && hostsState.size == size) {
        hostsState.expireMs = now + cacheMaxAgeMs
        return
    }

    let hs = HashMap<String, ByName>()
    let byAddrMap = HashMap<String, ArrayList<String>>()

    match (readFile(hp)) {
        case Some(content) =>
            for (rawLine in content.split("\n")) {
                // 去掉注释
                let line = stripComment(rawLine)
                let f = getFields(line)
                if (f.size < 2) {
                    continue
                }
                let addr = parseLiteralIP(f[0])
                if (addr == "") {
                    continue
                }

                var canonical = ""
                for (i in 1..f.size) {
                    let name = absDomainName(f[i])
                    let key = absDomainName(toLowerAscii(f[i]))

                    if (i == 1) {
                        canonical = key
                    }

                    match (byAddrMap.get(addr)) {
                        case Some(list) =>
                            list.add(name)
                        case None =>
                            let list = ArrayList<String>()
                            list.add(name)
                            byAddrMap.add(addr, list)
                    }

                    match (hs.get(key)) {
                        case Some(v) =>
                            v.addrs.add(addr)
                        case None =>
                            let bn = ByName()
                            bn.addrs.add(addr)
                            bn.canonicalName = canonical
                            hs.add(key, bn)
                    }
                }
            }
        case None =>
            ()
    }
    // 更新缓存
    hostsState.expireMs = now + cacheMaxAgeMs
    hostsState.path = hp
    hostsState.byName = hs
    hostsState.byAddr = byAddrMap
    hostsState.mtimeMs = mtime
    hostsState.size = size
}

// LookupStaticHost 从 /etc/hosts 查主机名的地址与规范名。
// 未命中返回 (空列表, "")。
public func LookupStaticHost(host: String): (Array<String>, String) {
    hostsMutex.lock()
    try {
        readHosts()
        if (hostsState.byName.size != 0) {
            let key = absDomainName(toLowerAscii(host))
            match (hostsState.byName.get(key)) {
                case Some(bn) =>
                    return (bn.addrs.toArray(), bn.canonicalName)
                case None =>
                    ()
            }
        }
        return (Array<String>(), "")
    } finally {
        hostsMutex.unlock()
    }
}

// LookupStaticAddr 从 /etc/hosts 查地址对应的主机名列表。
public func LookupStaticAddr(addr: String): Array<String> {
    hostsMutex.lock()
    try {
        readHosts()
        let a = parseLiteralIP(addr)
        if (a == "") {
            return Array<String>()
        }
        if (hostsState.byAddr.size != 0) {
            match (hostsState.byAddr.get(a)) {
                case Some(list) =>
                    return list.toArray()
                case None =>
                    ()
            }
        }
        return Array<String>()
    } finally {
        hostsMutex.unlock()
    }
}

// stripComment 去掉行内 '#' 起的注释
func stripComment(line: String): String {
    let idx = indexOfByte(line, 0x23)
    match (idx) {
        case Some(i) =>
            return line[0..i]
        case None =>
            return line
    }
}

func indexOfByte(s: String, b: UInt8): Option<Int64> {
    let a = s.toArray()
    for (i in 0..a.size) {
        if (a[i] == b) {
            return Some(i)
        }
    }
    return None
}

// getFields 按空白（空格/CR/TAB/LF）切分并丢弃空段
// （对照 Go splitAtBytes(s, " \r\t\n")）
func getFields(s: String): Array<String> {
    let out = ArrayList<String>()
    let a = s.toArray()
    var start: Int64 = -1
    for (i in 0..a.size) {
        let c = a[i]
        if (c == 0x20 || c == 0x0D || c == 0x09 || c == 0x0A) {
            if (start >= 0) {
                out.add(String.fromUtf8(a[start..i]))
                start = -1
            }
        } else {
            if (start < 0) {
                start = i
            }
        }
    }
    if (start >= 0) {
        out.add(String.fromUtf8(a[start..a.size]))
    }
    return out.toArray()
}

// toLowerAscii 仅 ASCII 小写化（对照 Go lowerASCIIBytes 语义，返回新串）
func toLowerAscii(s: String): String {
    let a = s.toArray()
    let b = Array<Byte>(a.size, repeat: 0)
    for (i in 0..a.size) {
        if (a[i] >= 0x41 && a[i] <= 0x5A) {
            b[i] = a[i] + 32
        } else {
            b[i] = a[i]
        }
    }
    return String.fromUtf8(b)
}

// absDomainName 含点且不以点结尾的名字补尾点（对照 Go absDomainName）；
// 无点本地名（如 localhost）不补。
func absDomainName(s: String): String {
    if (containsDot(s) && !endsWithDot(s)) {
        return s + "."
    }
    return s
}

func containsDot(s: String): Bool {
    return indexOfByte(s, 0x2E).isSome()
}

func endsWithDot(s: String): Bool {
    if (s.size == 0) {
        return false
    }
    return s[s.size - 1] == 0x2E
}

package mutsumi_contract.constant

import std.collection.ArrayList
import std.env
import std.fs
import std.sort.sort

import mutsumi_base.common.utils
import mutsumi_contract.constant.features

public let Name: String = "mihomo"

public var GeositeName: String = "GeoSite.dat"
public var GeoipName: String = "GeoIP.dat"
public var ASNName: String = "ASN.mmdb"
public var BundleMRSName: String = "BundleMRS.7z"

type ErrNotSafePathT = ErrNotSafePath

private func makeErrNotSafePath(path: String, safePaths: Array<String>): ErrNotSafePathT {
    return ErrNotSafePath(path, safePaths)
}

public class ErrNotSafePath <: Exception {
    public let Path: String
    public let SafePaths: Array<String>

    public init(path: String, safePaths: Array<String>) {
        super("path is not subpath of home directory or SAFE_PATHS: ${path} \n allowed paths: [${String.join(safePaths, delimiter: " ")}]")
        this.Path = path
        this.SafePaths = safePaths
    }
}

private func parseBoolOrDefault(s: String): Bool {
    if (s == "1" || s == "t" || s == "T" || s == "true" || s == "TRUE" || s == "True") {
        return true
    }
    return false
}

private func trimTrailingSlash(s: String): String {
    let a = s.toArray()
    var end = a.size
    while (end > 1 && a[end - 1] == 47) {
        end -= 1
    }
    if (end == a.size) {
        return s
    }
    return String.fromUtf8(a[0..end])
}

private func trimLeadingSlash(s: String): String {
    let a = s.toArray()
    var start: Int64 = 0
    while (start < a.size && a[start] == 47) {
        start += 1
    }
    if (start == 0) {
        return s
    }
    if (start >= a.size) {
        return ""
    }
    return String.fromUtf8(a[start..a.size])
}

private func pathJoin(base: String, elem: String): String {
    let b = trimTrailingSlash(base)
    let e = trimLeadingSlash(elem)
    if (b.size == 0) {
        return e
    }
    if (e.size == 0) {
        return b
    }
    return "${b}/${e}"
}

private func isAbsolutePath(p: String): Bool {
    let a = p.toArray()
    if (a.size == 0) {
        return false
    }
    return a[0] == 47
}

// 语义对齐 Go filepath.Clean（词法分析）：返回 (规范化段列表, 是否绝对路径)
private func lexClean(path: String): (Array<String>, Bool) {
    let abs = isAbsolutePath(path)
    let stack = ArrayList<String>()
    for (seg in path.split("/")) {
        if (seg.size == 0 || seg == ".") {
            continue
        }
        if (seg == "..") {
            if (stack.size > 0 && stack[stack.size - 1] != "..") {
                stack.remove((stack.size - 1)..stack.size)
            } else if (!abs) {
                stack.add("..")
            }
            // 绝对路径根之上的 ".." 直接丢弃（对齐 Go filepath.Clean("/..") == "/"）
            continue
        }
        stack.add(seg)
    }
    return (stack.toArray(), abs)
}

// 语义对齐 Go filepath.Rel：无法确定相对关系时返回 None
private func lexRel(base: String, target: String): Option<String> {
    let (bSegs, bAbs) = lexClean(base)
    let (tSegs, tAbs) = lexClean(target)
    if (bAbs != tAbs) {
        return None
    }
    let n = if (bSegs.size < tSegs.size) { bSegs.size } else { tSegs.size }
    var i: Int64 = 0
    while (i < n && bSegs[i] == tSegs[i]) {
        i += 1
    }
    let parts = ArrayList<String>()
    for (_ in i..bSegs.size) {
        parts.add("..")
    }
    for (j in i..tSegs.size) {
        parts.add(tSegs[j])
    }
    if (parts.size == 0) {
        return Some(".")
    }
    return Some(String.join(parts.toArray(), delimiter: "/"))
}

// 语义对齐 Go filepath.IsLocal：拒绝绝对路径与含 ".." 的相对路径
private func isLocalRelPath(rel: String): Bool {
    if (rel.size == 0 || isAbsolutePath(rel)) {
        return false
    }
    for (seg in rel.split("/")) {
        if (seg == "..") {
            return false
        }
    }
    return true
}

private func initPath(): PathHelper {
    // 上游 os.UserHomeDir() 只看 $HOME（非空即用，空则报错），失败才退回 os.Getwd()；
    // 仓颉 env.getHomeDirectory() 走 passwd，会忽略 $HOME 重定向（systemd/容器场景错位）。
    var homeDir = ""
    match (env.getVariable("HOME")) {
        case Some(v) =>
            if (v.size > 0) {
                homeDir = v
            }
        case None =>
            ()
    }
    if (homeDir.size == 0) {
        try {
            homeDir = env.getHomeDirectory().toString()
        } catch (e: Exception) {
            homeDir = env.getWorkingDirectory().toString()
        }
    }
    var allowUnsafePath = false
    match (env.getVariable("SKIP_SAFE_PATH_CHECK")) {
        case Some(v) =>
            allowUnsafePath = parseBoolOrDefault(v)
        case None =>
            ()
    }
    homeDir = pathJoin(pathJoin(homeDir, ".config"), Name)
    if (!fs.exists(homeDir)) {
        match (env.getVariable("XDG_CONFIG_HOME")) {
            case Some(configHome) =>
                homeDir = pathJoin(configHome, Name)
            case None =>
                ()
        }
    }
    let safePaths = ArrayList<String>()
    match (env.getVariable("SAFE_PATHS")) {
        case Some(v) =>
            let parts = v.split(":")
            for (p in parts) {
                let t = p.trimAscii()
                if (t.size > 0) {
                    safePaths.add(t)
                }
            }
        case None =>
            ()
    }
    return PathHelper(homeDir, "config.yaml", allowUnsafePath, safePaths.toArray())
}

public let Path: PathHelper = initPath()

public class PathHelper {
    private var homeDir: String
    private var configFile: String
    private let allowUnsafePath: Bool
    private let safePaths: Array<String>
    private var ruleCacheDir: String = ""

    init(homeDir: String, configFile: String, allowUnsafePath: Bool, safePaths: Array<String>) {
        this.homeDir = homeDir
        this.configFile = configFile
        this.allowUnsafePath = allowUnsafePath
        this.safePaths = safePaths
    }

    public func SetHomeDir(root: String): Unit {
        homeDir = root
    }

    public func SetConfig(file: String): Unit {
        configFile = file
    }

    public func HomeDir(): String {
        return homeDir
    }

    public func Config(): String {
        return configFile
    }

    public func Resolve(path: String): String {
        if (!isAbsolutePath(path)) {
            return pathJoin(homeDir, path)
        }
        return path
    }

    public func IsSafePath(path: String): Bool {
        if (allowUnsafePath || features.CMFA) {
            return true
        }
        let resolved = Resolve(path)
        for (safePath in SafePaths()) {
            match (lexRel(safePath, resolved)) {
                case Some(rel) =>
                    if (isLocalRelPath(rel)) {
                        return true
                    }
                case None =>
                    ()
            }
        }
        return false
    }

    public func SafePaths(): Array<String> {
        let result = ArrayList<String>()
        result.add(homeDir)
        for (s in safePaths) {
            result.add(s)
        }
        return result.toArray()
    }

    public func ErrNotSafePath(path: String): ErrNotSafePathT {
        return makeErrNotSafePath(path, SafePaths())
    }

    public func GetPathByHash(prefix: String, name: String): String {
        let hash = utils.MakeHash(name.toArray())
        let filename = hash.toString()
        return pathJoin(pathJoin(homeDir, prefix), filename)
    }

    public func SetRuleCacheDir(dir: String): Unit {
        ruleCacheDir = dir
    }

    public func RuleCacheDir(): String {
        if (ruleCacheDir.size > 0) {
            return trimTrailingSlash(ruleCacheDir)
        }
        return pathJoin(homeDir, "mrule")
    }

    public func RuleCachePath(identity: String): String {
        let filename = utils.MakeHash(identity.toArray()).toString()
        return pathJoin(RuleCacheDir(), filename)
    }

    // sortedHomeFileNames：homeDir 下非目录条目名，按上游 os.ReadDir 的语义升序返回
    // （Go 的 os.ReadDir 保证按文件名排序，仓颉 fs.Directory.readFrom 是 getdents 原序；
    // 不排序会在多候选共存时选错，如 Country.mmdb 与 geoip.db 同时在目录里）。
    // 目录不可读时抛异常，由调用方 catch 成 ""（对齐上游 err != nil 分支）。
    private func sortedHomeFileNames(): Array<String> {
        let out = ArrayList<String>()
        for (fi in fs.Directory.readFrom(homeDir)) {
            if (!fi.isDirectory()) {
                out.add(fi.name)
            }
        }
        let names = out.toArray()
        sort(names)
        return names
    }

    public func MMDB(): String {
        try {
            for (name in sortedHomeFileNames()) {
                if (utils.EqualsFold(name, "Country.mmdb") || utils.EqualsFold(name, "geoip.db") || utils.EqualsFold(name, "geoip.metadb")) {
                    GeoipName = name
                    return pathJoin(homeDir, name)
                }
            }
            return pathJoin(homeDir, "geoip.metadb")
        } catch (e: Exception) {
            return ""
        }
    }

    public func ASN(): String {
        try {
            for (name in sortedHomeFileNames()) {
                if (utils.EqualsFold(name, "ASN.mmdb")) {
                    ASNName = name
                    return pathJoin(homeDir, name)
                }
            }
            return pathJoin(homeDir, ASNName)
        } catch (e: Exception) {
            return ""
        }
    }

    public func BundleMRS(): String {
        try {
            for (name in sortedHomeFileNames()) {
                if (utils.EqualsFold(name, "BundleMRS.7z")) {
                    BundleMRSName = name
                    return pathJoin(homeDir, name)
                }
            }
            return pathJoin(homeDir, BundleMRSName)
        } catch (e: Exception) {
            return ""
        }
    }

    public func OldCache(): String {
        return pathJoin(homeDir, ".cache")
    }

    public func Cache(): String {
        return pathJoin(homeDir, "cache.db")
    }

    public func GeoIP(): String {
        try {
            for (name in sortedHomeFileNames()) {
                if (utils.EqualsFold(name, "GeoIP.dat")) {
                    GeoipName = name
                    return pathJoin(homeDir, name)
                }
            }
            return pathJoin(homeDir, "GeoIP.dat")
        } catch (e: Exception) {
            return ""
        }
    }

    public func GeoSite(): String {
        try {
            for (name in sortedHomeFileNames()) {
                if (utils.EqualsFold(name, "GeoSite.dat")) {
                    GeositeName = name
                    return pathJoin(homeDir, name)
                }
            }
            return pathJoin(homeDir, "GeoSite.dat")
        } catch (e: Exception) {
            return ""
        }
    }

    public func GetAssetLocation(file: String): String {
        return pathJoin(homeDir, file)
    }

    public func GetExecutableFullPath(): String {
        return "mihomo"
    }
}

package mutsumi_core.rules.mrule

// .mrule 派生缓存：命中即只读 mmap 校验装载；失效/损坏时单飞流式重建并原子替换。
// 缓存目录不可写、文件系统不支持 file-backed mmap 或任何异常一律返回 None，
// 调用方回落到既有托管 RulesParse 路径（正确性优先于命中率）。

import std.fs

import mutsumi_base.common.mmap.*
import mutsumi_base.common.utils
import mutsumi_core.component.resource.FileVehicle
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P
import mutsumi_log.log.Warnln

private func hashToU64(h: utils.HashType): UInt64 {
    let b = h.Bytes()
    var u: UInt64 = 0
    var i: Int64 = 0
    while (i < 8 && i < b.size) {
        u = u | (UInt64(b[i]) << UInt64(i * 8))
        i += 1
    }
    return u
}

private func localSourceMeta(path: String): (Int64, Int64) {
    try {
        let f = fs.File(path, fs.OpenMode.Read)
        let sz = f.info.size
        let mt = f.info.lastModificationTime.toUnixTimeStamp().toNanoseconds()
        f.close()
        return (sz, mt)
    } catch (e: Exception) {
        return (-1, 0)
    }
}

private func localContentMatchesBuf(path: String, buf: Array<Byte>): Bool {
    try {
        if (!fs.exists(path)) {
            return false
        }
        let local = fs.File.readFrom(path)
        if (local.size != buf.size) {
            return false
        }
        let h1 = utils.MakeHash(local)
        let h2 = utils.MakeHash(buf)
        return h1.Equal(h2)
    } catch (e: Exception) {
        return false
    }
}

private func tryOpen(imagePath: String, behavior: P.RuleBehavior, hash: UInt64, mtime: Int64): Option<MRuleImage> {
    if (hash == 0) {
        return None
    }
    return MRuleImage.OpenValidated(imagePath, Some(behavior), Some(hash), Some(mtime))
}

// TryLoadOrBuildImage：解析器入口调用。
// 仅当 TextRule + Domain/IPCIDR + 本地源文件存在且与 buf 内容一致时尝试镜像；
// 不满足前提或任一环节失败一律返回 None（调用方回落 RulesParse）。
public func TryLoadOrBuildImage(providerName: String, behavior: P.RuleBehavior, format: P.RuleFormat,
    vehicle: P.Vehicle, buf: Array<Byte>): Option<MRuleImage> {
    if (format != P.RuleFormat.TextRule) {
        return None
    }
    if (behavior != P.RuleBehavior.Domain && behavior != P.RuleBehavior.IPCIDR) {
        return None
    }
    let sourcePath = vehicle.Path()
    if (sourcePath == "" || buf.size == 0) {
        return None
    }
    if (!fs.exists(sourcePath)) {
        return None
    }
    let bufHash = hashToU64(utils.MakeHash(buf))
    if (bufHash == 0) {
        return None
    }
    if (!(vehicle is FileVehicle)) {
        if (!localContentMatchesBuf(sourcePath, buf)) {
            return None
        }
    }
    let (sourceSize, sourceMtime) = localSourceMeta(sourcePath)
    if (sourceSize <= 0 || sourceSize != buf.size) {
        return None
    }
    let cachePath = constant.Path.RuleCachePath("${providerName}|${behavior.toString()}|${format.toString()}|${vehicle.Url()}")
    let cacheDir = constant.Path.RuleCacheDir()
    // 快速路径：命中且头校验匹配
    let hit = tryOpen(cachePath, behavior, bufHash, sourceMtime)
    if (hit.isSome()) {
        return hit
    }
    try {
        if (!fs.exists(cacheDir)) {
            fs.Directory.create(cacheDir, recursive: true)
        }
    } catch (e: Exception) {
        return None
    }

    let lockPath = cachePath + ".lock"
    let lockFd = OpenCreateLockFile(lockPath)
    if (lockFd < 0 || !FlockExclusiveNb(lockFd)) {
        if (lockFd >= 0) {
            CloseFd(lockFd)
        }
        // 另一个进程正在编译：再试一次缓存；仍无则降级
        return tryOpen(cachePath, behavior, bufHash, sourceMtime)
    }
    try {
        let hit2 = tryOpen(cachePath, behavior, bufHash, sourceMtime)
        if (hit2.isSome()) {
            return hit2
        }
        let tmpPath = "${cachePath}.tmp.${CurrentPid()}.${NextTmpNonce()}"
        let ok = CompileRuleImage(sourcePath, behavior, sourceSize, bufHash, sourceMtime, tmpPath, cachePath)
        if (!ok) {
            UnlinkFile(tmpPath)
            Warnln("[Provider] ${providerName} mrule build rejected (source=${sourceSize} bytes, limits exceeded or compile error)")
            return None
        }
        return tryOpen(cachePath, behavior, bufHash, sourceMtime)
    } catch (e: Exception) {
        Warnln("[Provider] ${providerName} mrule build failed: ${e.message}")
        return None
    } finally {
        UnlinkFile(lockPath)
        CloseFd(lockFd)
    }
    return None
}

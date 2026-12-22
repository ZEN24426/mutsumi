package mutsumi_core.component.mmdb

// 对齐 mihomo component/mmdb/mmdb.go：LoadFromBytes/Verify/IPInstance/ASNInstance/
// ReloadIP/ReloadASN（sync.Once 实例管理）。
// 差异：Go 加载失败 log.Fatalln 退出进程；Cangjie 侧改为抛异常
// （Once 已置位，后续 Instance 调用将持续抛错，等效"进程内不可用"）。

import std.fs

import mutsumi_base.common.once.{Once, Reset}
import mutsumi_contract.constant
import mutsumi_log.log.Infoln

let ipOnce = Once()
let asnOnce = Once()
var ipReaderRef: Option<IPReader> = None
var asnReaderRef: Option<ASNReader> = None

// LoadFromBytes 从字节加载 GeoIP 库（与 IPInstance 共用 Once）。
public func LoadFromBytes(buffer: Array<UInt8>): Unit {
    ipOnce.Do {
        let reader = MmdbReader.FromBytes(buffer)
        ipReaderRef = Some(NewIPReader(reader))
    }
}

// Verify 校验 mmdb 文件是否可解析。
public func Verify(path: String): Bool {
    if (path == "") {
        return false
    }
    try {
        let buffer = fs.File.readFrom(path)
        _ = MmdbReader.FromBytes(buffer)
        return true
    } catch (_) {
        return false
    }
}

// IPInstance 返回 GeoIP 库单例（首次调用按 C.Path.MMDB() 加载）。
public func IPInstance(): IPReader {
    ipOnce.Do {
        let mmdbPath = constant.Path.MMDB()
        Infoln("Load MMDB file: ${mmdbPath}")
        let buffer = fs.File.readFrom(mmdbPath)
        let reader = MmdbReader.FromBytes(buffer)
        ipReaderRef = Some(NewIPReader(reader))
    }
    match (ipReaderRef) {
        case Some(r) => return r
        case None => throw IllegalStateException("mmdb ip instance not initialized")
    }
}

// ASNInstance 返回 ASN 库单例。
public func ASNInstance(): ASNReader {
    asnOnce.Do {
        let asnPath = constant.Path.ASN()
        Infoln("Load ASN file: ${asnPath}")
        let buffer = fs.File.readFrom(asnPath)
        let reader = MmdbReader.FromBytes(buffer)
        asnReaderRef = Some(ASNReader(reader))
    }
    match (asnReaderRef) {
        case Some(r) => return r
        case None => throw IllegalStateException("mmdb asn instance not initialized")
    }
}

// ReloadIP 重置 GeoIP 单例（下次 IPInstance 重新加载）。
public func ReloadIP(): Unit {
    Reset(ipOnce)
    ipReaderRef = None
}

// ReloadASN 重置 ASN 单例。
public func ReloadASN(): Unit {
    Reset(asnOnce)
    asnReaderRef = None
}

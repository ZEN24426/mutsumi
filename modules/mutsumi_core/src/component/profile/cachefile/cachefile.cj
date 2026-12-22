package mutsumi_core.component.profile.cachefile

// 对齐 mihomo component/profile/cachefile（cache.go + storage.go 精简）。
// 差异：上游 bbolt 持久化（bolt db 文件）→ **内存版**（进程内 HashMap 承载，
// 重启不保留——持久化 [-] 待后续批次评估序列化方案）；
// etag.go/fakeip.go/subscriptioninfo.go [-]（消费方未接线时按需补）。

import std.collection.HashMap
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.once.Once
import mutsumi_base.common.utils

// EtagWithHash：URL → 内容哈希/ETag/时间（对齐上游 cachefile/etag.go）。
public class EtagWithHash {
    public let Hash: utils.HashType
    public let ETag: String
    public let Time: DateTime

    public init(hash: utils.HashType, etag: String, time: DateTime) {
        this.Hash = hash
        this.ETag = etag
        this.Time = time
    }
}

// CacheImpl 内存版缓存（对齐上游 CacheImpl 公开面）。
public class CacheImpl {
    private let mux = Mutex()
    // selectedMap: proxyName -> selectedProxyName
    private var selectedMap = HashMap<String, String>()
    // storageMap: key -> JSON 原文字节（对齐上游 cachefile storage.go 的 Storage bucket）
    private var storageMap = HashMap<String, Array<Byte>>()
    // etagMap: url -> EtagWithHash（对齐上游 etag.go bucketETag）
    private var etagMap = HashMap<String, EtagWithHash>()

    // SetETagWithHash 记录 URL 的 ETag 与内容哈希。
    public func SetETagWithHash(url: String, hash: utils.HashType, etag: String): Unit {
        try {
            mux.lock()
            etagMap.add(url, EtagWithHash(hash, etag, DateTime.now()))
        } finally {
            mux.unlock()
        }
    }

    // GetETagWithHash 读取 URL 的 ETag 记录。
    public func GetETagWithHash(url: String): Option<EtagWithHash> {
        try {
            mux.lock()
            return etagMap.get(url)
        } finally {
            mux.unlock()
        }
    }

    // SetSelected 记录 Selector 选择。
    public func SetSelected(group: String, selected: String): Unit {
        try {
            mux.lock()
            selectedMap.add(group, selected)
        } finally {
            mux.unlock()
        }
    }

    // GetSelected 查询 Selector 选择。
    public func GetSelected(group: String): (String, Bool) {
        try {
            mux.lock()
            match (selectedMap.get(group)) {
                case Some(v) => return (v, true)
                case None => return ("", false)
            }
        } finally {
            mux.unlock()
        }
    }

    // SelectedMap 返回全部 Selector 选择快照（对齐上游 (map, error)；内存版恒无错）。
    public func SelectedMap(): (Option<HashMap<String, String>>, Option<Exception>) {
        try {
            mux.lock()
            return (Some(selectedMap), None)
        } finally {
            mux.unlock()
        }
    }

    // GetStorage 返回存储的 JSON 原文（上游 storage.go：不存在返回 nil）。
    public func GetStorage(key: String): Array<Byte> {
        try {
            mux.lock()
            match (storageMap.get(key)) {
                case Some(v) => return v
                case None => return Array<Byte>(0, repeat: 0)
            }
        } finally {
            mux.unlock()
        }
    }

    // SetStorage 写入存储（上游 storage.go）。
    public func SetStorage(key: String, data: Array<Byte>): Unit {
        try {
            mux.lock()
            storageMap.add(key, data)
        } finally {
            mux.unlock()
        }
    }

    // DeleteStorage 删除存储（上游 storage.go）。
    public func DeleteStorage(key: String): Unit {
        try {
            mux.lock()
            storageMap.remove(key)
        } finally {
            mux.unlock()
        }
    }

    // Flush 清空缓存（上游关闭并删除 bbolt 文件；内存版清空即等价）。
    public func Flush(): Unit {
        try {
            mux.lock()
            selectedMap = HashMap<String, String>()
            storageMap = HashMap<String, Array<Byte>>()
        } finally {
            mux.unlock()
        }
    }
}

var cacheInstance: Option<CacheImpl> = None
let cacheOnce = Once()

// Cache 返回缓存单例（上游 init() 打开 bbolt；此处惰性构造内存实例）。
public func Cache(): CacheImpl {
    cacheOnce.Do {
        cacheInstance = Some(CacheImpl())
    }
    return (cacheInstance.getOrThrow())
}

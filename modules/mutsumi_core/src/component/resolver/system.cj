package mutsumi_core.component.resolver

// 对照 mihomo component/resolver/system.go。
// 差异：
//   - Go 变长参数 names ...string → Cangjie Array<String>（Cangjie 无变参）。
//   - Go 用匿名 struct + sync.Mutex；Cangjie 用 Mutex + 包级 HashSet。

import std.collection.HashSet
import std.sync.Mutex

private let blacklistMutex: Mutex = Mutex()
private var blacklistMap: HashSet<String> = HashSet<String>()

public func AddSystemDnsBlacklist(names: Array<String>): Unit {
    blacklistMutex.lock()
    try {
        for (name in names) {
            blacklistMap.add(name)
        }
    } finally {
        blacklistMutex.unlock()
    }
}

public func RemoveSystemDnsBlacklist(names: Array<String>): Unit {
    blacklistMutex.lock()
    try {
        for (name in names) {
            blacklistMap.remove(name)
        }
    } finally {
        blacklistMutex.unlock()
    }
}

public func IsSystemDnsBlacklisted(names: Array<String>): Bool {
    blacklistMutex.lock()
    try {
        for (name in names) {
            if (blacklistMap.contains(name)) {
                return true
            }
        }
        return false
    } finally {
        blacklistMutex.unlock()
    }
}

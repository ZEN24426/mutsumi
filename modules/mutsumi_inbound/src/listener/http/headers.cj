package mutsumi_inbound.listener.http

// 最小 HTTP/1 头域容器（上游用 Go net/http 的 http.Header；
// MiaoMeng 无 http 栈 [-]，此处提供刚好够代理用的有序、大小写不敏感实现）。

import std.collection.ArrayList

// Headers：有序 (name, value) 对列表；查询大小写不敏感，保留原大小写写出。
public class Headers {
    private let pairs: ArrayList<(String, String)> = ArrayList<(String, String)>()

    public init() {
    }

    // Get：返回首个匹配值，无则 ""（对齐 Go http.Header.Get）。
    public func Get(name: String): String {
        let ln = name.toAsciiLower()
        for (p in pairs) {
            if (p[0].toAsciiLower() == ln) {
                return p[1]
            }
        }
        return ""
    }

    // Set：替换全部同名头为单值（对齐 Go http.Header.Set）。
    public func Set(name: String, value: String): Unit {
        let ln = name.toAsciiLower()
        var i = 0
        while (i < pairs.size) {
            if (pairs[i][0].toAsciiLower() == ln) {
                pairs.remove(at: i)
            } else {
                i += 1
            }
        }
        pairs.add((name, value))
    }

    // Add：追加同名头（对齐 Go http.Header.Add）。
    public func Add(name: String, value: String): Unit {
        pairs.add((name, value))
    }

    // Del：删除全部同名头（对齐 Go http.Header.Del）。
    public func Del(name: String): Unit {
        let ln = name.toAsciiLower()
        var i = 0
        while (i < pairs.size) {
            if (pairs[i][0].toAsciiLower() == ln) {
                pairs.remove(at: i)
            } else {
                i += 1
            }
        }
    }

    // All：全部头的有序快照（改写请求头用）。
    public func All(): Array<(String, String)> {
        return pairs.toArray()
    }
}

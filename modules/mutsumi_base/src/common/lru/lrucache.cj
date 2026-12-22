package mutsumi_base.common.lru

import std.sync.Mutex
import std.time.DateTime
import std.collection.HashMap
import mutsumi_base.common.list

// 部分字段语义：每个 WithXxx 只设置自己负责的字段（对齐 Go 闭包式 Option），
// 多个 Option 可自由组合，未显式设置的项保持 LruCache 默认值。
public class LruOption<K, V> where K <: Hashable & Equatable<K> {
    var maxAge: Option<Int64> = None
    var maxSize: Option<Int64> = None
    var updateAgeOnGet: Option<Bool> = None
    var staleReturn: Option<Bool> = None
    var onEvict: Option<(K, V) -> Unit> = None

    init() {
    }
}

public func WithEvict<K, V>(cb: (K, V) -> Unit): LruOption<K, V> where K <: Hashable & Equatable<K> {
    let o = LruOption<K, V>()
    o.onEvict = Some(cb)
    return o
}

public func WithUpdateAgeOnGet<K, V>(): LruOption<K, V> where K <: Hashable & Equatable<K> {
    let o = LruOption<K, V>()
    o.updateAgeOnGet = Some(true)
    return o
}

public func WithAge<K, V>(maxAge: Int64): LruOption<K, V> where K <: Hashable & Equatable<K> {
    let o = LruOption<K, V>()
    o.maxAge = Some(maxAge)
    return o
}

public func WithSize<K, V>(maxSize: Int64): LruOption<K, V> where K <: Hashable & Equatable<K> {
    let o = LruOption<K, V>()
    o.maxSize = Some(maxSize)
    return o
}

public func WithStale<K, V>(stale: Bool): LruOption<K, V> where K <: Hashable & Equatable<K> {
    let o = LruOption<K, V>()
    o.staleReturn = Some(stale)
    return o
}

class Entry<K, V> {
    var key: K
    var value: V
    var expires: Int64

    init(key: K, value: V, expires: Int64) {
        this.key = key
        this.value = value
        this.expires = expires
    }
}

func nowSec(): Int64 {
    return DateTime.now().toUnixTimeStamp().toSeconds()
}

public class LruCache<K, V> where K <: Hashable & Equatable<K> {
    var maxAge: Int64 = 0
    var maxSize: Int64 = 0
    var updateAgeOnGet: Bool = false
    var staleReturn: Bool = false
    var onEvict: Option<(K, V) -> Unit> = None
    let mu: Mutex = Mutex()
    var cache: HashMap<K, list.Element<Entry<K, V>>> = HashMap<K, list.Element<Entry<K, V>>>()
    var lruList: list.List<Entry<K, V>> = list.List<Entry<K, V>>()

    public init(options: Array<LruOption<K, V>>) {
        for (o in options) {
            match (o.maxAge) {
                case Some(v) => maxAge = v
                case None => ()
            }
            match (o.maxSize) {
                case Some(v) => maxSize = v
                case None => ()
            }
            match (o.updateAgeOnGet) {
                case Some(v) => updateAgeOnGet = v
                case None => ()
            }
            match (o.staleReturn) {
                case Some(v) => staleReturn = v
                case None => ()
            }
            match (o.onEvict) {
                case Some(cb) => onEvict = Some(cb)
                case None => ()
            }
        }
    }

    public func Clear(): Unit {
        mu.lock()
        lruList = list.List<Entry<K, V>>()
        cache = HashMap<K, list.Element<Entry<K, V>>>()
        mu.unlock()
    }

    func getElement(key: K): Option<Entry<K, V>> {
        let le = cache.get(key)
        match (le) {
            case None =>
                return None
            case Some(el) =>
                if (!staleReturn && maxAge > 0) {
                    let v = el.Value
                    if (v.expires <= nowSec()) {
                        deleteElement(el)
                        maybeDeleteOldest()
                        return None
                    }
                }
                lruList.MoveToBack(el)
                if (maxAge > 0 && updateAgeOnGet) {
                    el.Value.expires = nowSec() + maxAge
                }
                return Some(el.Value)
        }
    }

    public func Get(key: K): Option<V> {
        mu.lock()
        let el = getElement(key)
        mu.unlock()
        match (el) {
            case Some(e) =>
                return Some(e.value)
            case None =>
                return None
        }
    }

    public func GetOrStore(key: K, constructor: () -> V): V {
        mu.lock()
        let el = getElement(key)
        match (el) {
            case Some(e) =>
                mu.unlock()
                return e.value
            case None =>
                let value = constructor()
                setInternal(key, value)
                mu.unlock()
                return value
        }
    }

    public func GetWithExpire(key: K): (Option<V>, Option<DateTime>) {
        mu.lock()
        let el = getElement(key)
        mu.unlock()
        match (el) {
            case Some(e) =>
                return (Some(e.value), Some(DateTime.fromUnixTimeStamp(Duration.second * e.expires)))
            case None =>
                return (None, None)
        }
    }

    public func Exist(key: K): Bool {
        mu.lock()
        let r = cache.contains(key)
        mu.unlock()
        return r
    }

    public func Set(key: K, value: V): Unit {
        mu.lock()
        setInternal(key, value)
        mu.unlock()
    }

    func setInternal(key: K, value: V): Unit {
        var expires: Int64 = 0
        if (maxAge > 0) {
            expires = nowSec() + maxAge
        }
        setWithExpireInternal(key, value, expires)
    }

    public func SetWithExpire(key: K, value: V, expires: DateTime): Unit {
        mu.lock()
        setWithExpireInternal(key, value, expires.toUnixTimeStamp().toSeconds())
        mu.unlock()
    }

    func setWithExpireInternal(key: K, value: V, expiresSec: Int64): Unit {
        let le = cache.get(key)
        match (le) {
            case Some(el) =>
                lruList.MoveToBack(el)
                let e = el.Value
                e.value = value
                e.expires = expiresSec
            case None =>
                let e = Entry<K, V>(key, value, expiresSec)
                cache.add(key, lruList.PushBack(e))
                if (maxSize > 0) {
                    if (lruList.Len() > maxSize) {
                        match (lruList.Front()) {
                            case Some(f) =>
                                deleteElement(f)
                            case None =>
                                ()
                        }
                    }
                }
        }
        maybeDeleteOldest()
    }

    public func CloneTo(n: LruCache<K, V>): Unit {
        mu.lock()
        n.mu.lock()
        n.lruList = list.List<Entry<K, V>>()
        n.cache = HashMap<K, list.Element<Entry<K, V>>>()
        var goOn = true
        var cur = lruList.Front()
        while (goOn) {
            match (cur) {
                case Some(el) =>
                    n.cache.add(el.Value.key, n.lruList.PushBack(el.Value))
                    cur = el.Next()
                case None =>
                    goOn = false
            }
        }
        n.mu.unlock()
        mu.unlock()
    }

    public func Delete(key: K): Unit {
        mu.lock()
        deleteInternal(key)
        mu.unlock()
    }

    func deleteInternal(key: K): Unit {
        match (cache.get(key)) {
            case Some(el) =>
                deleteElement(el)
            case None =>
                ()
        }
    }

    func maybeDeleteOldest(): Unit {
        if (!staleReturn && maxAge > 0) {
            let now = nowSec()
            var goOn = true
            while (goOn) {
                match (lruList.Front()) {
                    case Some(le) =>
                        if (le.Value.expires <= now) {
                            deleteElement(le)
                        } else {
                            goOn = false
                        }
                    case None =>
                        goOn = false
                }
            }
        }
    }

    func deleteElement(le: list.Element<Entry<K, V>>): Unit {
        lruList.Remove(le)
        let e = le.Value
        cache.remove(e.key)
        match (onEvict) {
            case Some(cb) =>
                cb(e.key, e.value)
            case None =>
                ()
        }
    }

    public func Compute(key: K, valueFn: (Option<V>, Bool) -> (V, Bool)): (Option<V>, Bool) {
        mu.lock()
        var actual: Option<V> = None
        var ok = false
        let el = getElement(key)
        match (el) {
            case Some(e) =>
                actual = Some(e.value)
                ok = true
            case None =>
                ()
        }
        let (newValue, del) = valueFn(actual, ok)
        if (del) {
            if (ok) {
                deleteInternal(key)
            }
            mu.unlock()
            return (None, false)
        }
        setInternal(key, newValue)
        mu.unlock()
        return (Some(newValue), true)
    }
}

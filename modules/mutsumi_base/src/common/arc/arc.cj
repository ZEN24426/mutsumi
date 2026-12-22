package mutsumi_base.common.arc

import std.sync.Mutex
import std.time.DateTime
import std.collection.HashMap
import mutsumi_base.common.list

public class ArcOption<K, V> where K <: Hashable & Equatable<K> {
    var maxSize: Int64 = 0

    init() {
    }
}

public func WithSize<K, V>(maxSize: Int64): ArcOption<K, V> where K <: Hashable & Equatable<K> {
    let o = ArcOption<K, V>()
    o.maxSize = maxSize
    return o
}

class Entry<K, V> {
    var key: K
    var value: Option<V>
    var ll: Option<list.List<Entry<K, V>>> = None
    var el: Option<list.Element<Entry<K, V>>> = None
    var ghost: Bool
    var expires: Int64

    init(key: K, value: Option<V>, ghost: Bool, expires: Int64) {
        this.key = key
        this.value = value
        this.ghost = ghost
        this.expires = expires
    }

    func setMRU(l: list.List<Entry<K, V>>): Unit {
        detach()
        ll = Some(l)
        el = Some(l.PushFront(this))
    }

    func setLRU(l: list.List<Entry<K, V>>): Unit {
        detach()
        ll = Some(l)
        el = Some(l.PushBack(this))
    }

    func detach(): Unit {
        match (ll) {
            case Some(l) =>
                match (el) {
                    case Some(e) =>
                        l.Remove(e)
                    case None =>
                        ()
                }
            case None =>
                ()
        }
        ll = None
        el = None
    }

    func llIs(l: list.List<Entry<K, V>>): Bool {
        match (ll) {
            case Some(x) =>
                return x.uid == l.uid
            case None =>
                return false
        }
    }
}

func minI(a: Int64, b: Int64): Int64 {
    if (a < b) {
        return a
    }
    return b
}

func maxI(a: Int64, b: Int64): Int64 {
    if (a < b) {
        return b
    }
    return a
}

public class ARC<K, V> where K <: Hashable & Equatable<K> {
    var p: Int64 = 0
    var c: Int64 = 0
    var t1: list.List<Entry<K, V>> = list.List<Entry<K, V>>()
    var b1: list.List<Entry<K, V>> = list.List<Entry<K, V>>()
    var t2: list.List<Entry<K, V>> = list.List<Entry<K, V>>()
    var b2: list.List<Entry<K, V>> = list.List<Entry<K, V>>()
    let mutex: Mutex = Mutex()
    var length: Int64 = 0
    var cache: HashMap<K, Entry<K, V>> = HashMap<K, Entry<K, V>>()

    public init(options: Array<ArcOption<K, V>>) {
        for (o in options) {
            c = o.maxSize
        }
    }

    public func Clear(): Unit {
        mutex.lock()
        p = 0
        t1 = list.List<Entry<K, V>>()
        b1 = list.List<Entry<K, V>>()
        t2 = list.List<Entry<K, V>>()
        b2 = list.List<Entry<K, V>>()
        length = 0
        cache = HashMap<K, Entry<K, V>>()
        mutex.unlock()
    }

    public func Set(key: K, value: V): Unit {
        setWithExpireInternal(key, value, 0)
    }

    public func SetWithExpire(key: K, value: V, expires: DateTime): Unit {
        setWithExpireInternal(key, value, expires.toUnixTimeStamp().toSeconds())
    }

    func setWithExpireInternal(key: K, value: V, expiresSec: Int64): Unit {
        mutex.lock()
        let entOpt = cache.get(key)
        match (entOpt) {
            case None =>
                length += 1
                let ent = Entry<K, V>(key, Some(value), false, expiresSec)
                req(ent)
                cache.add(key, ent)
            case Some(ent) =>
                if (ent.ghost) {
                    length += 1
                }
                ent.value = Some(value)
                ent.ghost = false
                ent.expires = expiresSec
                req(ent)
        }
        mutex.unlock()
    }

    func getEntry(key: K): Option<Entry<K, V>> {
        let entOpt = cache.get(key)
        match (entOpt) {
            case Some(ent) =>
                req(ent)
                if (ent.ghost) {
                    return None
                }
                return Some(ent)
            case None =>
                return None
        }
    }

    public func Get(key: K): Option<V> {
        mutex.lock()
        let ent = getEntry(key)
        mutex.unlock()
        match (ent) {
            case Some(e) =>
                return e.value
            case None =>
                return None
        }
    }

    public func GetWithExpire(key: K): (Option<V>, Option<DateTime>) {
        mutex.lock()
        let ent = getEntry(key)
        mutex.unlock()
        match (ent) {
            case Some(e) =>
                return (e.value, Some(DateTime.fromUnixTimeStamp(Duration.second * e.expires)))
            case None =>
                return (None, None)
        }
    }

    public func Len(): Int64 {
        mutex.lock()
        let r = length
        mutex.unlock()
        return r
    }

    func req(ent: Entry<K, V>): Unit {
        if (ent.llIs(t1) || ent.llIs(t2)) {
            ent.setMRU(t2)
            return
        }
        if (ent.llIs(b1)) {
            var d: Int64 = 1
            if (b1.Len() < b2.Len()) {
                d = b2.Len() / b1.Len()
            }
            p = minI(p + d, c)
            replace(ent)
            ent.setMRU(t2)
            return
        }
        if (ent.llIs(b2)) {
            var d: Int64 = 1
            if (b2.Len() < b1.Len()) {
                d = b1.Len() / b2.Len()
            }
            p = maxI(p - d, 0)
            replace(ent)
            ent.setMRU(t2)
            return
        }
        if (t1.Len() + b1.Len() == c) {
            if (t1.Len() < c) {
                delLRU(b1)
                replace(ent)
            } else {
                delLRU(t1)
            }
            ent.setMRU(t1)
            return
        }
        if (t1.Len() + b1.Len() < c) {
            if (t1.Len() + t2.Len() + b1.Len() + b2.Len() >= c) {
                if (t1.Len() + t2.Len() + b1.Len() + b2.Len() == 2 * c) {
                    delLRU(b2)
                }
                replace(ent)
            }
            ent.setMRU(t1)
            return
        }
        ent.setMRU(t1)
    }

    func delLRU(l: list.List<Entry<K, V>>): Unit {
        match (l.Back()) {
            case Some(lru) =>
                l.Remove(lru)
                length -= 1
                cache.remove(lru.Value.key)
            case None =>
                ()
        }
    }

    func replace(ent: Entry<K, V>): Unit {
        if (t1.Len() > 0 && ((t1.Len() > p) || (ent.llIs(b2) && t1.Len() == p))) {
            match (t1.Back()) {
                case Some(le) =>
                    let lru = le.Value
                    lru.value = None
                    lru.ghost = true
                    length -= 1
                    lru.setMRU(b1)
                case None =>
                    ()
            }
        } else {
            match (t2.Back()) {
                case Some(le) =>
                    let lru = le.Value
                    lru.value = None
                    lru.ghost = true
                    length -= 1
                    lru.setMRU(b2)
                case None =>
                    ()
            }
        }
    }
}

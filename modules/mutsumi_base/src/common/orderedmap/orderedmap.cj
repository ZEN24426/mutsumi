package mutsumi_base.common.orderedmap

import std.collection.HashMap

import mutsumi_base.common.list

public class Pair<K, V> where K <: Hashable & Equatable<K> {
    public let Key: K
    public var Value: V
    var element: Option<list.Element<Pair<K, V>>> = None

    init(key: K, value: V) {
        this.Key = key
        this.Value = value
    }

    public func Next(): Option<Pair<K, V>> {
        match (element) {
            case Some(e) =>
                match (e.Next()) {
                    case Some(ne) =>
                        return Some(ne.Value)
                    case None =>
                        return None
                }
            case None =>
                return None
        }
    }

    public func Prev(): Option<Pair<K, V>> {
        match (element) {
            case Some(e) =>
                match (e.Prev()) {
                    case Some(pe) =>
                        return Some(pe.Value)
                    case None =>
                        return None
                }
            case None =>
                return None
        }
    }
}

public class OrderedMap<K, V> where K <: Hashable & Equatable<K> {
    let pairs: HashMap<K, Pair<K, V>> = HashMap<K, Pair<K, V>>()
    let list: list.List<Pair<K, V>> = list.List<Pair<K, V>>()

    public init() {
    }

    public func Get(key: K): Option<V> {
        match (pairs.get(key)) {
            case Some(p) =>
                return Some(p.Value)
            case None =>
                return None
        }
    }

    public func Load(key: K): Option<V> {
        return Get(key)
    }

    public func Value(key: K): Option<V> {
        return Get(key)
    }

    public func GetPair(key: K): Option<Pair<K, V>> {
        return pairs.get(key)
    }

    public func Set(key: K, value: V): Option<V> {
        match (pairs.get(key)) {
            case Some(p) =>
                let old = p.Value
                p.Value = value
                return Some(old)
            case None =>
                let pair = Pair<K, V>(key, value)
                let e = list.PushBack(pair)
                pair.element = Some(e)
                pairs.add(key, pair)
                return None
        }
    }

    public func AddPairs(newPairs: Array<Pair<K, V>>): Unit {
        for (p in newPairs) {
            let _ = Set(p.Key, p.Value)
        }
    }

    public func Store(key: K, value: V): Option<V> {
        return Set(key, value)
    }

    public func Delete(key: K): Option<V> {
        match (pairs.get(key)) {
            case Some(p) =>
                match (p.element) {
                    case Some(e) =>
                        list.Remove(e)
                    case None =>
                        let _ = 1
                }
                let _ = pairs.remove(key)
                return Some(p.Value)
            case None =>
                return None
        }
    }

    public func Len(): Int64 {
        return pairs.size
    }

    public func Oldest(): Option<Pair<K, V>> {
        match (list.Front()) {
            case Some(e) =>
                return Some(e.Value)
            case None =>
                return None
        }
    }

    public func Newest(): Option<Pair<K, V>> {
        match (list.Back()) {
            case Some(e) =>
                return Some(e.Value)
            case None =>
                return None
        }
    }

    public func MoveAfter(key: K, markKey: K): Unit {
        let e = getPairElement(key)
        let mark = getPairElement(markKey)
        list.MoveAfter(e, mark)
    }

    public func MoveBefore(key: K, markKey: K): Unit {
        let e = getPairElement(key)
        let mark = getPairElement(markKey)
        list.MoveBefore(e, mark)
    }

    func getPairElement(key: K): list.Element<Pair<K, V>> {
        match (pairs.get(key)) {
            case Some(p) =>
                match (p.element) {
                    case Some(e) =>
                        return e
                    case None =>
                        throw IllegalStateException("orderedmap: pair without element")
                }
            case None =>
                throw KeyNotFoundError<K>(key)
        }
    }

    public func MoveToBack(key: K): Unit {
        match (GetAndMoveToBack(key)) {
            case Some(v) =>
                let _ = v
            case None =>
                throw KeyNotFoundError<K>(key)
        }
    }

    public func MoveToFront(key: K): Unit {
        match (GetAndMoveToFront(key)) {
            case Some(v) =>
                let _ = v
            case None =>
                throw KeyNotFoundError<K>(key)
        }
    }

    public func GetAndMoveToBack(key: K): Option<V> {
        match (pairs.get(key)) {
            case Some(p) =>
                match (p.element) {
                    case Some(e) =>
                        list.MoveToBack(e)
                    case None =>
                        let _ = 1
                }
                return Some(p.Value)
            case None =>
                return None
        }
    }

    public func GetAndMoveToFront(key: K): Option<V> {
        match (pairs.get(key)) {
            case Some(p) =>
                match (p.element) {
                    case Some(e) =>
                        list.MoveToFront(e)
                    case None =>
                        let _ = 1
                }
                return Some(p.Value)
            case None =>
                return None
        }
    }
}

public class KeyNotFoundError<K> <: Exception where K <: Hashable & Equatable<K> {
    public let MissingKey: K

    public init(missingKey: K) {
        super("missing key")
        this.MissingKey = missingKey
    }
}

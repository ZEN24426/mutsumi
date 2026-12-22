package mutsumi_base.common.list

import std.sync.AtomicInt64

let elemUidCounter: AtomicInt64 = AtomicInt64(0)
let listUidCounter: AtomicInt64 = AtomicInt64(0)

public class Element<E> {
    public var Value: E
    var prevEl: Option<Element<E>> = None
    var nextEl: Option<Element<E>> = None
    var owner: Option<List<E>> = None
    let uid: Int64 = elemUidCounter.fetchAdd(1)

    init(v: E) {
        Value = v
    }

    public func Next(): Option<Element<E>> {
        return nextEl
    }

    public func Prev(): Option<Element<E>> {
        return prevEl
    }
}

public class List<E> {
    public let uid: Int64 = listUidCounter.fetchAdd(1)
    var headEl: Option<Element<E>> = None
    var tailEl: Option<Element<E>> = None
    var length: Int64 = 0

    public init() {
    }

    public func Len(): Int64 {
        return length
    }

    public func Front(): Option<Element<E>> {
        return headEl
    }

    public func Back(): Option<Element<E>> {
        return tailEl
    }

    public func PushFront(v: E): Element<E> {
        let e = Element<E>(v)
        match (headEl) {
            case Some(h) =>
                h.prevEl = Some(e)
                e.nextEl = Some(h)
                headEl = Some(e)
            case None =>
                headEl = Some(e)
                tailEl = Some(e)
        }
        e.owner = Some(this)
        length += 1
        return e
    }

    public func PushBack(v: E): Element<E> {
        let e = Element<E>(v)
        match (tailEl) {
            case Some(t) =>
                t.nextEl = Some(e)
                e.prevEl = Some(t)
                tailEl = Some(e)
            case None =>
                headEl = Some(e)
                tailEl = Some(e)
        }
        e.owner = Some(this)
        length += 1
        return e
    }

    func isOwned(e: Element<E>): Bool {
        match (e.owner) {
            case Some(o) =>
                return o.uid == this.uid
            case None =>
                return false
        }
    }

    func unlink(e: Element<E>): Unit {
        match (e.prevEl) {
            case Some(p) =>
                p.nextEl = e.nextEl
            case None =>
                headEl = e.nextEl
        }
        match (e.nextEl) {
            case Some(n) =>
                n.prevEl = e.prevEl
            case None =>
                tailEl = e.prevEl
        }
        e.prevEl = None
        e.nextEl = None
        e.owner = None
        length -= 1
    }

    public func Remove(e: Element<E>): Unit {
        if (!isOwned(e)) {
            return
        }
        unlink(e)
    }

    public func MoveToFront(e: Element<E>): Unit {
        if (!isOwned(e)) {
            return
        }
        match (headEl) {
            case Some(h) =>
                if (h.uid == e.uid) {
                    return
                }
            case None =>
                return
        }
        unlink(e)
        match (headEl) {
            case Some(h) =>
                h.prevEl = Some(e)
                e.nextEl = Some(h)
                headEl = Some(e)
            case None =>
                headEl = Some(e)
                tailEl = Some(e)
        }
        e.owner = Some(this)
        length += 1
    }

    public func MoveToBack(e: Element<E>): Unit {
        if (!isOwned(e)) {
            return
        }
        match (tailEl) {
            case Some(t) =>
                if (t.uid == e.uid) {
                    return
                }
            case None =>
                return
        }
        unlink(e)
        match (tailEl) {
            case Some(t) =>
                t.nextEl = Some(e)
                e.prevEl = Some(t)
                tailEl = Some(e)
            case None =>
                headEl = Some(e)
                tailEl = Some(e)
        }
        e.owner = Some(this)
        length += 1
    }

    public func MoveAfter(e: Element<E>, mark: Element<E>): Unit {
        if (!isOwned(e)) {
            return
        }
        if (!isOwned(mark)) {
            return
        }
        if (e.uid == mark.uid) {
            return
        }
        unlink(e)
        match (mark.nextEl) {
            case Some(n) =>
                e.prevEl = Some(mark)
                e.nextEl = Some(n)
                mark.nextEl = Some(e)
                n.prevEl = Some(e)
            case None =>
                e.prevEl = Some(mark)
                e.nextEl = None
                mark.nextEl = Some(e)
                tailEl = Some(e)
        }
        e.owner = Some(this)
        length += 1
    }

    public func MoveBefore(e: Element<E>, mark: Element<E>): Unit {
        if (!isOwned(e)) {
            return
        }
        if (!isOwned(mark)) {
            return
        }
        if (e.uid == mark.uid) {
            return
        }
        unlink(e)
        match (mark.prevEl) {
            case Some(p) =>
                e.prevEl = Some(p)
                e.nextEl = Some(mark)
                p.nextEl = Some(e)
                mark.prevEl = Some(e)
            case None =>
                e.prevEl = None
                e.nextEl = Some(mark)
                mark.prevEl = Some(e)
                headEl = Some(e)
        }
        e.owner = Some(this)
        length += 1
    }
}

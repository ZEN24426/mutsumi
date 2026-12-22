package mutsumi_core.component.trie

// 对齐 mihomo component/trie/domain.go：
// 域名段 Trie，支持通配符（*.example.com / sub.*.example.com / .example.com / +.example.com）。

import std.collection.{ArrayList, HashMap}
import std.unicode.*
import mutsumi_base.common.utils

// 通配符常量
public let WILDCARD: String = "*"
public let COMPLEX_WILDCARD: String = "+"
public let DOMAIN_STEP: String = "."

let wildcardStr = WILDCARD                // "*"：单段通配
let dotWildcardStr = ""                   // ""：dot 通配（.example.com 的空首段）
let complexWildcardStr = COMPLEX_WILDCARD // "+"：精确+后缀通配
let domainStepStr = DOMAIN_STEP           // "."

public let WILDCARD_BYTE: Byte = 42         // '*'
public let COMPLEX_WILDCARD_BYTE: Byte = 43 // '+'
public let DOMAIN_STEP_BYTE: Byte = 46      // '.'

// 对齐 trie.ErrInvalidDomain：域名 pattern 非法。
// message 格式：`invalid domain "DOMAIN": reason`（对齐 Go %w %q: %s）。
public class InvalidDomainException <: Exception {
    public init(domain: String, reason: String) {
        super("invalid domain \"${domain}\": ${reason}")
    }
}

// ValidAndSplitDomain 将域名小写并按点分段，报告 pattern 是否合法：
// 拒绝尾点（"a.com."）、首尾空白、空段、错位通配符。
public func ValidAndSplitDomain(domain: String): (Array<String>, Option<Exception>) {
    let originalDomain = domain
    if (domain == "") {
        return (Array<String>(), Some(InvalidDomainException(originalDomain, "domain is empty")))
    }
    let ob = domain.toArray()
    if (ob[ob.size - 1] == DOMAIN_STEP_BYTE) {
        return (Array<String>(), Some(InvalidDomainException(originalDomain, "trailing dot is not allowed")))
    }
    let runes = domain.toRuneArray()
    if (runes[0].isWhiteSpace()) {
        return (Array<String>(), Some(InvalidDomainException(originalDomain, "leading whitespace is not allowed")))
    }
    if (runes[runes.size - 1].isWhiteSpace()) {
        return (Array<String>(), Some(InvalidDomainException(originalDomain, "trailing whitespace is not allowed")))
    }

    let lowered = domain.toLower()
    let lb = lowered.toArray()
    let parts = ArrayList<String>()
    var start: Int64 = 0
    for (i in 0..lb.size) {
        if (lb[i] == DOMAIN_STEP_BYTE) {
            parts.add(String.fromUtf8(lb[start..i]))
            start = i + 1
        }
    }
    parts.add(String.fromUtf8(lb[start..lb.size]))
    let p = parts.toArray()

    if (p.size == 1) {
        if (p[0] == "") {
            return (Array<String>(), Some(InvalidDomainException(originalDomain, "domain is empty")))
        }
    } else {
        for (i in 1..p.size) {
            if (p[i] == "") {
                return (Array<String>(), Some(InvalidDomainException(originalDomain, "label ${i + 1} is empty")))
            }
        }
    }

    // 通配符位置校验（保证 DomainTrie.Search 与 DomainSet.Has 永不冲突）：
    // "+" 仅在多段域名的完整首段合法（"+.example.com"）；
    // "*" 仅在完整段内合法（拒绝 "*a"、"a*b"）。
    for (i in 0..p.size) {
        let part = p[i]
        if (byteContains(part, COMPLEX_WILDCARD_BYTE)) {
            if (part != complexWildcardStr) {
                return (Array<String>(), Some(InvalidDomainException(originalDomain,
                    "\"+\" wildcard must occupy the entire label ${i + 1}")))
            }
            if (i != 0) {
                return (Array<String>(), Some(InvalidDomainException(originalDomain,
                    "\"+\" wildcard is only allowed in the first label")))
            }
            if (p.size == 1) {
                return (Array<String>(), Some(InvalidDomainException(originalDomain,
                    "\"+\" wildcard must be followed by another label")))
            }
        }
        if (byteContains(part, WILDCARD_BYTE) && part != wildcardStr) {
            return (Array<String>(), Some(InvalidDomainException(originalDomain,
                "\"*\" wildcard must occupy the entire label ${i + 1}")))
        }
    }

    return (p, None)
}

func byteContains(s: String, b: Byte): Bool {
    let a = s.toArray()
    for (i in 0..a.size) {
        if (a[i] == b) {
            return true
        }
    }
    return false
}

// DomainTrie 域名段 Trie 主结构。
// 匹配优先级：1. 静态段  2. 通配符段  3. dot 通配（空段）。
public class DomainTrie<T> {
    private let root: Node<T> = Node<T>()

    public init() {}

    // Insert 支持以下形式：
    // 1. www.example.com   2. *.example.com   3. subdomain.*.example.com
    // 4. .example.com      5. +.example.com
    public func Insert(domain: String, data: T): Option<Exception> {
        let (parts, err) = ValidAndSplitDomain(domain)
        match (err) {
            case Some(e) => return Some(e)
            case None => ()
        }
        if (parts[0] == complexWildcardStr) {
            let tail = parts[1..parts.size]
            insert(tail, data)
            parts[0] = dotWildcardStr
            insert(parts, data)
        } else {
            insert(parts, data)
        }
        return None
    }

    private func insert(parts: Array<String>, data: T): Unit {
        var node = root
        // 倒序存储域名段以节省空间
        var i = parts.size - 1
        while (i >= 0) {
            node = node.getOrNewChild(parts[i])
            i -= 1
        }
        node.setData(data)
    }

    // Search 返回最优先匹配节点；未命中返回 None。
    public func Search(domain: String): Option<Node<T>> {
        let (parts, err) = ValidAndSplitDomain(domain)
        match (err) {
            case Some(_) => return None
            case None => ()
        }
        if (parts[0] == "") {
            return None
        }
        match (search(root, parts)) {
            case Some(n) =>
                if (n.isEmpty()) {
                    return None
                }
                return Some(n)
            case None =>
                return None
        }
    }

    private func search(node: Node<T>, parts: Array<String>): Option<Node<T>> {
        if (parts.size == 0) {
            return Some(node)
        }
        let last = parts[parts.size - 1]
        let rest = parts[0..parts.size - 1]
        match (node.getChild(last)) {
            case Some(c) =>
                match (search(c, rest)) {
                    case Some(n) =>
                        if (!n.isEmpty()) {
                            return Some(n)
                        }
                    case None => ()
                }
            case None => ()
        }
        match (node.getChild(wildcardStr)) {
            case Some(c) =>
                match (search(c, rest)) {
                    case Some(n) =>
                        if (!n.isEmpty()) {
                            return Some(n)
                        }
                    case None => ()
                }
            case None => ()
        }
        return node.getChild(dotWildcardStr)
    }

    public func Optimize(): Unit {
        root.optimize()
    }

    // Foreach 以未指定顺序遍历已存储的域名 pattern 及关联值。
    // pattern 使用小写标签、"*" 单段通配、前导 "." 表示仅子域匹配；
    // 精确与后缀 pattern 分开枚举，"+." 简写不输出；
    // 每个 pattern 与值可独立传回 Insert 复原映射。
    public func Foreach(fn: (String, T) -> Bool): Unit {
        match (root.getChildren()) {
            case Some(children) =>
                for ((key, child) in children) {
                    if (!recursion([key], child, fn)) {
                        return
                    }
                    if (!child.isEmpty()) {
                        if (!fn(key, child.Data())) {
                            return
                        }
                    }
                }
            case None => ()
        }
    }

    public func IsEmpty(): Bool {
        match (root.getChildren()) {
            case Some(m) => return m.size == 0
            case None => return true
        }
    }

    // NewDomainSet 由本 Trie 构建不可变 DomainSet。
    public func NewDomainSet(): DomainSet {
        let keys = ArrayList<String>()
        Foreach({ domain: String, _: T =>
            var d = domain
            if (d.toArray()[0] == DOMAIN_STEP_BYTE) {
                // 后缀 pattern 需显式 '+' 标记；单独前导点只是段分隔符
                d = complexWildcardStr + d
            }
            keys.add(utils.Reverse(d))
            return true
        })
        return buildDomainSet(keys.toArray(), None)
    }
}

func recursion<T>(items: Array<String>, node: Node<T>, fn: (String, T) -> Bool): Bool {
    match (node.getChildren()) {
        case Some(children) =>
            for ((key, child) in children) {
                let newItems = Array<String>(items.size + 1, repeat: "")
                newItems[0] = key
                for (i in 0..items.size) {
                    newItems[i + 1] = items[i]
                }
                if (!child.isEmpty()) {
                    if (!fn(joinDomain(newItems), child.Data())) {
                        return false
                    }
                }
                if (!recursion(newItems, child, fn)) {
                    return false
                }
            }
        case None => ()
    }
    return true
}

func joinDomain(items: Array<String>): String {
    let sb = StringBuilder()
    for (i in 0..items.size) {
        if (i > 0) {
            sb.append(domainStepStr)
        }
        sb.append(items[i])
    }
    return sb.toString()
}

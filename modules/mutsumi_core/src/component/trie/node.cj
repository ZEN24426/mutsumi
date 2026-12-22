package mutsumi_core.component.trie

// 对齐 mihomo component/trie/node.go：
// Trie 节点。Go 的 data 零值语义映射为 Option<T>：
// isEmpty()（Go 的 data.isEmpty()）≡ dataOpt.isNone()；
// nil 节点由调用方的 Option<Node<T>> 表达。

import std.collection.HashMap

public class Node<T> {
    // 子节点超过一个时使用；None 表示至多一个子节点（childNode/childStr）
    private var childMapOpt: Option<HashMap<String, Node<T>>> = None
    // 单子节点优化（对齐 Go childNode/childStr）
    private var childNodeOpt: Option<Node<T>> = None
    private var childStr: String = ""
    private var dataOpt: Option<T> = None

    public init() {}

    public func getChild(s: String): Option<Node<T>> {
        match (childMapOpt) {
            case Some(m) =>
                return m.get(s)
            case None =>
                match (childNodeOpt) {
                    case Some(n) =>
                        if (childStr == s) {
                            return Some(n)
                        }
                    case None => ()
                }
                return None
        }
    }

    public func hasChild(s: String): Bool {
        return getChild(s).isSome()
    }

    public func addChild(s: String, child: Node<T>): Unit {
        match (childMapOpt) {
            case Some(m) =>
                m.add(s, child)
            case None =>
                match (childNodeOpt) {
                    case None =>
                        childStr = s
                        childNodeOpt = Some(child)
                    case Some(n) =>
                        // 第二个子节点：迁移到 HashMap
                        let m = HashMap<String, Node<T>>()
                        m.add(childStr, n)
                        childStr = ""
                        childNodeOpt = None
                        m.add(s, child)
                        childMapOpt = Some(m)
                }
        }
    }

    public func getOrNewChild(s: String): Node<T> {
        match (getChild(s)) {
            case Some(n) =>
                return n
            case None =>
                let node = Node<T>()
                addChild(s, node)
                return node
        }
    }

    // 对齐 Go optimize()：字符串在 Cangjie 中不可变（无 clone 必要），
    // 仅保留"单子节点 map 折叠"结构优化与递归下推。
    public func optimize(): Unit {
        match (childMapOpt) {
            case None =>
                match (childNodeOpt) {
                    case Some(n) => n.optimize()
                    case None => ()
                }
            case Some(m) =>
                if (m.size == 0) {
                    childMapOpt = None
                    return
                }
                if (m.size == 1) {
                    for ((key, child) in m) {
                        childStr = key
                        childNodeOpt = Some(child)
                    }
                    childMapOpt = None
                    optimize()
                    return
                }
                for ((_, child) in m) {
                    child.optimize()
                }
        }
    }

    public func isEmpty(): Bool {
        return dataOpt.isNone()
    }

    public func setData(data: T): Unit {
        dataOpt = Some(data)
    }

    // 对齐 Go Data()：未 setData 时调用属契约违规（Go 返回零值，Cangjie 无零值故抛异常）
    public func Data(): T {
        match (dataOpt) {
            case Some(d) => return d
            case None => throw IllegalStateException("trie: node has no data")
        }
    }

    public func getChildren(): Option<HashMap<String, Node<T>>> {
        match (childMapOpt) {
            case Some(m) =>
                return Some(m)
            case None =>
                match (childNodeOpt) {
                    case Some(n) =>
                        let m = HashMap<String, Node<T>>()
                        m.add(childStr, n)
                        return Some(m)
                    case None =>
                        return None
                }
        }
    }
}

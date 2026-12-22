package mutsumi_core.component.geodata.strmatcher

// 对齐 mihomo component/geodata/strmatcher/ac_automaton_matcher.go：AC 自动机
// （Substr 域名关键字的 Aho-Corasick 匹配，倒序 trie + fail 指针）。

import std.collection.ArrayList

private let VALID_CHAR_COUNT: Int64 = 53

private let TRIE_EDGE: Bool = true
private let FAIL_EDGE: Bool = false

private class Edge {
    var edgeType: Bool = FAIL_EDGE
    var nextNode: Int64 = 0

    init(edgeType: Bool, nextNode: Int64) {
        this.edgeType = edgeType
        this.nextNode = nextNode
    }
}

private class MatchType {
    var matchType: Type = Type.Full
    var exist: Bool = false

    init(matchType: Type, exist: Bool) {
        this.matchType = matchType
        this.exist = exist
    }
}

// char2Index 对齐上游 256 字节索引表（未列字符映射到 0，与上游一致）。
private func buildChar2Index(): Array<Int64> {
    let table = Array<Int64>(256, { _ => 0 })
    table[65] = 0 // 'A'
    table[97] = 0 // 'a'
    table[66] = 1
    table[98] = 1
    table[67] = 2
    table[99] = 2
    table[68] = 3
    table[100] = 3
    table[69] = 4
    table[101] = 4
    table[70] = 5
    table[102] = 5
    table[71] = 6
    table[103] = 6
    table[72] = 7
    table[104] = 7
    table[73] = 8
    table[105] = 8
    table[74] = 9
    table[106] = 9
    table[75] = 10
    table[107] = 10
    table[76] = 11
    table[108] = 11
    table[77] = 12
    table[109] = 12
    table[78] = 13
    table[110] = 13
    table[79] = 14
    table[111] = 14
    table[80] = 15
    table[112] = 15
    table[81] = 16
    table[113] = 16
    table[82] = 17
    table[114] = 17
    table[83] = 18
    table[115] = 18
    table[84] = 19
    table[116] = 19
    table[85] = 20
    table[117] = 20
    table[86] = 21
    table[118] = 21
    table[87] = 22
    table[119] = 22
    table[88] = 23
    table[120] = 23
    table[89] = 24
    table[121] = 24
    table[90] = 25
    table[122] = 25
    table[33] = 26 // '!'
    table[36] = 27 // '$'
    table[38] = 28 // '&'
    table[39] = 29 // '\''
    table[40] = 30 // '('
    table[41] = 31 // ')'
    table[42] = 32 // '*'
    table[43] = 33 // '+'
    table[44] = 34 // ','
    table[59] = 35 // ';'
    table[61] = 36 // '='
    table[58] = 37 // ':'
    table[37] = 38 // '%'
    table[45] = 39 // '-'
    table[46] = 40 // '.'
    table[95] = 41 // '_'
    table[126] = 42 // '~'
    table[48] = 43 // '0'
    table[49] = 44 // '1'
    table[50] = 45 // '2'
    table[51] = 46 // '3'
    table[52] = 47 // '4'
    table[53] = 48 // '5'
    table[54] = 49 // '6'
    table[55] = 50 // '7'
    table[56] = 51 // '8'
    table[57] = 52 // '9'
    return table
}

private let CHAR2INDEX: Array<Int64> = buildChar2Index()

private func newNodeEdges(): Array<Edge> {
    return Array<Edge>(VALID_CHAR_COUNT, { _ => Edge(FAIL_EDGE, 0) })
}

// ACAutomaton 对齐上游 ACAutomaton。
public class ACAutomaton {
    private var trie: ArrayList<Array<Edge>>
    private var fail: ArrayList<Int64>
    private var exists: ArrayList<MatchType>
    private var count: Int64

    public init() {
        trie = ArrayList<Array<Edge>>()
        trie.add(newNodeEdges())
        fail = ArrayList<Int64>()
        fail.add(0)
        exists = ArrayList<MatchType>()
        exists.add(MatchType(Type.Full, false))
        count = 0
    }

    // Add 对齐 ACAutomaton.Add：倒序插入（Domain 类型追加 '.' 扩展节点）。
    public func Add(domain: String, t: Type): Unit {
        let b = domain.toArray()
        var node = Int64(0)
        var i = b.size - 1
        while (i >= 0) {
            let idx = CHAR2INDEX[Int64(b[i])]
            if (trie[node][idx].nextNode == 0) {
                count += 1
                while (trie.size < count + 1) {
                    trie.add(newNodeEdges())
                    fail.add(0)
                    exists.add(MatchType(Type.Full, false))
                }
                trie[node][idx] = Edge(TRIE_EDGE, count)
            }
            node = trie[node][idx].nextNode
            i -= 1
        }
        exists[node] = MatchType(t, true)
        match (t) {
            case Type.Domain =>
                exists[node] = MatchType(Type.Full, true)
                let idx = CHAR2INDEX[46] // '.'
                if (trie[node][idx].nextNode == 0) {
                    count += 1
                    while (trie.size < count + 1) {
                        trie.add(newNodeEdges())
                        fail.add(0)
                        exists.add(MatchType(Type.Full, false))
                    }
                    trie[node][idx] = Edge(TRIE_EDGE, count)
                }
                node = trie[node][idx].nextNode
                exists[node] = MatchType(t, true)
            case _ =>
                ()
        }
    }

    // Build 对齐 ACAutomaton.Build（BFS 建立 fail 指针并补全 goto）。
    public func Build(): Unit {
        let queue = ArrayList<Edge>()
        var head = Int64(0)
        var i = 0
        while (i < VALID_CHAR_COUNT) {
            if (trie[0][i].nextNode != 0) {
                queue.add(trie[0][i])
            }
            i += 1
        }
        while (head < queue.size) {
            let front = queue[head]
            head += 1
            let node = front.nextNode
            var j = 0
            while (j < VALID_CHAR_COUNT) {
                if (trie[node][j].nextNode != 0) {
                    fail[trie[node][j].nextNode] = trie[fail[node]][j].nextNode
                    queue.add(trie[node][j])
                } else {
                    trie[node][j] = Edge(FAIL_EDGE, trie[fail[node]][j].nextNode)
                }
                j += 1
            }
        }
    }

    // Match 对齐 ACAutomaton.Match（倒序走 trie，Substr 命中即真，
    // Domain 需全 trie 边路径，结尾节点须存在）。
    public func Match(s: String): Bool {
        let b = s.toArray()
        var node = Int64(0)
        var fullMatch = true
        var i = b.size - 1
        while (i >= 0) {
            let idx = CHAR2INDEX[Int64(b[i])]
            fullMatch = fullMatch && trie[node][idx].edgeType
            node = trie[node][idx].nextNode
            match (exists[node].matchType) {
                case Type.Substr =>
                    return true
                case Type.Domain =>
                    if (fullMatch) {
                        return true
                    }
                case _ =>
                    ()
            }
            i -= 1
        }
        return fullMatch && exists[node].exist
    }
}

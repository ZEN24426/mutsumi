package mutsumi_core.component.wildcard

// 对齐 mihomo component/wildcard（IGLOU-EU/go-wildcard 修改版）：
// `*` 匹配零或多个字符；`?` 恰好一个字符；字节比较。
// Go 的 goto 回溯算法改写为 while 循环（保留 star 回溯语义）。

public func Match(pattern: String, s: String): Bool {
    if (pattern.size == 0) {
        return s.size == 0
    }
    if (pattern == "*" || s == pattern) {
        return true
    }
    return matchByString(pattern, s)
}

private func matchByString(pattern: String, s: String): Bool {
    let pb = pattern.toArray()
    let sb = s.toArray()
    let patternLen = pb.size
    let sLen = sb.size
    var patternIndex: Int64 = 0
    var sIndex: Int64 = 0
    var lastStar: Int64 = 0
    var star: Int64 = -1

    while (true) {
        // Loop:
        if (sIndex >= sLen) {
            break
        }
        if (patternIndex >= patternLen) {
            if (star != -1) {
                patternIndex = star + 1
                lastStar += 1
                sIndex = lastStar
                continue
            }
            return false
        }
        let pc = pb[patternIndex]
        if (pc == UInt8(0x3F)) {
            // '?' 匹配任意单字符，直接前进
        } else if (pc == UInt8(0x2A)) {
            // '*' 记录回溯点
            star = patternIndex
            lastStar = sIndex
            patternIndex += 1
            continue
        } else {
            if (pb[patternIndex] != sb[sIndex]) {
                if (star != -1) {
                    patternIndex = star + 1
                    lastStar += 1
                    sIndex = lastStar
                    continue
                }
                return false
            }
        }
        patternIndex += 1
        sIndex += 1
    }

    // checkPattern：剩余 pattern 只允许 '*'，可匹配串尾
    while (patternIndex < patternLen) {
        if (pb[patternIndex] == UInt8(0x2A)) {
            patternIndex += 1
        } else {
            break
        }
    }
    return patternIndex == patternLen
}

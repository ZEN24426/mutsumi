package mutsumi_core.component.sniffer

// sniffer 包内部字节工具（Go bytes 包对应物的最小子集，
// 仅覆盖 tls/http 嗅探所需；均为值拷贝语义，输入不被修改）。

func bytesEqual(a: Array<Byte>, b: Array<Byte>): Bool {
    if (a.size != b.size) {
        return false
    }
    for (i in 0..a.size) {
        if (a[i] != b[i]) {
            return false
        }
    }
    return true
}

func asciiLower(c: Byte): Byte {
    if (c >= 65 && c <= 90) { // 'A'..'Z'
        return c + 32
    }
    return c
}

func bytesEqualFold(a: Array<Byte>, b: Array<Byte>): Bool {
    if (a.size != b.size) {
        return false
    }
    for (i in 0..a.size) {
        if (asciiLower(a[i]) != asciiLower(b[i])) {
            return false
        }
    }
    return true
}

func bytesHasPrefix(b: Array<Byte>, prefix: Array<Byte>): Bool {
    if (b.size < prefix.size) {
        return false
    }
    for (i in 0..prefix.size) {
        if (b[i] != prefix[i]) {
            return false
        }
    }
    return true
}

func bytesHasSuffix(b: Array<Byte>, suffix: Array<Byte>): Bool {
    if (b.size < suffix.size) {
        return false
    }
    let off = b.size - suffix.size
    for (i in 0..suffix.size) {
        if (b[off + i] != suffix[i]) {
            return false
        }
    }
    return true
}

// bytesIndex 返回 sep 在 b 中首次出现的下标，未找到返回 -1。
func bytesIndex(b: Array<Byte>, sep: Byte): Int64 {
    for (i in 0..b.size) {
        if (b[i] == sep) {
            return i
        }
    }
    return -1
}

// bytesIndexAny 返回 chars 中任意字节在 b 中首次出现的下标，未找到返回 -1。
func bytesIndexAny(b: Array<Byte>, chars: Array<Byte>): Int64 {
    for (i in 0..b.size) {
        for (j in 0..chars.size) {
            if (b[i] == chars[j]) {
                return i
            }
        }
    }
    return -1
}

// bytesCut：以首个 sep 切分；found 为 false 时 after 为空。
func bytesCut(b: Array<Byte>, sep: Byte): (Array<Byte>, Array<Byte>, Bool) {
    let i = bytesIndex(b, sep)
    if (i < 0) {
        return (b, Array<Byte>(0, repeat: 0), false)
    }
    return (b[0..i], b[i + 1..b.size], true)
}

// bytesTrimRight 去除尾部 cutset 中出现的字节。
func bytesTrimRight(b: Array<Byte>, cutset: Byte): Array<Byte> {
    var n = b.size
    while (n > 0 && b[n - 1] == cutset) {
        n -= 1
    }
    return b[0..n]
}

// bytesTrimSpace 去除首尾 ASCII 空白（对照 Go bytes.TrimSpace 的常用子集）。
func bytesTrimSpace(b: Array<Byte>): Array<Byte> {
    var start = 0
    var end = b.size
    while (start < end) {
        let c = b[start]
        if (c == 32 || c == 9 || c == 10 || c == 13 || c == 11 || c == 12) {
            start += 1
        } else {
            break
        }
    }
    while (end > start) {
        let c = b[end - 1]
        if (c == 32 || c == 9 || c == 10 || c == 13 || c == 11 || c == 12) {
            end -= 1
        } else {
            break
        }
    }
    return b[start..end]
}

// bytesToString：ASCII 语义直接转（嗅探域名字节均为可打印 ASCII）。
func bytesToString(b: Array<Byte>): String {
    return String.fromUtf8(b)
}

// bytesIndexSeq：多字节序列 sep 在 b 中首次出现的下标，未找到返回 -1。
func bytesIndexSeq(b: Array<Byte>, seq: Array<Byte>): Int64 {
    if (seq.size == 0 || b.size < seq.size) {
        return -1
    }
    for (i in 0..b.size - seq.size + 1) {
        var matched = true
        for (j in 0..seq.size) {
            if (b[i + j] != seq[j]) {
                matched = false
                break
            }
        }
        if (matched) {
            return i
        }
    }
    return -1
}

// bytesCutSeq：以首个多字节序列 sep 切分；found 为 false 时 after 为空。
func bytesCutSeq(b: Array<Byte>, seq: Array<Byte>): (Array<Byte>, Array<Byte>, Bool) {
    let i = bytesIndexSeq(b, seq)
    if (i < 0) {
        return (b, Array<Byte>(0, repeat: 0), false)
    }
    return (b[0..i], b[i + seq.size..b.size], true)
}

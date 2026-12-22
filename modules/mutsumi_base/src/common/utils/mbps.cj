package mutsumi_base.common.utils

private func isAllDigits(s: String): Bool {
    let raw = s.toArray()
    if (raw.size == 0) {
        return false
    }
    for (b in raw) {
        if (b < 48 || b > 57) {
            return false
        }
    }
    return true
}

private func isRegexSpace(b: Byte): Bool {
    return b == 9 || b == 10 || b == 11 || b == 12 || b == 13 || b == 32
}

public func StringToBps(s: String): UInt64 {
    if (s == "") {
        return 0
    }
    if (isAllDigits(s)) {
        if (s.size > 18) {
            return 0
        }
        let digits = s.toArray()
        var v: UInt64 = 0
        for (b in digits) {
            v = v * 10 + UInt64(b - 48)
        }
        return StringToBps("${v} Mbps")
    }
    let raw = s.toArray()
    let n = raw.size
    var i: Int64 = 0
    let digitsStart = i
    while (i < n && raw[i] >= 48 && raw[i] <= 57) {
        i += 1
    }
    let digitsEnd = i
    if (digitsEnd == digitsStart) {
        return 0
    }
    while (i < n && isRegexSpace(raw[i])) {
        i += 1
    }
    var mult: UInt64 = 1
    if (i < n) {
        let c = raw[i]
        if (c == 84) {
            mult = 1000000000000
            i += 1
        } else if (c == 71) {
            mult = 1000000000
            i += 1
        } else if (c == 77) {
            mult = 1000000
            i += 1
        } else if (c == 75) {
            mult = 1000
            i += 1
        }
    }
    if (i >= n) {
        return 0
    }
    if (raw[i] != 66 && raw[i] != 98) {
        return 0
    }
    let isBits = raw[i] == 98
    i += 1
    if (i + 2 != n) {
        return 0
    }
    if (raw[i] != 112 || raw[i + 1] != 115) {
        return 0
    }
    var value: UInt64 = 0
    var j = digitsStart
    while (j < digitsEnd) {
        value = value * 10 + UInt64(raw[j] - 48)
        j += 1
    }
    var result = mult * value
    if (isBits) {
        result /= 8
    }
    return result
}

package mutsumi_core.rules.mrule

// 流式低峰值编译管线：
//  - 256KB 复用堆外读缓冲按行切片（不物化整文件 String / split）
//  - ASCII 域名原地校验 + 反转写入堆外 arena（非 ASCII 行才回落托管校验）
//  - 堆外 u32 索引 + 自写堆排序去重
//  - 两遍 BFS：先计节点/标签数，再 ftruncate + mmap 输出区直写 leaves/bitmap/labels/rank/select
//  - IP 段收集 + IPSetBuilder 排序合并后写扁平区间

import std.math.countOnes
import mutsumi_base.common.mmap.*
import mutsumi_base.common.netip.{IPSetBuilder, ParsePrefix, RangeOfPrefix}
import mutsumi_base.common.utils
import mutsumi_core.component.trie.{COMPLEX_WILDCARD_BYTE, DOMAIN_STEP_BYTE, WILDCARD_BYTE, ValidAndSplitDomain}
import mutsumi_contract.constant.provider as P

private let ReadChunkBytes: Int64 = 256 * 1024
private let MaxRuleSourceBytes: Int64 = 64 * 1024 * 1024
private let MaxRuleLineBytes: Int64 = 64 * 1024
private let MaxDomainLines: Int64 = 4_000_000
private let MaxDomainIndexEntries: Int64 = 4_000_000
private let MaxDomainArenaBytes: Int64 = 192 * 1024 * 1024 + 64 * 1024
private let MaxIpLines: Int64 = 2_000_000

private func isAsciiWs(b: UInt8): Bool {
    return b == 32 || (b >= 9 && b <= 13)
}

private func lowerByte(b: UInt8): UInt8 {
    if (b >= 65 && b <= 90) {
        return UInt8(Int64(b) + 32)
    }
    return b
}

private func scanTextLines(path: String, onLine: (CPointer<UInt8>, Int64) -> Unit): Bool {
    let fd = OpenRead(path)
    if (fd < 0) {
        return false
    }
    var cap: Int64 = ReadChunkBytes
    var buf = MapAnon(cap)
    if (buf.isNull()) {
        CloseFd(fd)
        return false
    }
    var used: Int64 = 0
    var fileOff: Int64 = 0
    var ok = true
    while (true) {
        if (used == cap) {
            // 单行超过读缓冲上限，拒绝继续翻倍分配。
            ok = false
            break
        }
        let want = cap - used
        let got = unsafe { PreadExact(fd, buf + used, want, fileOff) }
        fileOff += got
        used += got
        var lineStart: Int64 = 0
        unsafe {
            while (lineStart < used) {
                var nl = lineStart
                while (nl < used && (buf + nl).read() != 10) {
                    nl += 1
                }
                if (nl >= used) {
                    break
                }
                onLine(buf + lineStart, nl - lineStart)
                lineStart = nl + 1
            }
            if (lineStart > 0) {
                let leftover = used - lineStart
                var k: Int64 = 0
                while (k < leftover) {
                    (buf + k).write((buf + lineStart + k).read())
                    k += 1
                }
                used = leftover
            }
        }
        if (got == 0) {
            if (used > 0) {
                onLine(buf, used)
            }
            break
        }
    }
    UnmapRegion(buf, cap)
    CloseFd(fd)
    return ok
}

// === 域名段构建上下文 ===

class DomainBuildCtx {
    let arena: CPointer<UInt8>
    let arenaCap: Int64
    var arenaOff: Int64 = 0
    let idx: CPointer<UInt32>
    let idxCap: Int64
    var idxCount: Int64 = 0
    var accepted: Int64 = 0
    var lines: Int64 = 0
    var failed: Bool = false

    init(arena: CPointer<UInt8>, arenaCap: Int64, idx: CPointer<UInt32>, idxCap: Int64) {
        this.arena = arena
        this.arenaCap = arenaCap
        this.idx = idx
        this.idxCap = idxCap
    }

    func addKeyReversedFrom(src: CPointer<UInt8>, srcLen: Int64, skipHead: Int64, replaceFirstPlus: Bool): Bool {
        if (failed) {
            return false
        }
        let outLen = srcLen - skipHead
        if (outLen < 0 || outLen > 0xFFFFFFFF || idxCount >= idxCap) {
            failed = true
            return false
        }
        if (arenaOff > arenaCap - 4 || outLen > arenaCap - arenaOff - 4) {
            failed = true
            return false
        }
        let recOff = arenaOff
        unsafe {
            var i: Int64 = 0
            while (i < 4) {
                (arena + recOff + i).write(UInt8((outLen >> (i * 8)) & 0xff))
                i += 1
            }
            var k: Int64 = 0
            while (k < outLen) {
                let srcIdx = srcLen - 1 - k
                var b = (src + srcIdx).read()
                if (replaceFirstPlus && srcIdx == 0) {
                    b = UInt8(43)
                } else {
                    b = lowerByte(b)
                }
                (arena + recOff + 4 + k).write(b)
                k += 1
            }
            (idx + idxCount).write(UInt32(recOff))
        }
        arenaOff += 4 + outLen
        idxCount += 1
        return true
    }

    func addKeyBytes(b: Array<Byte>): Bool {
        if (failed) {
            return false
        }
        let n = b.size
        if (n < 0 || n > 0xFFFFFFFF || idxCount >= idxCap) {
            failed = true
            return false
        }
        if (arenaOff > arenaCap - 4 || n > arenaCap - arenaOff - 4) {
            failed = true
            return false
        }
        let recOff = arenaOff
        unsafe {
            var i: Int64 = 0
            while (i < 4) {
                (arena + recOff + i).write(UInt8((n >> (i * 8)) & 0xff))
                i += 1
            }
            var k: Int64 = 0
            while (k < n) {
                (arena + recOff + 4 + k).write(b[k])
                k += 1
            }
            (idx + idxCount).write(UInt32(recOff))
        }
        arenaOff += 4 + n
        idxCount += 1
        return true
    }

    func emitPartsManaged(partsIn: Array<String>): Bool {
        var parts = partsIn
        if (parts.size == 0) {
            return true
        }
        if (parts[0] == "") {
            parts[0] = "+"
        }
        var joined = ""
        var i: Int64 = 0
        while (i < parts.size) {
            if (i > 0) {
                joined = joined + "."
            }
            joined = joined + parts[i]
            i += 1
        }
        let key = utils.Reverse(joined)
        return addKeyBytes(key.toArray())
    }

    func processNonAscii(p: CPointer<UInt8>, len: Int64): Unit {
        let arr = Array<Byte>(len, repeat: 0)
        unsafe {
            var i: Int64 = 0
            while (i < len) {
                arr[i] = (p + i).read()
                i += 1
            }
        }
        let s = String.fromUtf8(arr)
        let (parts, err) = ValidAndSplitDomain(s)
        match (err) {
            case Some(_) => return
            case None => ()
        }
        var ok = true
        if (parts[0] == "+") {
            let tail = parts[1..parts.size]
            ok = emitPartsManaged(tail)
            if (ok) {
                ok = emitPartsManaged(parts)
            }
        } else {
            ok = emitPartsManaged(parts)
        }
        if (ok) {
            accepted += 1
        } else {
            failed = true
        }
    }

    func processAsciiLine(p: CPointer<UInt8>, len: Int64): Unit {
        if (failed || len <= 0) {
            return
        }
        unsafe {
            let end = len
            if ((p + end - 1).read() == DOMAIN_STEP_BYTE) {
                return
            }
            var i: Int64 = 0
            var segCount: Int64 = 0
            var firstPlus = false
            var firstEmpty = false
            while (i <= end) {
                let segStart = i
                while (i < end && (p + i).read() != DOMAIN_STEP_BYTE) {
                    i += 1
                }
                let segLen = i - segStart
                if (segCount == 0) {
                    if (segLen == 0) {
                        firstEmpty = true
                    }
                } else if (segLen == 0) {
                    return
                }
                var hasPlus = false
                var hasStar = false
                var j = segStart
                while (j < i) {
                    let c = (p + j).read()
                    if (c == COMPLEX_WILDCARD_BYTE) {
                        hasPlus = true
                    }
                    if (c == WILDCARD_BYTE) {
                        hasStar = true
                    }
                    j += 1
                }
                if (hasPlus) {
                    if (segLen != 1 || segCount != 0) {
                        return
                    }
                    firstPlus = true
                }
                if (hasStar && segLen != 1) {
                    return
                }
                segCount += 1
                if (i >= end) {
                    break
                }
                i += 1
            }
            if (firstPlus && segCount < 2) {
                return
            }
            var ok = true
            if (firstPlus) {
                ok = addKeyReversedFrom(p, end, 2, false)
                if (ok) {
                    ok = addKeyReversedFrom(p, end, 0, false)
                }
            } else if (firstEmpty) {
                ok = addKeyReversedFrom(p, end, 0, true)
            } else {
                ok = addKeyReversedFrom(p, end, 0, false)
            }
            if (!ok) {
                failed = true
                return
            }
            accepted += 1
        }
    }

    func processLine(raw: CPointer<UInt8>, rawLen: Int64): Unit {
        if (failed || rawLen <= 0) {
            return
        }
        if (rawLen > MaxRuleLineBytes) {
            failed = true
            return
        }
        lines += 1
        if (lines > MaxDomainLines) {
            failed = true
            return
        }
        unsafe {
            var start: Int64 = 0
            var end = rawLen
            while (start < end && isAsciiWs((raw + start).read())) {
                start += 1
            }
            while (end > start && isAsciiWs((raw + end - 1).read())) {
                end -= 1
            }
            if (start >= end) {
                return
            }
            let first = (raw + start).read()
            if (first == 35) {
                return
            }
            if (end - start >= 2 && first == 47 && (raw + start + 1).read() == 47) {
                return
            }
            var hasNonAscii = false
            var hasSlash = false
            var k = start
            while (k < end) {
                let b = (raw + k).read()
                if (b >= 0x80) {
                    hasNonAscii = true
                }
                if (b == 47) {
                    hasSlash = true
                }
                k += 1
            }
            if (hasSlash) {
                return
            }
            if (hasNonAscii) {
                processNonAscii(raw + start, end - start)
                return
            }
            processAsciiLine(raw + start, end - start)
        }
    }
}

// === arena 键比较 / 堆排序 ===

private func keyLenAt(arena: CPointer<UInt8>, off: UInt64): Int64 {
    unsafe {
        var u: UInt64 = 0
        var i: Int64 = 0
        while (i < 4) {
            u = u | (UInt64((arena + Int64(off) + i).read()) << UInt64(i * 8))
            i += 1
        }
        return Int64(u)
    }
}

private func cmpArenaKey(arena: CPointer<UInt8>, offA: UInt64, offB: UInt64): Int64 {
    let la = keyLenAt(arena, offA)
    let lb = keyLenAt(arena, offB)
    let n = if (la < lb) { la } else { lb }
    unsafe {
        var i: Int64 = 0
        while (i < n) {
            let ba = (arena + Int64(offA) + 4 + i).read()
            let bb = (arena + Int64(offB) + 4 + i).read()
            if (ba < bb) {
                return -1
            }
            if (ba > bb) {
                return 1
            }
            i += 1
        }
    }
    if (la < lb) {
        return -1
    }
    if (la > lb) {
        return 1
    }
    return 0
}

private func siftDown(idx: CPointer<UInt32>, startIn: Int64, endIn: Int64, arena: CPointer<UInt8>): Unit {
    var root = startIn
    unsafe {
        while (2 * root + 1 <= endIn) {
            let child = 2 * root + 1
            var sw = child
            if (child + 1 <= endIn) {
                if (cmpArenaKey(arena, UInt64((idx + child).read()), UInt64((idx + child + 1).read())) < 0) {
                    sw = child + 1
                }
            }
            if (cmpArenaKey(arena, UInt64((idx + root).read()), UInt64((idx + sw).read())) < 0) {
                let tmp = (idx + root).read()
                (idx + root).write((idx + sw).read())
                (idx + sw).write(tmp)
                root = sw
            } else {
                return
            }
        }
    }
}

private func sortIdx(idx: CPointer<UInt32>, n: Int64, arena: CPointer<UInt8>): Unit {
    if (n <= 1) {
        return
    }
    var start = (n - 2) / 2
    while (start >= 0) {
        siftDown(idx, start, n - 1, arena)
        start -= 1
    }
    var end = n - 1
    unsafe {
        while (end > 0) {
            let tmp = (idx + 0).read()
            (idx + 0).write((idx + end).read())
            (idx + end).write(tmp)
            end -= 1
            siftDown(idx, 0, end, arena)
        }
    }
}

private func dedupIdx(idx: CPointer<UInt32>, n: Int64, arena: CPointer<UInt8>): Int64 {
    if (n <= 1) {
        return n
    }
    var w: Int64 = 1
    unsafe {
        var i: Int64 = 1
        while (i < n) {
            let prev = UInt64((idx + w - 1).read())
            let cur = UInt64((idx + i).read())
            if (cmpArenaKey(arena, prev, cur) != 0) {
                (idx + w).write(UInt32(cur))
                w += 1
            }
            i += 1
        }
    }
    return w
}

// === 输出镜像文件写入 ===

private class ImageWriter {
    let fd: Int32
    let base: CPointer<UInt8>
    let total: Int64
    let tmpPath: String

    init(fd: Int32, base: CPointer<UInt8>, total: Int64, tmpPath: String) {
        this.fd = fd
        this.base = base
        this.total = total
        this.tmpPath = tmpPath
    }

    func finish(finalPath: String): Bool {
        let syncRc = SyncWriter(base, total)
        UnmapRegion(base, total)
        var ok = syncRc == 0
        if (ok && FsyncFd(fd) != 0) {
            ok = false
        }
        CloseFd(fd)
        if (ok && RenameFile(tmpPath, finalPath) != 0) {
            ok = false
        }
        if (!ok) {
            UnlinkFile(tmpPath)
        }
        return ok
    }

    func abort(): Unit {
        UnmapRegion(base, total)
        CloseFd(fd)
        UnlinkFile(tmpPath)
    }
}

private func openImageWriter(tmpPath: String, total: Int64): Option<ImageWriter> {
    let fd = OpenCreateReadWrite(tmpPath)
    if (fd < 0) {
        return None
    }
    if (TruncateFd(fd, total) != 0) {
        CloseFd(fd)
        UnlinkFile(tmpPath)
        return None
    }
    let base = MapReadWriteShared(fd, total)
    if (base.isNull()) {
        CloseFd(fd)
        UnlinkFile(tmpPath)
        return None
    }
    return Some(ImageWriter(fd, base, total, tmpPath))
}

private func align8(n: Int64): Int64 {
    let rem = n & 7
    if (rem == 0) {
        return n
    }
    return n + (8 - rem)
}

private func setBitAt(base: CPointer<UInt8>, bitOff: Int64, i: Int64): Unit {
    let w = i >> 6
    let bit = i & 63
    unsafe {
        let p = CPointer<UInt64>(base + bitOff + w * 8)
        let old = p.read()
        p.write(old | (UInt64(1) << UInt64(bit)))
    }
}

private func writeHeaderAndSeal(w: ImageWriter, sourceHash: UInt64,
    sourceMtimeNs: Int64, ruleCount: Int64, secs: Array<MRuleSection>): Unit {
    let p = w.base
    PutU32Le(p, 0, 0x4C55524D)
    PutU16Le(p, 4, MRuleFmtVersion)
    unsafe {
        (p + 6).write(UInt8(MRuleEndianLittle))
        (p + 7).write(UInt8(MRuleFlagsEmbeddedIndex))
    }
    PutU64Le(p, 8, sourceHash)
    PutI64Le(p, 16, sourceMtimeNs)
    PutI64Le(p, 24, ruleCount)
    PutI64Le(p, 32, w.total)
    PutU32Le(p, 40, 0)
    PutU32Le(p, 44, 0)
    PutI64Le(p, 48, MRuleHeaderSize)
    PutU16Le(p, 56, secs.size)
    PutU16Le(p, 58, 3)
    PutU32Le(p, 60, 0)
    var i: Int64 = 0
    while (i < secs.size) {
        let s = secs[i]
        let off = MRuleHeaderSize + i * MRuleSectionEntrySize
        PutU32Le(p, off, UInt32(s.kind))
        PutU32Le(p, off + 4, UInt32(s.flags))
        PutI64Le(p, off + 8, s.off)
        PutI64Le(p, off + 16, s.size)
        PutI64Le(p, off + 24, s.elemCount)
        i += 1
    }
    let hb = Array<Byte>(44, repeat: 0)
    unsafe {
        var k: Int64 = 0
        while (k < 44) {
            hb[k] = (p + k).read()
            k += 1
        }
    }
    var z: Int64 = 40
    while (z < 44) {
        hb[z] = 0
        z += 1
    }
    let hcrc = Crc32cBytes(hb, 0, 44)
    PutU32Le(p, 44, hcrc)
    let crc = Crc32cImageZeroField(p, w.total)
    PutU32Le(p, 40, crc)
}

// === 域名镜像编译 ===

private func compileDomainTmp(sourcePath: String, finalPath: String, tmpPath: String,
    sourceSize: Int64, sourceHash: UInt64, sourceMtimeNs: Int64): Bool {
    if (sourceSize <= 0 || sourceSize > MaxRuleSourceBytes) {
        return false
    }
    let rawArenaCap = sourceSize * 3 + 4096
    let arenaCap = RoundUpPage(if (rawArenaCap > MaxDomainArenaBytes) { MaxDomainArenaBytes } else { rawArenaCap })
    let arena = MapAnon(arenaCap)
    if (arena.isNull()) {
        return false
    }
    let rawIdxCap = sourceSize * 2 + 16
    let idxCap = if (rawIdxCap > MaxDomainIndexEntries) { MaxDomainIndexEntries } else { rawIdxCap }
    let idxBytes = RoundUpPage(idxCap * 4)
    let idxMap = MapAnon(idxBytes)
    if (idxMap.isNull()) {
        UnmapRegion(arena, arenaCap)
        return false
    }
    let idx = CPointer<UInt32>(idxMap)
    let ctx = DomainBuildCtx(arena, arenaCap, idx, idxCap)
    let scanOk = scanTextLines(sourcePath, { p: CPointer<UInt8>, len: Int64 => ctx.processLine(p, len) })
    if (!scanOk || ctx.failed) {
        UnmapRegion(arena, arenaCap)
        UnmapRegion(idxMap, idxBytes)
        return false
    }
    let nKeys = ctx.idxCount
    let accepted = ctx.accepted
    let qBytes = RoundUpPage((nKeys + 2) * 8 + 64)
    let qMap = MapAnon(qBytes)
    let nqMap = MapAnon(qBytes)
    if (qMap.isNull() || nqMap.isNull()) {
        if (!qMap.isNull()) {
            UnmapRegion(qMap, qBytes)
        }
        if (!nqMap.isNull()) {
            UnmapRegion(nqMap, qBytes)
        }
        UnmapRegion(arena, arenaCap)
        UnmapRegion(idxMap, idxBytes)
        return false
    }
    var qPtr = CPointer<UInt32>(qMap)
    var nqPtr = CPointer<UInt32>(nqMap)
    var uniqueKeys = nKeys
    var nodeCount: Int64 = 0
    var labelsCount: Int64 = 0
    if (nKeys > 0) {
        sortIdx(idx, nKeys, arena)
        uniqueKeys = dedupIdx(idx, nKeys, arena)
        var qLen: Int64 = 1
        unsafe {
            (qPtr + 0).write(0)
            (qPtr + 1).write(UInt32(uniqueKeys))
        }
        var col: Int64 = 0
        while (qLen > 0) {
            var nqLen: Int64 = 0
            var qi: Int64 = 0
            unsafe {
                while (qi < qLen) {
                    var s = Int64((qPtr + qi * 2).read())
                    let e = Int64((qPtr + qi * 2 + 1).read())
                    if (s < e && col == keyLenAt(arena, UInt64((idx + s).read()))) {
                        s += 1
                    }
                    var j = s
                    while (j < e) {
                        let frm = j
                        let offJ = UInt64((idx + j).read())
                        let c0 = (arena + Int64(offJ) + 4 + col).read()
                        while (j < e) {
                            let offJ2 = UInt64((idx + j).read())
                            if ((arena + Int64(offJ2) + 4 + col).read() != c0) {
                                break
                            }
                            j += 1
                        }
                        (nqPtr + nqLen * 2).write(UInt32(frm))
                        (nqPtr + nqLen * 2 + 1).write(UInt32(j))
                        nqLen += 1
                        labelsCount += 1
                    }
                    nodeCount += 1
                    qi += 1
                }
            }
            let tp = qPtr
            qPtr = nqPtr
            nqPtr = tp
            qLen = nqLen
            col += 1
        }
    }
    let leavesWords = if (nodeCount == 0) { 0 } else { (nodeCount + 63) / 64 }
    let totalLabelBits = labelsCount + nodeCount
    let bmWords = if (totalLabelBits == 0) { 0 } else { (totalLabelBits + 63) / 64 }
    let rankBlocks = (bmWords + 7) / 8
    let selectLen = if (nodeCount == 0) { 0 } else { (nodeCount + 31) / 32 }
    let domainOff = MRuleHeaderSize + 3 * MRuleSectionEntrySize
    let leavesOff = domainOff + 48
    let bmOff = leavesOff + leavesWords * 8
    let labelsOff = bmOff + bmWords * 8
    let rawRankOff = labelsOff + labelsCount
    let rankOff = rawRankOff + ((4 - (rawRankOff & 3)) & 3)
    let selectOff = rankOff + rankBlocks * 4
    let domainEnd = selectOff + selectLen * 4
    let domainSize = domainEnd - domainOff
    let strOff = align8(domainEnd)
    let ruleOff = strOff
    let total = align8(ruleOff + 8)
    let wOpt = openImageWriter(tmpPath, total)
    if (wOpt.isNone()) {
        UnmapRegion(qMap, qBytes)
        UnmapRegion(nqMap, qBytes)
        UnmapRegion(arena, arenaCap)
        UnmapRegion(idxMap, idxBytes)
        return false
    }
    let w = wOpt.getOrThrow()
    let base = w.base
    PutI64Le(base, domainOff, leavesWords)
    PutI64Le(base, domainOff + 8, bmWords)
    PutI64Le(base, domainOff + 16, labelsCount)
    PutI64Le(base, domainOff + 24, rankBlocks)
    PutI64Le(base, domainOff + 32, selectLen)
    PutI64Le(base, domainOff + 40, nodeCount)
    unsafe {
        let leafPtr = CPointer<UInt64>(base + leavesOff)
        var k: Int64 = 0
        while (k < leavesWords) {
            (leafPtr + k).write(0)
            k += 1
        }
        let bmPtr = CPointer<UInt64>(base + bmOff)
        k = 0
        while (k < bmWords) {
            (bmPtr + k).write(0)
            k += 1
        }
    }
    // pass2: 写 leaves / labelBitmap / labels
    var nodeID: Int64 = 0
    var lIdx: Int64 = 0
    var labelIdx: Int64 = 0
    if (uniqueKeys > 0) {
        var qLen: Int64 = 1
        unsafe {
            (qPtr + 0).write(0)
            (qPtr + 1).write(UInt32(uniqueKeys))
        }
        var col: Int64 = 0
        while (qLen > 0) {
            var nqLen: Int64 = 0
            var qi: Int64 = 0
            unsafe {
                while (qi < qLen) {
                    var s = Int64((qPtr + qi * 2).read())
                    let e = Int64((qPtr + qi * 2 + 1).read())
                    var j = s
                    if (s < e && col == keyLenAt(arena, UInt64((idx + s).read()))) {
                        setBitAt(base, leavesOff, nodeID)
                        j = s + 1
                    }
                    while (j < e) {
                        let frm = j
                        let offJ = UInt64((idx + j).read())
                        let c0 = (arena + Int64(offJ) + 4 + col).read()
                        while (j < e) {
                            let offJ2 = UInt64((idx + j).read())
                            if ((arena + Int64(offJ2) + 4 + col).read() != c0) {
                                break
                            }
                            j += 1
                        }
                        (nqPtr + nqLen * 2).write(UInt32(frm))
                        (nqPtr + nqLen * 2 + 1).write(UInt32(j))
                        nqLen += 1
                        (base + labelsOff + labelIdx).write(c0)
                        labelIdx += 1
                        lIdx += 1
                    }
                    setBitAt(base, bmOff, lIdx)
                    lIdx += 1
                    nodeID += 1
                    qi += 1
                }
            }
            let tp = qPtr
            qPtr = nqPtr
            nqPtr = tp
            qLen = nqLen
            col += 1
        }
    }
    if (nodeID != nodeCount || lIdx != totalLabelBits || labelIdx != labelsCount) {
        w.abort()
        UnmapRegion(qMap, qBytes)
        UnmapRegion(nqMap, qBytes)
        UnmapRegion(arena, arenaCap)
        UnmapRegion(idxMap, idxBytes)
        return false
    }
    // 计算 ranks / selects 直写镜像
    unsafe {
        let bmPtr = CPointer<UInt64>(base + bmOff)
        var sum: Int64 = 0
        var b: Int64 = 0
        while (b < rankBlocks) {
            PutU32Le(base, rankOff + b * 4, UInt32(sum & 0xffffffff))
            var wIdx = b * 8
            let wEnd = if (wIdx + 8 <= bmWords) { wIdx + 8 } else { bmWords }
            while (wIdx < wEnd) {
                sum += countOnes((bmPtr + wIdx).read())
                wIdx += 1
            }
            b += 1
        }
        var ones: Int64 = 0
        var wIdx: Int64 = 0
        while (wIdx < bmWords) {
            var word = (bmPtr + wIdx).read()
            while (word != 0) {
                let tz = countOnes(word ^ (word - 1)) - 1
                if (ones % 32 == 0) {
                    PutU32Le(base, selectOff + (ones >> 5) * 4, UInt32(((wIdx << 6) + tz) & 0xffffffff))
                }
                word &= word - 1
                ones += 1
            }
            wIdx += 1
        }
    }
    PutI64Le(base, ruleOff, accepted)
    let secs: Array<MRuleSection> = [
        MRuleSection(SecDomainSet, 0, domainOff, domainSize, nodeCount),
        MRuleSection(SecStrPool, 0, strOff, 0, 0),
        MRuleSection(SecRuleIndex, 0, ruleOff, 8, accepted)
    ]
    writeHeaderAndSeal(w, sourceHash, sourceMtimeNs, accepted, secs)
    UnmapRegion(qMap, qBytes)
    UnmapRegion(nqMap, qBytes)
    UnmapRegion(arena, arenaCap)
    UnmapRegion(idxMap, idxBytes)
    return w.finish(finalPath)
}

// === IP 镜像编译 ===

class IpBuildCtx {
    let b4: IPSetBuilder = IPSetBuilder()
    let b6: IPSetBuilder = IPSetBuilder()
    var accepted: Int64 = 0
    var lines: Int64 = 0
    var failed: Bool = false

    func processLine(raw: CPointer<UInt8>, rawLen: Int64): Unit {
        if (failed || rawLen <= 0) {
            return
        }
        if (rawLen > MaxRuleLineBytes) {
            failed = true
            return
        }
        lines += 1
        if (lines > MaxIpLines) {
            failed = true
            return
        }
        unsafe {
            var start: Int64 = 0
            var end = rawLen
            while (start < end && isAsciiWs((raw + start).read())) {
                start += 1
            }
            while (end > start && isAsciiWs((raw + end - 1).read())) {
                end -= 1
            }
            if (start >= end) {
                return
            }
            let first = (raw + start).read()
            if (first == 35) {
                return
            }
            if (end - start >= 2 && first == 47 && (raw + start + 1).read() == 47) {
                return
            }
            let n = end - start
            let arr = Array<Byte>(n, repeat: 0)
            var k: Int64 = 0
            while (k < n) {
                arr[k] = (raw + start + k).read()
                k += 1
            }
            let s = String.fromUtf8(arr)
            let pOpt = ParsePrefix(s)
            if (pOpt.isNone()) {
                return
            }
            let r = RangeOfPrefix(pOpt.getOrThrow())
            if (!r.IsValid()) {
                return
            }
            if (r.From().Is4()) {
                b4.AddRange(r)
            } else {
                b6.AddRange(r)
            }
            accepted += 1
        }
    }
}

private func compileIpTmp(sourcePath: String, finalPath: String, tmpPath: String,
    sourceSize: Int64, sourceHash: UInt64, sourceMtimeNs: Int64): Bool {
    if (sourceSize <= 0 || sourceSize > MaxRuleSourceBytes) {
        return false
    }
    let ctx = IpBuildCtx()
    let scanOk = scanTextLines(sourcePath, { p: CPointer<UInt8>, len: Int64 => ctx.processLine(p, len) })
    if (!scanOk || ctx.failed) {
        return false
    }
    let r4 = ctx.b4.Build().Ranges()
    let r6 = ctx.b6.Build().Ranges()
    let accepted = ctx.accepted
    let ip4Off = MRuleHeaderSize + 4 * MRuleSectionEntrySize
    let ip4Size = 8 + r4.size * 8
    let ip6Off = align8(ip4Off + ip4Size)
    let ip6Size = 16 + r6.size * 32
    let strOff = align8(ip6Off + ip6Size)
    let ruleOff = strOff
    let total = align8(ruleOff + 8)
    let wOpt = openImageWriter(tmpPath, total)
    if (wOpt.isNone()) {
        return false
    }
    let w = wOpt.getOrThrow()
    let base = w.base
    PutI64Le(base, ip4Off, r4.size)
    var i: Int64 = 0
    while (i < r4.size) {
        let rec = ip4Off + 8 + i * 8
        let f = UInt32(r4[i].From().RawLo() & 0xffffffff)
        let t = UInt32(r4[i].To().RawLo() & 0xffffffff)
        PutU32Le(base, rec, f)
        PutU32Le(base, rec + 4, t)
        i += 1
    }
    PutI64Le(base, ip6Off, r6.size)
    PutI64Le(base, ip6Off + 8, 0)
    i = 0
    while (i < r6.size) {
        let rec = ip6Off + 16 + i * 32
        PutU64Le(base, rec, r6[i].From().RawHi())
        PutU64Le(base, rec + 8, r6[i].From().RawLo())
        PutU64Le(base, rec + 16, r6[i].To().RawHi())
        PutU64Le(base, rec + 24, r6[i].To().RawLo())
        i += 1
    }
    PutI64Le(base, ruleOff, accepted)
    let secs: Array<MRuleSection> = [
        MRuleSection(SecIp4Range, 0, ip4Off, ip4Size, r4.size),
        MRuleSection(SecIp6Range, 0, ip6Off, ip6Size, r6.size),
        MRuleSection(SecStrPool, 0, strOff, 0, 0),
        MRuleSection(SecRuleIndex, 0, ruleOff, 8, accepted)
    ]
    writeHeaderAndSeal(w, sourceHash, sourceMtimeNs, accepted, secs)
    return w.finish(finalPath)
}

public func CompileRuleImage(sourcePath: String, behavior: P.RuleBehavior, sourceSize: Int64,
    sourceHash: UInt64, sourceMtimeNs: Int64, tmpPath: String, finalPath: String): Bool {
    if (behavior == P.RuleBehavior.Domain) {
        return compileDomainTmp(sourcePath, finalPath, tmpPath, sourceSize, sourceHash, sourceMtimeNs)
    }
    if (behavior == P.RuleBehavior.IPCIDR) {
        return compileIpTmp(sourcePath, finalPath, tmpPath, sourceSize, sourceHash, sourceMtimeNs)
    }
    return false
}

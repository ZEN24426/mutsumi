package mutsumi_core.component.trie

// DomainSet 的只读 mmap 视图：布局见 .mrule SEC_DOMAIN_SET（48B sub-header + 对齐段）。
// Has 算法逐行对齐 set.cj 的 DomainSet.Has；ASCII 路径直接读 String 字节零分配，
// 非 ASCII 仍走 rune 反转归一化（极少数路径）。所有位图/标签/rank/select 访问均有界。

import std.collection.ArrayList
import std.unicode.*
import mutsumi_base.common.utils

private func readI64LeP(p: CPointer<UInt8>, off: Int64): Int64 {
    unsafe {
        var u: UInt64 = 0
        var i: Int64 = 0
        while (i < 8) {
            u = u | (UInt64((p + off + i).read()) << UInt64(i * 8))
            i += 1
        }
        return Int64(u)
    }
}

public class DomainSetView {
    private let base: CPointer<UInt8>
    private let sizeV: Int64
    private var validV: Bool = false
    private var leaves: CPointer<UInt64> = CPointer<UInt64>()
    private var labelBitmap: CPointer<UInt64> = CPointer<UInt64>()
    private var labels: CPointer<UInt8> = CPointer<UInt8>()
    private var ranks: CPointer<Int32> = CPointer<Int32>()
    private var selects: CPointer<Int32> = CPointer<Int32>()
    private var leavesWords: Int64 = 0
    private var bmWords: Int64 = 0
    private var labelsLen: Int64 = 0
    private var rankBlocks: Int64 = 0
    private var selectLen: Int64 = 0
    private var nodeCount: Int64 = 0

    public init(base: CPointer<UInt8>, size: Int64) {
        this.base = base
        this.sizeV = size
        if (size < 48) {
            return
        }
        let lw = readI64LeP(base, 0)
        let bmw = readI64LeP(base, 8)
        let ll = readI64LeP(base, 16)
        let rb = readI64LeP(base, 24)
        let sl = readI64LeP(base, 32)
        let nc = readI64LeP(base, 40)
        if (lw < 0 || bmw < 0 || ll < 0 || rb < 0 || sl < 0 || nc < 0) {
            return
        }
        if (lw > size / 8 || bmw > size / 8 || rb > size / 4 || sl > size / 4) {
            return
        }
        if (ll > size || nc > size) {
            return
        }
        var off: Int64 = 48
        let leavesBytes = lw * 8
        if (leavesBytes > size - off) {
            return
        }
        let leavesOff = off
        off += leavesBytes
        let bmBytes = bmw * 8
        if (bmBytes > size - off) {
            return
        }
        let bmOff = off
        off += bmBytes
        if (ll > size - off) {
            return
        }
        let labelsOff = off
        off += ll
        let pad4 = (4 - (off & 3)) & 3
        if (pad4 > size - off) {
            return
        }
        off += pad4
        let rankBytes = rb * 4
        if (rankBytes > size - off) {
            return
        }
        let ranksOff = off
        off += rankBytes
        let selectBytes = sl * 4
        if (selectBytes > size - off) {
            return
        }
        let selectsOff = off
        // 基本形状自检：非空集合必有根节点
        if (nc > 0) {
            let minBmWords = (ll + nc + 63) / 64
            if (bmw < minBmWords) {
                return
            }
        }
        unsafe {
            this.leaves = CPointer<UInt64>(base + leavesOff)
            this.labelBitmap = CPointer<UInt64>(base + bmOff)
            this.labels = base + labelsOff
            this.ranks = CPointer<Int32>(base + ranksOff)
            this.selects = CPointer<Int32>(base + selectsOff)
        }
        this.leavesWords = lw
        this.bmWords = bmw
        this.labelsLen = ll
        this.rankBlocks = rb
        this.selectLen = sl
        this.nodeCount = nc
        this.validV = true
    }

    public func Valid(): Bool {
        return validV
    }

    public func NodeCount(): Int64 {
        return nodeCount
    }

    private func getBitAt(p: CPointer<UInt64>, words: Int64, i: Int64): UInt64 {
        if (i < 0 || words <= 0) {
            return 0
        }
        let w = i >> 6
        if (w < 0 || w >= words) {
            return 0
        }
        unsafe {
            return (p + w).read() & (UInt64(1) << UInt64(i & 63))
        }
    }

    private func getBitLeaves(i: Int64): UInt64 {
        return getBitAt(leaves, leavesWords, i)
    }

    private func getBitBm(i: Int64): UInt64 {
        return getBitAt(labelBitmap, bmWords, i)
    }

    private func countZerosV(i: Int64): Int64 {
        return i - rank64View(labelBitmap, bmWords, ranks, rankBlocks, i)
    }

    private func selectIthV(i: Int64): Int64 {
        return select32R64View(labelBitmap, bmWords, selects, selectLen, i)
    }

    private func labelAt(idx: Int64): Int64 {
        if (idx < 0 || idx >= labelsLen) {
            return -1
        }
        unsafe {
            return Int64((labels + idx).read())
        }
    }

    public func Has(key: String): Bool {
        if (!validV || bmWords == 0 || nodeCount == 0) {
            return false
        }
        let keyLen = key.size
        if (keyLen == 0) {
            return false
        }
        var nonAscii = false
        var i0: Int64 = 0
        while (i0 < keyLen) {
            if (key[i0] >= 0x80) {
                nonAscii = true
                break
            }
            i0 += 1
        }
        var kbOpt: Option<Array<Byte>> = None
        if (nonAscii) {
            let lowered = utils.Reverse(key).toLower()
            kbOpt = Some(byteReverseBytes(lowered.toArray()))
        }
        let kb = kbOpt
        let useStr = !nonAscii

        var nodeId: Int64 = 0
        var bmIdx: Int64 = 0
        let stack = ArrayList<(Int64, Int64)>()
        var i: Int64 = 0
        while (i < keyLen) {
            var restart = true
            while (restart) {
                restart = false
                let c = if (useStr) {
                    revLowerAtStr(key, i)
                } else {
                    revLowerAt(kb.getOrThrow(), i)
                }
                while (true) {
                    if (getBitBm(bmIdx) != 0) {
                        var jumped = false
                        while (stack.size > 0) {
                            let cur = stack.get(stack.size - 1).getOrThrow()
                            stack.remove((stack.size - 1)..stack.size)
                            let nextNodeId = countZerosV(cur[0] + 1)
                            var j = cur[1]
                            while (j < keyLen) {
                                let cj = if (useStr) {
                                    revLowerAtStr(key, j)
                                } else {
                                    revLowerAt(kb.getOrThrow(), j)
                                }
                                if (cj == DOMAIN_STEP_BYTE) {
                                    break
                                }
                                j += 1
                            }
                            if (j == keyLen) {
                                if (getBitLeaves(nextNodeId) != 0) {
                                    return true
                                }
                                continue
                            }
                            var nextBmIdx = selectIthV(nextNodeId - 1) + 1
                            var dotFound = false
                            while (getBitBm(nextBmIdx) == 0) {
                                let lIdx = nextBmIdx - nextNodeId
                                let lbl = labelAt(lIdx)
                                if (lbl < 0) {
                                    break
                                }
                                if (UInt8(lbl) == DOMAIN_STEP_BYTE) {
                                    bmIdx = nextBmIdx
                                    nodeId = nextNodeId
                                    i = j
                                    dotFound = true
                                    break
                                }
                                nextBmIdx += 1
                            }
                            if (dotFound) {
                                jumped = true
                                break
                            }
                        }
                        if (jumped) {
                            restart = true
                            break
                        }
                        return false
                    }
                    let lIdx = bmIdx - nodeId
                    let lbl = labelAt(lIdx)
                    if (lbl < 0) {
                        return false
                    }
                    let lb = UInt8(lbl)
                    if (lb == COMPLEX_WILDCARD_BYTE) {
                        return true
                    } else if (lb == WILDCARD_BYTE) {
                        stack.add((bmIdx, i))
                    } else if (lb == c) {
                        break
                    }
                    bmIdx += 1
                }
                if (restart) {
                    continue
                }
                nodeId = bmIdx - nodeId + 1
                if (nodeId < 0 || nodeId >= nodeCount) {
                    return false
                }
                if (i == keyLen - 1) {
                    if (getBitLeaves(nodeId) != 0) {
                        return true
                    }
                    if (stack.size == 0) {
                        return false
                    }
                    bmIdx = selectIthV(nodeId)
                    restart = true
                    continue
                }
                bmIdx = selectIthV(nodeId - 1) + 1
            }
            i += 1
        }
        return getBitLeaves(nodeId) != 0
    }
}

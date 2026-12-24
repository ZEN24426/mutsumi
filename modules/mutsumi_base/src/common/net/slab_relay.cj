package mutsumi_base.common.net

import mutsumi_base.common.pool.{RawSlabSize, RelaySlabPool}

let SlabSplicePromoteBytes: Int64 = 8 * 1024

// 堆外中继快路径：整条方向只 Borrow 一块，循环里只有
//   recv(fd -> slab.ptr)  →  send(fd <- slab.ptr)
// 两个 syscall，零托管数组、零用户态拷贝、零 GC 对象、零锁争用（分片池）。
//
// 32KB 的块尺寸沿用 pool.RawSlabSize：实测（同机环回、NativeTcpConn 直读直写）
// 单向 4.47 GB/s，早已越过万兆线速，加大块只增加每连接的常驻内存
// （256 并发 x 2 向 x 32KB = 16MB；64KB 就是 32MB），故不扩容。
//
// 准入由 SlabChain 严格判定（见 slab_conn.cj）；不满足时调用方回退 Copy。
public func CopySlab(dst: SlabConn, src: SlabConn): (Int64, Option<Exception>) {
    if (RawSlabSize <= 0) {
        return (0, Some(Exception("net: bad relay slab size")))
    }
    // 两端都落到原生非阻塞 fd 时按单次读取块大小自适应：
    //   - 小包（回显/交互）走 slab 直读直写，省掉管道与两次 splice 的额外唤醒；
    //   - 任一次读到 >= SlabSplicePromoteBytes 的大块后切到 splice 零拷贝，
    //     已搬运字节照常记账，切换前先把壳层预读倒空保证字节序不丢。
    if (SpliceOn()) {
        match (dst.NativePeer()) {
            case Some(dn) =>
                match (src.NativePeer()) {
                    case Some(sn) =>
                        let slab = RelaySlabPool.Borrow()
                        var total: Int64 = 0
                        var allowSplice = true
                        try {
                            while (true) {
                                let (n, err) = src.ReadSlab(slab)
                                if (n > 0) {
                                    let werr = dst.WriteSlab(slab, n)
                                    if (werr.isSome()) {
                                        return (total, werr)
                                    }
                                    total += n
                                }
                                if (err.isSome()) {
                                    if (err.getOrThrow() is EOFException) {
                                        return (total, None)
                                    }
                                    return (total, err)
                                }
                                if (n <= 0) {
                                    return (total, None)
                                }
                                if (allowSplice && n >= SlabSplicePromoteBytes) {
                                    while (true) {
                                        let (pn, perr) = src.PendingSlab(slab)
                                        if (pn > 0) {
                                            let pwerr = dst.WriteSlab(slab, pn)
                                            if (pwerr.isSome()) {
                                                return (total, pwerr)
                                            }
                                            total += pn
                                            continue
                                        }
                                        if (perr.isSome()) {
                                            return (total, perr)
                                        }
                                        break
                                    }
                                    let (snBytes, serr, handled) = sn.SpliceInto(dn)
                                    if (handled) {
                                        if (snBytes > 0) {
                                            src.OnSpliced(snBytes, true)
                                            dst.OnSpliced(snBytes, false)
                                        }
                                        return (total + snBytes, serr)
                                    }
                                    allowSplice = false
                                }
                            }
                        } finally {
                            RelaySlabPool.Release(slab)
                        }
                    case None =>
                        let _ = 1
                }
            case None =>
                let _ = 1
        }
    }
    let slab = RelaySlabPool.Borrow()
    var total: Int64 = 0
    try {
        while (true) {
            let (n, err) = src.ReadSlab(slab)
            if (n > 0) {
                let werr = dst.WriteSlab(slab, n)
                if (werr.isSome()) {
                    return (total, werr)
                }
                total += n
            }
            if (err.isSome()) {
                // EOF 是正常结束，其余错误上抛（与 Copy 同口径）
                if (err.getOrThrow() is EOFException) {
                    return (total, None)
                }
                return (total, err)
            }
            if (n <= 0) {
                // 契约防御：无进展也无错误，按 EOF 处理（与 BufferedReader 同口径）
                return (total, None)
            }
        }
        return (total, None)
    } finally {
        RelaySlabPool.Release(slab)
    }
}

// 单方向搬运：两侧整链都堆外可直传就走快路径，否则走托管数组路径。
// 返回的字节数与错误语义两条路径一致（EOF == None）。
public func CopyDir(dst: Conn, src: Conn): (Int64, Option<Exception>) {
    match (SlabChain(dst)) {
        case Some(d) =>
            match (SlabChain(src)) {
                case Some(s) =>
                    return CopySlab(d, s)
                case None =>
                    return Copy(dst, src)
            }
        case None =>
            return Copy(dst, src)
    }
}

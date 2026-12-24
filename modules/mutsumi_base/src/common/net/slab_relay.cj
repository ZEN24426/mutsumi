package mutsumi_base.common.net

import mutsumi_base.common.pool.{RawSlabSize, RelaySlabPool}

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
    // 零拷贝优先：两端都落到原生非阻塞 fd 时才试 splice，任一前提不成立
    // （池满 / 内核不支持 / 被 MM_NO_SPLICE 关掉 / 一字节未动）就回退下面的 slab 循环。
    if (SpliceOn()) {
        match (dst.NativePeer()) {
            case Some(dn) =>
                match (src.NativePeer()) {
                    case Some(sn) =>
                        // 前提：裸 fd 只看得到未进壳层的字节。先把 src 各层已预读的字节按原序
                        // 写给 dst，再启用 splice，否则首批数据（握手后紧跟的请求）会被跳过。
                        var pre: Int64 = 0
                        let ps = RelaySlabPool.Borrow()
                        try {
                            while (true) {
                                let (pn, _) = src.PendingSlab(ps)
                                if (pn <= 0) {
                                    break
                                }
                                let werr = dst.WriteSlab(ps, pn)
                                if (werr.isSome()) {
                                    return (pre, werr)
                                }
                                pre += pn
                            }
                        } finally {
                            RelaySlabPool.Release(ps)
                        }
                        let (n, err, handled) = sn.SpliceInto(dn)
                        if (handled) {
                            if (n > 0) {
                                src.OnSpliced(n, true)
                                dst.OnSpliced(n, false)
                            }
                            return (pre + n, err)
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

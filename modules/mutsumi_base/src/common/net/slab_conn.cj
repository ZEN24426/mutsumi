package mutsumi_base.common.net

import mutsumi_base.common.pool.RawSlab

// SlabConn：能以堆外 RawSlab 为缓冲区直接收发的连接。
//
// 中继快路径的准入条件不是"最内层是原生 fd"，而是"从外到内每一层都懂堆外"：
// 中间任何一层若把字节存在自己的托管缓冲里而我们绕过它直读最内层，那部分
// 已预读的字节就永久丢了（表现为流错位）。所以 SlabChain 做的是**严格**整链
// 校验，而不是 FindUpstream 那种"往下找到第一个像的"。
//
// 目前合格的实现：
//   - NativeTcpConn：原生非阻塞 fd，recv/send 直接吃 slab.ptr；
//   - BufferedConn：先把内部已预读未消费的字节按原序倒进 slab，再转内层；
//   - statistic.TCPTracker：转发并记账（绕过它会让流量统计与 traffic 规则失效）。
// ss 的 AeadConn、trojan 的 TlsConn 不合格（加解密必须在托管/裸指针之间中转），
// 这两条链路自动回退到托管数组路径，该路径的拷贝已换成 8 字节宽拷贝。
public interface SlabConn {
    // 读入至多 slab.size 字节，返回实际字节数；EOF 以 Some(EOFException) 表达。
    func ReadSlab(slab: RawSlab): (Int64, Option<Exception>)
    // 整段写出，短写按错误返回。
    func WriteSlab(slab: RawSlab, length: Int64): Option<Exception>
    // 把本层"已预读但尚未交付"的托管字节倒进 slab，返回字节数。
    // splice 前的必要前提：裸 fd 只能看见还没进壳层的字节，先排壳层才不丢序。
    func PendingSlab(slab: RawSlab): (Int64, Option<Exception>)
    // 零拷贝搬运跳过了本层的 ReadSlab/WriteSlab，被跳过的字节数由这里补记：
    // asRead == true 表示本层是数据源（等价于被读了 n 字节），false 表示汇（被写了 n）。
    func OnSpliced(n: Int64, asRead: Bool): Unit
    // 这条链最末端是否就是一根原生非阻塞 TCP 连接；不是则返回 None。
    // splice 的准入判据：只有**两端都是** Some 才允许走零拷贝管道。
    func NativePeer(): Option<NativeTcpConn>
}

// 整链校验：value 及其每一层上游都必须是 SlabConn，否则返回 None。
// 返回 Some(value as SlabConn)，即调用方拿到的就是最外层，内部逐层转内层。
public func SlabChain(value: Any): Option<SlabConn> {
    var cur: Any = value
    var head: Option<SlabConn> = None
    var hops: Int64 = 0
    while (true) {
        match (cur as SlabConn) {
            case Some(s) =>
                if (head.isNone()) {
                    head = Some(s)
                }
            case None =>
                return None
        }
        match (cur as WithUpstream) {
            case Some(w) =>
                // 自指或畸形壳层防御：链深超过 32 层按不合格处理
                if (hops >= 32) {
                    return None
                }
                hops += 1
                cur = w.Upstream()
            case None =>
                return head
        }
    }
    // 不可达：上面的循环只有 return 出口（与 native_tcp 同写法）
    return head
}

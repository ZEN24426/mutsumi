package mutsumi_inbound.listener.tunnel

// 对齐 mihomo listener/tunnel/udp.go（LT UDP：本机端口→固定目标转发）。

import std.collection.ArrayList

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_base.common.pool
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

public class PacketConn <: constant.Listener {
    private let conn: net.PacketConn
    private let addr: String
    private let target: socks5.Addr
    // 注：Cangjie 的 private 为文件级，跨文件访问用包内可见（internal）。
    var closed: Bool = false

    init(conn: net.PacketConn, addr: String, target: socks5.Addr) {
        this.conn = conn
        this.addr = addr
        this.target = target
    }

    // RawAddress implements C.Listener
    public func RawAddress(): String {
        return this.addr
    }

    // Address implements C.Listener
    public func Address(): String {
        return this.conn.LocalAddr().toString()
    }

    // Close implements C.Listener
    public func Close(): Unit {
        this.closed = true
        this.conn.Close()
    }

    func handleUDP(pc: net.PacketConn, tunnel: constant.Tunnel, buf: Array<Byte>,
        addr: net.Addr, additions: Array<inbound.Addition>): Unit {
        let cPacket = PacketImpl(pc, addr, buf)
        let (p, metadata) = inbound.NewPacket(this.target, cPacket, constant.Type.TUNNEL, additions)
        tunnel.HandleUDPPacket(p, metadata)
    }
}

public func NewUDP(addr: String, target: String, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<PacketConn>, Option<Exception>) {
    return NewUDPWithProxy(addr, target, "", lc, tunnel, additions)
}

public func NewUDPWithProxy(addr: String, target: String, proxy: String, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<PacketConn>, Option<Exception>) {
    let targetAddr = socks5.ParseAddr(target)
    if (targetAddr.isNone()) {
        return (None, Some(Exception("invalid target address ${target}")))
    }

    let l = try {
        lc.ListenPacket(context.Background(), "udp", addr)
    } catch (e: Exception) {
        return (None, Some(e))
    }

    var adds = ArrayList<inbound.Addition>(additions)
    if (proxy != "") {
        // ArrayList 无 insert(index, v)，手动前插
        let tmp = ArrayList<inbound.Addition>()
        tmp.add(inbound.WithSpecialProxy(proxy))
        for (a in adds) {
            tmp.add(a)
        }
        adds = tmp
    }
    // 闭包不能捕获可变局部变量，先固化为不可变。
    let finalAdds = adds.toArray()

    let sl = PacketConn(l, addr, targetAddr.getOrThrow())

    spawn {
        while (true) {
            let buf = pool.Get(pool.UDPBufferSize)
            let (n, remoteAddr, err) = try {
                l.ReadFrom(buf, 0, buf.size)
            } catch (e: Exception) {
                let _ = pool.Put(buf)
                if (sl.closed) {
                    break
                }
                continue
            }
            if (err.isSome()) {
                let _ = pool.Put(buf)
                if (sl.closed) {
                    break
                }
                continue
            }
            sl.handleUDP(l, tunnel, buf[0..n], remoteAddr, finalAdds)
        }
    }

    return (Some(sl), None)
}

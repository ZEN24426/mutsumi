package mutsumi_inbound.listener.tunnel

// 对齐 mihomo listener/tunnel/tcp.go（LT：本机端口→固定目标转发）。

import std.collection.ArrayList

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

public class Listener <: constant.Listener {
    private let listener: net.Listener
    private let addr: String
    private let target: socks5.Addr
    // 注：Cangjie 的 private 为文件级，跨文件访问用包内可见（internal）。
    var closed: Bool = false

    init(listener: net.Listener, addr: String, target: socks5.Addr) {
        this.listener = listener
        this.addr = addr
        this.target = target
    }

    // RawAddress implements C.Listener
    public func RawAddress(): String {
        return this.addr
    }

    // Address implements C.Listener
    public func Address(): String {
        return this.listener.Addr().toString()
    }

    // Close implements C.Listener
    public func Close(): Unit {
        this.closed = true
        this.listener.Close()
    }

    func handleTCP(conn: net.Conn, tunnel: constant.Tunnel, additions: Array<inbound.Addition>): Unit {
        let (c, metadata) = inbound.NewSocket(this.target, conn, constant.Type.TUNNEL, additions)
        tunnel.HandleTCPConn(c, metadata)
    }
}

public func New(addr: String, target: String, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    return NewWithProxy(addr, target, "", lc, tunnel, additions)
}

public func NewWithProxy(addr: String, target: String, proxy: String, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    let targetAddr = socks5.ParseAddr(target)
    if (targetAddr.isNone()) {
        return (None, Some(Exception("invalid target address ${target}")))
    }

    let l = try {
        lc.Listen(context.Background(), "tcp", addr)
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

    let rl = Listener(l, addr, targetAddr.getOrThrow())

    spawn {
        while (true) {
            let c = try {
                l.Accept()
            } catch (e: Exception) {
                if (rl.closed) {
                    break
                }
                continue
            }
            spawn {
                rl.handleTCP(c, tunnel, finalAdds)
            }
        }
    }

    return (Some(rl), None)
}

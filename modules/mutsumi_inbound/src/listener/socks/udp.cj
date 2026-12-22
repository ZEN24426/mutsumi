package mutsumi_inbound.listener.socks

// 对齐 mihomo listener/socks/udp.go（SOCKS5 UDP 入站）。
// 差异：sockopt.UDPReuseaddr（SO_REUSEADDR 复用）依赖 [-]，std.net 无对应项。

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_proto.transport.socks5

public class UDPListener <: constant.Listener {
    private let packetConn: net.PacketConn
    private let addr: String
    var closed: Bool = false

    init(packetConn: net.PacketConn, addr: String) {
        this.packetConn = packetConn
        this.addr = addr
    }

    // RawAddress implements C.Listener
    public func RawAddress(): String {
        return this.addr
    }

    // Address implements C.Listener
    public func Address(): String {
        return this.packetConn.LocalAddr().toString()
    }

    // Close implements C.Listener
    public func Close(): Unit {
        this.closed = true
        this.packetConn.Close()
    }
}

public func NewUDP(addr: String, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Option<UDPListener>, Option<Exception>) {
    return NewUDPWithConfig(defaultConfig(addr), inbound.NewListenConfig(), tunnel, additions)
}

public func NewUDPWithConfig(config: LC.AuthServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<UDPListener>, Option<Exception>) {
    var adds = additions
    if (adds.size == 0) {
        adds = [inbound.WithInName("DEFAULT-SOCKS"), inbound.WithSpecialRules("")]
    }
    // 闭包不能捕获可变局部变量，先固化为不可变。
    let finalAdds = adds
    let l = try {
        lc.ListenPacket(context.Background(), "udp", config.Listen)
    } catch (e: Exception) {
        return (None, Some(e))
    }

    let sl = UDPListener(l, config.Listen)
    let conn = net.NewEnhancePacketConn(l)

    spawn {
        while (true) {
            let res = conn.WaitReadFrom()
            if (res.Err.isSome()) {
                res.Put()
                if (sl.closed) {
                    break
                }
                continue
            }
            handleSocksUDP(l, tunnel, res.Data, res.Put, res.Addr, finalAdds)
        }
    }

    return (Some(sl), None)
}

func handleSocksUDP(pc: net.PacketConn, tunnel: constant.Tunnel, buf: Array<Byte>,
    put: () -> Unit, addr: net.Addr, additions: Array<inbound.Addition>): Unit {
    let (targetOpt, payload, err) = socks5.DecodeUDPPacket(buf)
    if (err.isSome() || targetOpt.isNone()) {
        // Unresolved UDP packet, return buffer to the pool
        put()
        return
    }
    let packet = socksPacket(pc: pc, rAddr: addr, payload: payload, put: put)
    let (p, metadata) = inbound.NewPacket(targetOpt.getOrThrow(), packet, constant.Type.SOCKS5, additions)
    tunnel.HandleUDPPacket(p, metadata)
}

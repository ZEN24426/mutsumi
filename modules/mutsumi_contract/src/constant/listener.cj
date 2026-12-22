package mutsumi_contract.constant

import mutsumi_base.common.context
import mutsumi_base.common.net

public interface Listener {
    func RawAddress(): String
    func Address(): String
    func Close(): Unit
}

public interface MultiAddrListener {
    func Close(): Unit
    func Config(): String
    func AddrList(): Array<net.Addr>
}

public interface InboundListener {
    func Name(): String
    func Listen(tunnel: Tunnel): Unit
    func Close(): Unit
    func Address(): String
    func RawAddress(): String
    func Config(): InboundConfig
}

public interface InboundConfig {
    func Name(): String
    func Equal(config: InboundConfig): Bool
}

public interface InboundListenConfig {
    func Listen(ctx: context.Context, network: String, address: String): net.Listener
    func ListenPacket(ctx: context.Context, network: String, address: String): net.PacketConn
}

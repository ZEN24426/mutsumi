package mutsumi_contract.context

import mutsumi_base.common.net
import mutsumi_base.common.utils
import mutsumi_contract.constant

public class PacketConnContext <: constant.PacketConnContext {
    private let id: utils.UUID
    private let metadata: constant.Metadata
    private var packetConn: Option<net.PacketConn>

    public init(metadata: constant.Metadata) {
        this.id = utils.NewUUIDV4()
        this.metadata = metadata
        this.packetConn = None
    }

    public func ID(): utils.UUID {
        return id
    }

    public func Metadata(): constant.Metadata {
        return metadata
    }

    public func PacketConn(): net.PacketConn {
        match (packetConn) {
            case Some(pconn) =>
                return pconn
            case None =>
                throw IllegalStateException("packetConn not injected")
        }
    }

    public func InjectPacketConn(pconn: constant.PacketConn): Unit {
        packetConn = Some(pconn)
    }
}

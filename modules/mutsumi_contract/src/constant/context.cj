package mutsumi_contract.constant

import mutsumi_base.common.net
import mutsumi_base.common.utils

public interface PlainContext {
    func ID(): utils.UUID
}

public interface ConnContext <: PlainContext {
    func Metadata(): MetadataT
    func Conn(): net.BufferedConn
}

public interface PacketConnContext <: PlainContext {
    func Metadata(): MetadataT
    func PacketConn(): net.PacketConn
}

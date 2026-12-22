package mutsumi_contract.context

import mutsumi_base.common.net
import mutsumi_base.common.utils
import mutsumi_contract.constant

public class ConnContext <: constant.ConnContext {
    private let id: utils.UUID
    private let metadata: constant.Metadata
    private let conn: net.BufferedConn

    public init(conn: net.Conn, metadata: constant.Metadata) {
        this.id = utils.NewUUIDV4()
        this.metadata = metadata
        this.conn = net.NewBufferedConn(conn)
    }

    public func ID(): utils.UUID {
        return id
    }

    public func Metadata(): constant.Metadata {
        return metadata
    }

    public func Conn(): net.BufferedConn {
        return conn
    }
}

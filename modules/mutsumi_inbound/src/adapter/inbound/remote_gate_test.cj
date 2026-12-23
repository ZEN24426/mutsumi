package mutsumi_inbound.adapter.inbound

import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.net

class GateTestAddr <: net.Addr {
    public func Network(): String {
        return "tcp"
    }

    public func toString(): String {
        return "127.0.0.1:1"
    }
}

class ClosedPeerConn <: net.Conn {
    public func Read(_: Array<Byte>, _: Int64, _: Int64): (Int64, Option<Exception>) {
        return (0, Some(Exception("eof")))
    }

    public func Write(_: Array<Byte>, _: Int64, _: Int64): (Int64, Option<Exception>) {
        return (0, Some(Exception("eof")))
    }

    public func Close(): Unit {
    }

    public func LocalAddr(): net.Addr {
        return GateTestAddr()
    }

    public func RemoteAddr(): net.Addr {
        throw IllegalArgumentException("Transport endpoint is not connected")
    }

    public func SetDeadline(_: Int64): Unit {
    }

    public func SetReadDeadline(_: Int64): Unit {
    }

    public func SetWriteDeadline(_: Int64): Unit {
    }
}

@Test
class RemoteGateTests {
    @TestCase
    func resetPeerRemoteAddrFailureDeniesConnection() {
        let (allowed, skipAuth) = CheckRemoteAuth(ClosedPeerConn())
        @Assert(!allowed)
        @Assert(!skipAuth)
    }
}

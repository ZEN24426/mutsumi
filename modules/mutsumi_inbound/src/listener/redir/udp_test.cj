package mutsumi_inbound.listener.redir

import std.unittest.*
import std.unittest.testmacro.{Test, TestCase, Assert}

import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.pool.LargeSlabSize

@Test
class TproxyUdpPacketTests {
    @TestCase
    func writeBackRejectsOversizedPayloadWithoutReply() {
        let calls = Array<Int64>(1, repeat: 0)
        let src = net.UDPAddr(netip.MustParseAddr("127.0.0.1"), UInt16(1234))
        let pkt = TproxyUdpPacket(Array<Byte>(0, repeat: 0), { _: Array<Byte> =>
            calls[0] = calls[0] + 1
        }, src)

        let big = Array<Byte>(LargeSlabSize + 1, repeat: 0)
        let (bn, berr) = pkt.WriteBack(big, src)
        @Assert(bn == 0 && berr.isSome())
        @Assert(calls[0] == 0)

        let (zn, zerr) = pkt.WriteBack(Array<Byte>(0, repeat: 0), src)
        @Assert(zn == 0 && zerr.isNone())
        @Assert(calls[0] == 0)

        let small = Array<Byte>(4, repeat: 1)
        let (sn, serr) = pkt.WriteBack(small, src)
        @Assert(sn == 4 && serr.isNone())
        @Assert(calls[0] == 1)
    }
}

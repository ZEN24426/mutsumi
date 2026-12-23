package mutsumi_inbound.listener

import std.unittest.*
import std.unittest.testmacro.*
import mutsumi_inbound.listener.config as LC

@Test
class TunGateTests {
    @TestCase
    func autoRouteGateBlocksExternalCommands() {
        let box = Array<Int64>(1, repeat: 0)
        let wasAllowed = IsTunAutoSetupAllowed()
        SetTunAutoSetup(false)
        @Assert(!IsTunAutoSetupAllowed())
        SetTunCmdRunner({ _: String =>
            box[0] += 1
            Int32(0)
        })
        let conf = LC.Tun()
        conf.AutoRoute = true
        applyAutoRoute(conf, "tun0", None)
        @Assert(box[0] == 0)
        SetTunAutoSetup(true)
        @Assert(IsTunAutoSetupAllowed())
        ResetTunCmdRunner()
        SetTunAutoSetup(wasAllowed)
    }
}

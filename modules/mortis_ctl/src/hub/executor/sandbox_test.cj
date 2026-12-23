package mortis_ctl.hub.executor

import std.unittest.*
import std.unittest.testmacro.*

@Test
class SandboxGateTests {
    @TestCase
    func netfilterGateRejectsWithoutRunningCommands() {
        let box = Array<Int64>(1, repeat: 0)
        let wasAllowed = IsNetfilterAllowed()
        SetNetCmdRunner({ _: Array<String> =>
            box[0] += 1
            (true, "ok")
        })
        SetNetfilterAllowed(false)
        @Assert(!IsNetfilterAllowed())
        let res = setTProxyIPTables("lo", Array<String>(), 7895, false, 0)
        @Assert(res.isSome())
        @Assert(box[0] == 0)

        iptInterfaceName = "tun0"
        iptTProxyPort = 7895
        iptDnsRedirect = true
        iptDnsPort = 53
        cleanupTProxyIPTables()
        @Assert(box[0] == 0)
        @Assert(iptInterfaceName == "" && iptTProxyPort == 0 && !iptDnsRedirect && iptDnsPort == 0)

        SetNetfilterAllowed(true)
        @Assert(IsNetfilterAllowed())
        SetNetfilterAllowed(wasAllowed)
        ResetNetCmdRunner()
    }

    @TestCase
    func nonFatalIptablesFailureDoesNotExit() {
        SetIptablesFatal(false)
        iptablesFailed("sandbox test failure")
        let last = LastIptablesFailure()
        @Assert(last.isSome())
        @Assert(last.getOrThrow().contains("sandbox test failure"))
    }
}

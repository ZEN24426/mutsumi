package mortis_ctl.hub.entry

import std.unittest.*
import std.unittest.testmacro.*

func embedTestIsState(got: EmbedState, want: String): Bool {
    match (got) {
        case Idle => want == "idle"
        case Starting => want == "starting"
        case Running => want == "running"
        case Failed => want == "failed"
        case Stopping => want == "stopping"
        case Stopped => want == "stopped"
    }
}

@Test
class EmbedControllerTests {
    @TestCase
    func lifecycleStateMachineAndIdempotentStop() {
        let c = EmbedController()
        @Assert(embedTestIsState(c.State(), "idle"))
        @Assert(!c.Busy())
        @Assert(c.LastError().isNone())

        let valid = "mode: direct\nlog-level: silent\n".toArray()
        let bad = "{{{".toArray()
        @Assert(c.Reload(valid).isSome())

        @Assert(c.Start(configBytes: bad).isNone())
        @Assert(c.WaitReady(3000))
        @Assert(embedTestIsState(c.State(), "failed"))
        @Assert(c.LastError().isSome())
        @Assert(c.Stop().isNone())
        @Assert(embedTestIsState(c.State(), "stopped"))
        @Assert(c.Stop().isNone())

        @Assert(c.Start(configBytes: valid).isNone())
        @Assert(c.WaitReady(3000))
        @Assert(embedTestIsState(c.State(), "running"))
        @Assert(c.Start(configBytes: valid).isSome())
        @Assert(c.Reload(bad).isNone())
        @Assert(c.WaitReady(3000))
        @Assert(embedTestIsState(c.State(), "running"))
        @Assert(c.LastError().isSome())
        @Assert(c.Stop().isNone())
        @Assert(embedTestIsState(c.State(), "stopped"))
        @Assert(c.Stop().isNone())

        @Assert(c.Start(configBytes: valid).isNone())
        @Assert(c.WaitReady(3000))
        @Assert(embedTestIsState(c.State(), "running"))
        @Assert(c.Stop().isNone())
        @Assert(embedTestIsState(c.State(), "stopped"))

        var threw = false
        try {
            let _ = EmbedController()
        } catch (_) {
            threw = true
        }
        @Assert(threw)
    }
}

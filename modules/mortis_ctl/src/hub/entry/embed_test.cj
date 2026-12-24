package mortis_ctl.hub.entry

import std.collection.HashMap
import std.fs
import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.mmap.{CurrentPid, MRuleRegistry, NextTmpNonce}
import mutsumi_core.component.resource.FileVehicle
import mutsumi_core.rules.provider.RuleSetProvider
import mutsumi_core.tunnel
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P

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

func embedUnusedParse(_: String, _: String, _: String, _: Array<String>,
    _: HashMap<String, Array<constant.Rule>>): constant.Rule {
    throw IllegalStateException("unused parse fallback")
}

func embedTestCountFds(): Int64 {
    var n: Int64 = 0
    for (fi in fs.Directory.readFrom("/proc/self/fd")) {
        if (fi.name != "." && fi.name != "..") {
            n += 1
        }
    }
    return n
}

func embedTestMapsHas(path: String): Bool {
    let b = fs.File.readFrom("/proc/self/maps")
    return String.fromUtf8(b).contains(path)
}

class EmbedProviderFixture {
    let provider: RuleSetProvider
    let cachePath: String

    init(name: String, rule: String) {
        let dir = "/tmp/embed_mrule_${CurrentPid()}_${NextTmpNonce()}_${name}"
        fs.Directory.create(dir, recursive: true)
        constant.Path.SetRuleCacheDir("${dir}/cache")
        let src = "${dir}/rules.txt"
        fs.File.writeTo(src, (rule + "\n").toArray())
        let v = FileVehicle(src)
        this.provider = RuleSetProvider(name, P.RuleBehavior.Domain, P.RuleFormat.TextRule,
            Duration.second * 0, v, Array<String>(), embedUnusedParse)
        this.provider.Initial()
        let identity = "${name}|${P.RuleBehavior.Domain.toString()}|${P.RuleFormat.TextRule.toString()}|${v.Url()}"
        this.cachePath = constant.Path.RuleCachePath(identity)
    }
}

func embedRegisterProvider(p: P.RuleProvider): Unit {
    let m = HashMap<String, P.RuleProvider>()
    m.add(p.Name(), p)
    tunnel.UpdateRules(Array<constant.Rule>(), HashMap<String, Array<constant.Rule>>(), m)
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
        let fxKeep = EmbedProviderFixture("embed-keep-1", "keep.example")
        @Assert(fxKeep.provider.Count() == 1)
        @Assert(MRuleRegistry.Live() == 1)
        embedRegisterProvider(fxKeep.provider)
        @Assert(c.Stop(releaseRules: false).isNone())
        @Assert(embedTestIsState(c.State(), "stopped"))
        @Assert(MRuleRegistry.Live() == 1)
        @Assert(embedTestMapsHas(fxKeep.cachePath))
        @Assert(c.Stop().isNone())
        @Assert(MRuleRegistry.Live() == 0)
        @Assert(!embedTestMapsHas(fxKeep.cachePath))

        @Assert(c.Start(configBytes: valid).isNone())
        @Assert(c.WaitReady(3000))
        @Assert(embedTestIsState(c.State(), "running"))
        let fdBefore = embedTestCountFds()
        let fxRelease = EmbedProviderFixture("embed-rel-1", "release.example")
        @Assert(fxRelease.provider.Count() == 1)
        @Assert(MRuleRegistry.Live() == 1)
        @Assert(MRuleRegistry.LiveFds().size == 1)
        embedRegisterProvider(fxRelease.provider)
        @Assert(c.Stop().isNone())
        @Assert(embedTestIsState(c.State(), "stopped"))
        @Assert(MRuleRegistry.Live() == 0)
        @Assert(MRuleRegistry.LiveFds().size == 0)
        @Assert(!embedTestMapsHas(fxRelease.cachePath))
        @Assert(embedTestCountFds() <= fdBefore)
        @Assert(c.Stop().isNone())

        // M-1：Reload 与 Stop 并发必须被串行化：Stop 等 Reload 落定后收尾，
        // Reload 要么完成要么被明确拒绝，最终状态 stopped 且规则映射归零。
        for (_ in 0..3) {
            @Assert(c.Start(configBytes: valid).isNone())
            @Assert(c.WaitReady(3000))
            @Assert(embedTestIsState(c.State(), "running"))
            let rf = spawn { c.Reload(valid) }
            let sf = spawn { c.Stop() }
            let rerr = rf.get()
            let serr = sf.get()
            @Assert(serr.isNone())
            @Assert(embedTestIsState(c.State(), "stopped"))
            @Assert(MRuleRegistry.Live() == 0)
            if (let Some(e) <- rerr) {
                let msg = e.message
                @Assert(msg.contains("Stop is in progress") || msg.contains("another operation") ||
                    msg.contains("requires state Running"))
            }
        }

        // M-1：并发双 Stop 幂等且不重复释放/崩溃。
        @Assert(c.Start(configBytes: valid).isNone())
        @Assert(c.WaitReady(3000))
        let s1 = spawn { c.Stop() }
        let s2 = spawn { c.Stop() }
        @Assert(s1.get().isNone())
        @Assert(s2.get().isNone())
        @Assert(embedTestIsState(c.State(), "stopped"))
        @Assert(MRuleRegistry.Live() == 0)
        @Assert(MRuleRegistry.LiveFds().size == 0)

        var threw = false
        try {
            let _ = EmbedController()
        } catch (_) {
            threw = true
        }
        @Assert(threw)
    }
}

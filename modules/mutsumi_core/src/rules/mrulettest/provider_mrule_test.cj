package mutsumi_core.rules.mrulettest

import std.collection.{ArrayList, HashMap}
import std.fs
import std.sync.AtomicInt64
import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.io
import mutsumi_base.common.mmap.*
import mutsumi_base.common.netip
import mutsumi_core.component.cidr.IpCidrSet
import mutsumi_core.component.resource.FileVehicle
import mutsumi_core.rules.mrule.{CompileRuleImage, MRuleImage, RegionBacked}
import mutsumi_core.rules.provider.{DomainImageStrategy, IPCidrImageStrategy, IPCidrStrategy, RuleSetProvider, RuleStrategy}
import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P

class BytesWriter <: io.Writer {
    let buf = ArrayList<Byte>()

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        var i: Int64 = 0
        while (i < length) {
            buf.add(buffer[offset + i])
            i += 1
        }
        return (length, None)
    }

    func Bytes(): Array<Byte> {
        return buf.toArray()
    }
}

class BytesReader <: io.Reader {
    let data: Array<Byte>
    var pos: Int64 = 0

    init(data: Array<Byte>) {
        this.data = data
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (pos >= data.size) {
            return (0, Some(io.EOFException()))
        }
        var n = data.size - pos
        if (n > length) {
            n = length
        }
        var i: Int64 = 0
        while (i < n) {
            buffer[offset + i] = data[pos + i]
            i += 1
        }
        pos += n
        return (n, None)
    }
}

func provTempDir(tag: String): String {
    let dir = "/tmp/mrule_prov_${CurrentPid()}_${NextTmpNonce()}_${tag}"
    fs.Directory.create(dir, recursive: true)
    return dir
}

func provWrite(path: String, text: String): Array<Byte> {
    let b = text.toArray()
    fs.File.writeTo(path, b)
    return b
}

func provCompile(path: String, behavior: P.RuleBehavior, text: String): String {
    let src = path + ".src"
    let final = path + ".mrule"
    let tmp = path + ".tmp"
    let b = provWrite(src, text)
    let ok = CompileRuleImage(src, behavior, b.size, UInt64(5), 6, tmp, final)
    @Assert(ok)
    return final
}

func provMetaHost(h: String): constant.Metadata {
    let md = constant.Metadata()
    md.Host = h
    return md
}

func provMetaIp(ip: String): constant.Metadata {
    let md = constant.Metadata()
    md.DstIP = netip.MustParseAddr(ip)
    return md
}

func unusedParse(_: String, _: String, _: String, _: Array<String>,
    _: HashMap<String, Array<constant.Rule>>): constant.Rule {
    throw IllegalStateException("unused parse fallback")
}

@Test
class ProviderMRuleTests {
    @TestCase
    func imageStrategiesMatchAndDispatch() {
        let dir = provTempDir("strat")
        let dPath = provCompile("${dir}/dom", P.RuleBehavior.Domain, "img.example\n*.img.example\n")
        let img = MRuleImage.OpenValidated(dPath, Some(P.RuleBehavior.Domain), Some(UInt64(5)), Some(6)).getOrThrow()
        let ds: RuleStrategy = DomainImageStrategy(img)
        let noop = constant.RuleMatchHelper(None, None, None)
        @Assert(ds.Count() == 2)
        @Assert(ds.Match(provMetaHost("img.example"), noop))
        @Assert(ds.Match(provMetaHost("IMG.EXAMPLE"), noop))
        @Assert(ds.Match(provMetaHost("a.img.example"), noop))
        @Assert(!ds.Match(provMetaHost("other.example"), noop))
        let rb = ds as RegionBacked
        @Assert(rb.isSome())
        @Assert(rb.getOrThrow().ImageRegion().isSome())
        img.Release()
        @Assert(MRuleRegistry.Live() == 0)

        let iPath = provCompile("${dir}/ip", P.RuleBehavior.IPCIDR, "10.0.0.0/8\n2001:db8::/32\n")
        let ipImg = MRuleImage.OpenValidated(iPath, Some(P.RuleBehavior.IPCIDR), Some(UInt64(5)), Some(6)).getOrThrow()
        let ips: RuleStrategy = IPCidrImageStrategy(ipImg)
        let resolved = AtomicInt64(0)
        let helperResolve = constant.RuleMatchHelper(Some({ =>
            resolved.store(1)
        }), None, None)
        @Assert(ips.Count() == 2)
        @Assert(ips.Match(provMetaIp("10.1.2.3"), helperResolve))
        @Assert(resolved.load() == 1)
        @Assert(!ips.Match(provMetaIp("11.1.2.3"), noop))
        @Assert(ips.Match(provMetaIp("2001:db8::1"), noop))
        ipImg.Release()
        @Assert(MRuleRegistry.Live() == 0)
    }

    @TestCase
    func fromMrsMergesIpCidrForBinarySearch() {
        let cs = IpCidrSet()
        @Assert(cs.AddIpCidrForString("10.0.0.0/8").isNone())
        @Assert(cs.AddIpCidrForString("10.1.0.0/16").isNone())
        @Assert(cs.AddIpCidrForString("2001:db8::/32").isNone())
        @Assert(cs.Ranges().size == 3)
        let w = BytesWriter()
        @Assert(cs.WriteBin(w).isNone())
        let unmergedBytes = w.Bytes()

        let strat = IPCidrStrategy()
        let r = BytesReader(unmergedBytes)
        strat.FromMrs(r, 3)
        @Assert(strat.Count() == 3)
        let dumped = ArrayList<String>()
        strat.DumpMrs({ s: String =>
            dumped.add(s)
            true
        })
        @Assert(dumped.size == 2)
        var hasTen = false
        var hasV6 = false
        for (d in dumped) {
            if (d == "10.0.0.0/8") {
                hasTen = true
            }
            if (d == "2001:db8::/32") {
                hasV6 = true
            }
        }
        @Assert(hasTen && hasV6)
        let noop = constant.RuleMatchHelper(None, None, None)
        @Assert(strat.Match(provMetaIp("10.200.1.1"), noop))
        @Assert(!strat.Match(provMetaIp("11.0.0.1"), noop))
        @Assert(strat.Match(provMetaIp("2001:db8:ffff::1"), noop))

        let cs2 = IpCidrSet()
        @Assert(cs2.AddIpCidrForString("10.0.0.0/8").isNone())
        @Assert(cs2.Merge().isNone())
        @Assert(cs2.IsContainForString("10.2.3.4"))
        @Assert(cs2.AddIpCidrForString("192.168.0.0/16").isNone())
        @Assert(cs2.IsContainForString("10.2.3.4"))
        @Assert(cs2.IsContainForString("192.168.1.1"))
        @Assert(cs2.Merge().isNone())
        @Assert(cs2.Ranges().size == 2)
    }

    @TestCase
    func providerHotReloadZeroLeak() {
        let dir = provTempDir("hot")
        constant.Path.SetRuleCacheDir("${dir}/cache")
        let src = "${dir}/set.txt"
        provWrite(src, "hot.example\nhot2.example\n")
        let v = FileVehicle(src)
        let p = RuleSetProvider("prov-hot-1", P.RuleBehavior.Domain, P.RuleFormat.TextRule,
            Duration.second * 0, v, Array<String>(), unusedParse)
        p.Initial()
        @Assert(p.Count() == 2)
        let md1 = provMetaHost("hot.example")
        let md2 = provMetaHost("hot2.example")
        let noop = constant.RuleMatchHelper(None, None, None)
        @Assert(p.Match(md1, noop) && p.Match(md2, noop))
        @Assert(MRuleRegistry.Live() == 1)

        let stop = AtomicInt64(0)
        let done = AtomicInt64(0)
        let bad = AtomicInt64(0)
        let iters = AtomicInt64(0)
        var rIdx: Int64 = 0
        while (rIdx < 4) {
            spawn {
                while (stop.load() == 0) {
                    if (!p.Match(md1, noop) || !p.Match(md2, noop) || p.Count() != 2) {
                        bad.fetchAdd(1)
                    }
                    iters.fetchAdd(1)
                }
                done.fetchAdd(1)
            }
            rIdx += 1
        }
        var round: Int64 = 0
        while (round < 50) {
            if (round % 2 == 0) {
                provWrite(src, "hot.example\nhot2.example\n# round change\n")
            } else {
                provWrite(src, "hot.example\nhot2.example\n// round change\n")
            }
            p.Update()
            @Assert(p.Count() == 2)
            @Assert(MRuleRegistry.Live() >= 1)
            sleep(Duration.millisecond)
            round += 1
        }
        stop.store(1)
        var waited: Int64 = 0
        while (done.load() < 4 && waited < 5000) {
            sleep(Duration.millisecond * 2)
            waited += 2
        }
        @Assert(done.load() == 4)
        @Assert(bad.load() == 0)
        @Assert(iters.load() > 0)
        @Assert(MRuleRegistry.Live() == 1)
        p.Close()
        @Assert(MRuleRegistry.Live() == 0)
        @Assert(MRuleRegistry.LiveFds().size == 0)
        @Assert(!p.Match(md1, noop))
        @Assert(p.Count() == 0)
        p.Close()
        @Assert(MRuleRegistry.Live() == 0)
        constant.Path.SetRuleCacheDir("")
    }
    @TestCase
    func cacheUnavailableFallsBackToManagedRules() {
        let dir = provTempDir("fallback")
        constant.Path.SetRuleCacheDir("/proc/definitely-not-writable-mrule")
        let src = "${dir}/set.txt"
        provWrite(src, "fallback.example\n*.fallback.example\n")
        let v = FileVehicle(src)
        let p = RuleSetProvider("prov-fallback-1", P.RuleBehavior.Domain, P.RuleFormat.TextRule,
            Duration.second * 0, v, Array<String>(), unusedParse)
        p.Initial()
        @Assert(p.Count() == 2)
        @Assert(MRuleRegistry.Live() == 0)
        let md1 = provMetaHost("fallback.example")
        let md2 = provMetaHost("a.fallback.example")
        let noop = constant.RuleMatchHelper(None, None, None)
        @Assert(p.Match(md1, noop) && p.Match(md2, noop))
        p.Close()
        @Assert(MRuleRegistry.Live() == 0)
        constant.Path.SetRuleCacheDir("")
    }
}

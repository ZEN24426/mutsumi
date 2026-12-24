package mutsumi_core.rules.mrule

import std.fs
import std.collection.ArrayList
import std.unittest.*
import std.unittest.testmacro.{Test, TestCase, Assert}

import mutsumi_base.common.mmap.*
import mutsumi_base.common.netip
import mutsumi_core.component.cidr.IpCidrSet
import mutsumi_core.component.resource.FileVehicle
import mutsumi_core.component.trie.{DomainSet, DomainSetBuilder}

import mutsumi_contract.constant
import mutsumi_contract.constant.provider as P

@C
foreign func symlink(target: CString, linkpath: CString): Int32

@C
foreign func free(p: CString): Unit

func testPutU32(a: Array<Byte>, off: Int64, v: UInt32): Unit {
    var i: Int64 = 0
    let x = Int64(v)
    while (i < 4) {
        a[off + i] = UInt8((x >> (i * 8)) & 0xff)
        i += 1
    }
}

func testSealHeader(a: Array<Byte>): Unit {
    var z: Int64 = 40
    while (z < 44) {
        a[z] = 0
        z += 1
    }
    let hc = Crc32cBytes(a, 0, 44)
    testPutU32(a, 44, hc)
    z = 40
    while (z < 44) {
        a[z] = 0
        z += 1
    }
    let fc = Crc32cBytes(a, 0, a.size)
    testPutU32(a, 40, fc)
}

func testFlip(a: Array<Byte>, off: Int64): Unit {
    a[off] = UInt8((Int64(a[off]) ^ 1) & 0xff)
}

func testTempDir(tag: String): String {
    let dir = "/tmp/mrule_test_${CurrentPid()}_${NextTmpNonce()}_${tag}"
    fs.Directory.create(dir, recursive: true)
    return dir
}

func testWriteText(path: String, text: String): Array<Byte> {
    let b = text.toArray()
    fs.File.writeTo(path, b)
    return b
}

func testJoinLines(lines: Array<String>): String {
    var s = ""
    for (l in lines) {
        s = s + l + "\n"
    }
    return s
}

func testCountFds(): Int64 {
    var n: Int64 = 0
    for (fi in fs.Directory.readFrom("/proc/self/fd")) {
        if (fi.name != "." && fi.name != "..") {
            n += 1
        }
    }
    return n
}

func testMapsHas(path: String): Bool {
    let b = fs.File.readFrom("/proc/self/maps")
    return String.fromUtf8(b).contains(path)
}

func testCompileDomain(dir: String, name: String, lines: Array<String>): (String, Int64) {
    let srcPath = "${dir}/${name}.txt"
    let buf = testWriteText(srcPath, testJoinLines(lines))
    let finalPath = "${dir}/${name}.mrule"
    let tmpPath = "${dir}/${name}.tmp"
    let ok = CompileRuleImage(srcPath, P.RuleBehavior.Domain, buf.size, UInt64(42), 99, tmpPath, finalPath)
    @Assert(ok)
    return (finalPath, buf.size)
}

func testCompileIp(dir: String, name: String, lines: Array<String>): String {
    let srcPath = "${dir}/${name}.txt"
    let buf = testWriteText(srcPath, testJoinLines(lines))
    let finalPath = "${dir}/${name}.mrule"
    let tmpPath = "${dir}/${name}.tmp"
    let ok = CompileRuleImage(srcPath, P.RuleBehavior.IPCIDR, buf.size, UInt64(77), 123, tmpPath, finalPath)
    @Assert(ok)
    return finalPath
}

func testBuildDomainSet(lines: Array<String>): (DomainSet, Int64) {
    let b = DomainSetBuilder()
    var accepted: Int64 = 0
    for (l in lines) {
        if (b.Insert(l).isNone()) {
            accepted += 1
        }
    }
    return (b.Build(), accepted)
}

@Test
class MRuleEngineTests {
    @TestCase
    func domainImageCompileValidatedAndSemantics() {
        let dir = testTempDir("dom")
        let lines: Array<String> = [
            "example.com",
            "*.example.com",
            "+.wild.org",
            ".leading.org",
            "sub.*.mid.net",
            "Mixed.Case.Net",
            "测试.example"
        ]
        let (path, _) = testCompileDomain(dir, "dom", lines)
        let imgOpt = MRuleImage.OpenValidated(path, Some(P.RuleBehavior.Domain), Some(UInt64(42)), Some(99))
        @Assert(imgOpt.isSome())
        let img = imgOpt.getOrThrow()
        @Assert(MRuleRegistry.Live() == 1)
        @Assert(img.HasDomainSection())
        @Assert(img.ruleCount == 7)
        let (ds, accepted) = testBuildDomainSet(lines)
        @Assert(accepted == 7)
        let queries: Array<String> = [
            "example.com", "EXAMPLE.COM", "a.example.com", "a.b.example.com", "badexample.com",
            "wild.org", "a.wild.org", "a.b.wild.org", "notwild.org",
            "leading.org", "a.leading.org", "b.a.leading.org",
            "sub.x.mid.net", "sub.mid.net", "sub.x.y.mid.net", "mid.net",
            "mixed.case.net", "MIXED.CASE.NET", "x.Mixed.Case.Net",
            "测试.example", "测试.EXAMPLE", "other.example", "", ".", "example.com."
        ]
        for (q in queries) {
            @Assert(img.DomainContains(q) == ds.Has(q))
        }
        @Assert(img.DomainContains("example.com"))
        @Assert(img.DomainContains("EXAMPLE.COM"))
        @Assert(img.DomainContains("a.example.com"))
        @Assert(img.DomainContains("wild.org"))
        @Assert(img.DomainContains("a.wild.org"))
        @Assert(img.DomainContains("a.b.wild.org"))
        @Assert(!img.DomainContains("leading.org"))
        @Assert(img.DomainContains("a.leading.org"))
        @Assert(img.DomainContains("sub.x.mid.net"))
        @Assert(img.DomainContains("mixed.case.net"))
        @Assert(img.DomainContains("MIXED.CASE.NET"))
        @Assert(img.DomainContains("测试.example"))
        @Assert(!img.DomainContains("notwild.org"))
        img.Release()
        @Assert(MRuleRegistry.Live() == 0)
        @Assert(!testMapsHas(path))
    }

    @TestCase
    func emptyDomainImageValid() {
        let dir = testTempDir("empty")
        let lines: Array<String> = ["# only comments", "// nothing", ""]
        let (path, _) = testCompileDomain(dir, "empty", lines)
        let img = MRuleImage.OpenValidated(path, Some(P.RuleBehavior.Domain), None, None).getOrThrow()
        @Assert(img.HasDomainSection())
        @Assert(img.ruleCount == 0)
        @Assert(!img.DomainContains("example.com"))
        @Assert(img.DomainView().Valid())
        @Assert(img.DomainView().NodeCount() == 0)
        img.Release()
    }

    @TestCase
    func ipImageCompileValidatedAndRangeSearch() {
        let dir = testTempDir("ip")
        let lines: Array<String> = [
            "# comment",
            "// comment",
            "1.2.3.4/32",
            "10.0.0.0/8",
            "10.1.0.0/16",
            "192.168.0.0/16",
            "2001:db8::/32",
            "2001:db8:1::/48",
            "::1/128",
            "::/0",
            "not-a-prefix"
        ]
        let path = testCompileIp(dir, "ip", lines)
        let img = MRuleImage.OpenValidated(path, Some(P.RuleBehavior.IPCIDR), Some(UInt64(77)), Some(123)).getOrThrow()
        @Assert(img.ruleCount == 8)
        let cs = IpCidrSet()
        for (l in lines) {
            if (l == "not-a-prefix" || l.startsWith("#") || l.startsWith("//")) {
                continue
            }
            @Assert(cs.AddIpCidrForString(l).isNone())
        }
        @Assert(cs.Merge().isNone())
        let v4q: Array<String> = ["1.2.3.4", "1.2.3.5", "10.0.0.0", "10.255.255.255", "11.0.0.0",
            "192.168.1.1", "192.169.0.1", "0.0.0.0", "255.255.255.255"]
        for (q in v4q) {
            let ip = netip.MustParseAddr(q)
            @Assert(img.IpContains(ip) == cs.IsContain(ip))
        }
        let v6q: Array<String> = ["2001:db8::1", "2001:db8:1::1", "2001:db8:2::1",
            "::1", "::", "ff00::1"]
        for (q in v6q) {
            let ip = netip.MustParseAddr(q)
            @Assert(img.IpContains(ip) == cs.IsContain(ip))
        }
        @Assert(img.IpContains(netip.MustParseAddr("1.2.3.4")))
        @Assert(!img.IpContains(netip.MustParseAddr("1.2.3.5")))
        @Assert(img.IpContains(netip.MustParseAddr("10.77.1.1")))
        @Assert(img.IpContains(netip.MustParseAddr("2001:db8:2::1")))
        @Assert(img.IpContains(netip.MustParseAddr("::1")))
        @Assert(!img.IpContains(netip.Addr()))
        img.Release()
        @Assert(MRuleRegistry.Live() == 0)
    }

    @TestCase
    func malformedImagesRejectedBeforeUse() {
        let dir = testTempDir("bad")
        let lines: Array<String> = ["example.com", "a.example.org"]
        let (goodPath, _) = testCompileDomain(dir, "good", lines)
        let good = fs.File.readFrom(goodPath)

        let img = MRuleImage.OpenValidated(goodPath, None, None, None).getOrThrow()
        let imageSize = ReadI64Le(good, 32)
        img.Release()

        let cases = ArrayList<Array<Byte>>()
        let names = ArrayList<String>()

        cases.add(Array<Byte>(0, repeat: 0))
        names.add("empty")
        cases.add(good[0..10])
        names.add("truncated_header")
        cases.add(good[0..(good.size - 1)])
        names.add("truncated_body")

        var m = good.clone()
        testFlip(m, 0)
        cases.add(m)
        names.add("bad_magic")

        m = good.clone()
        testPutU32(m, 4, UInt32(MRuleFmtVersion + 1))
        testSealHeader(m)
        cases.add(m)
        names.add("bad_version")

        m = good.clone()
        testFlip(m, 10)
        cases.add(m)
        names.add("bad_header_crc")

        m = good.clone()
        m[6] = UInt8(MRuleEndianBig)
        testSealHeader(m)
        cases.add(m)
        names.add("bad_endian")

        m = good.clone()
        m[7] = 0
        testSealHeader(m)
        cases.add(m)
        names.add("missing_flags")

        m = good.clone()
        testPutU32(m, 60, 1)
        testSealHeader(m)
        cases.add(m)
        names.add("bad_reserved")

        m = good.clone()
        testPutU32(m, 56, 0)
        testSealHeader(m)
        cases.add(m)
        names.add("zero_sections")

        m = good.clone()
        testPutU32(m, 64, 99)
        testSealHeader(m)
        cases.add(m)
        names.add("bad_section_kind")

        m = good.clone()
        testPutU32(m, 64 + 8, UInt32(MRuleHeaderSize + 1))
        testSealHeader(m)
        cases.add(m)
        names.add("unaligned_section_off")

        m = good.clone()
        testPutU32(m, 64 + 8, UInt32(imageSize))
        testSealHeader(m)
        cases.add(m)
        names.add("section_out_of_bounds")

        m = good.clone()
        testFlip(m, imageSize - 1)
        cases.add(m)
        names.add("bad_full_crc")

        m = good.clone()
        m[6] = 200
        cases.add(m)
        names.add("bad_endian_and_crc")

        var i: Int64 = 0
        while (i < cases.size) {
            let p = "${dir}/bad_${i}.mrule"
            fs.File.writeTo(p, cases[i])
            let r = MRuleImage.OpenValidated(p, None, None, None)
            @Assert(r.isNone())
            @Assert(MRuleRegistry.Live() == 0)
            i += 1
        }

        let ok = MRuleImage.OpenValidated(goodPath, Some(P.RuleBehavior.Domain), Some(UInt64(42)), Some(99))
        @Assert(ok.isSome())
        @Assert(MRuleImage.OpenValidated(goodPath, Some(P.RuleBehavior.Domain), Some(UInt64(43)), Some(99)).isNone())
        @Assert(MRuleImage.OpenValidated(goodPath, Some(P.RuleBehavior.Domain), Some(UInt64(42)), Some(100)).isNone())
        @Assert(MRuleImage.OpenValidated(goodPath, Some(P.RuleBehavior.IPCIDR), None, None).isNone())
        ok.getOrThrow().Release()
        @Assert(MRuleRegistry.Live() == 0)
    }

    @TestCase
    func registryRepeatedMapUnmapNoLeak() {
        let dir = testTempDir("reg")
        let p = "${dir}/f.bin"
        fs.File.writeTo(p, Array<Byte>(4096, repeat: 7))
        let fdBound = testCountFds()
        var i: Int64 = 0
        while (i < 1000) {
            let fd = OpenRead(p)
            @Assert(fd >= 0)
            let base = MapReadOnly(fd, 4096)
            @Assert(!base.isNull())
            let reg = MRuleRegistry.Map(p, fd, base, 4096)
            @Assert(MRuleRegistry.Live() == 1)
            @Assert(MRuleRegistry.LiveFds().size == 1)
            reg.Retire()
            @Assert(MRuleRegistry.Live() == 0)
            @Assert(MRuleRegistry.LiveFds().size == 0)
            @Assert(MRuleRegistry.LiveNames().size == 0)
            i += 1
        }
        @Assert(testCountFds() <= fdBound)
        @Assert(!testMapsHas(p))
    }

    @TestCase
    func compileRejectsOversizedSourceAndLineWithoutResidue() {
        let dir = testTempDir("limits")
        let srcPath = "${dir}/small.txt"
        let smallBuf = testWriteText(srcPath, "ok.example\n")
        let tmpPath = "${dir}/small.tmp"
        let finalPath = "${dir}/small.mrule"
        let maxSource: Int64 = 64 * 1024 * 1024
        @Assert(!CompileRuleImage(srcPath, P.RuleBehavior.Domain, maxSource + 1, UInt64(42), 99,
            tmpPath, finalPath))
        @Assert(!fs.exists(tmpPath))
        @Assert(!fs.exists(finalPath))
        @Assert(!CompileRuleImage(srcPath, P.RuleBehavior.IPCIDR, maxSource + 1, UInt64(77), 123,
            tmpPath, finalPath))
        @Assert(!fs.exists(tmpPath))
        @Assert(!fs.exists(finalPath))

        let tooLong = String.fromUtf8(Array<Byte>(64 * 1024 + 1, repeat: 97)) + "\n"
        let longPath = "${dir}/long.txt"
        let longBuf = testWriteText(longPath, tooLong)
        @Assert(!CompileRuleImage(longPath, P.RuleBehavior.Domain, longBuf.size, UInt64(42), 99,
            tmpPath, finalPath))
        @Assert(!fs.exists(tmpPath))
        @Assert(!fs.exists(finalPath))
        @Assert(!CompileRuleImage(longPath, P.RuleBehavior.IPCIDR, longBuf.size, UInt64(77), 123,
            tmpPath, finalPath))
        @Assert(!fs.exists(tmpPath))
        @Assert(!fs.exists(finalPath))
        @Assert(MRuleRegistry.Live() == 0)

        // 小输入仍可编译，确认限制没有误伤正常路径。
        @Assert(CompileRuleImage(srcPath, P.RuleBehavior.Domain, smallBuf.size, UInt64(42), 99,
            tmpPath, finalPath))
        let img = MRuleImage.OpenValidated(finalPath, Some(P.RuleBehavior.Domain), Some(UInt64(42)), Some(99)).getOrThrow()
        @Assert(img.ruleCount == 1)
        img.Release()
        @Assert(MRuleRegistry.Live() == 0)
    }

    @TestCase
    func symlinkDirectoryAndSizeMismatchRejected() {
        let dir = testTempDir("toctou")
        let lines: Array<String> = ["safe.example", "*.safe.example"]
        let (goodPath, _) = testCompileDomain(dir, "good", lines)

        let linkPath = "${dir}/link.mrule"
        let targetCs = unsafe { LibC.mallocCString(goodPath) }
        let linkCs = unsafe { LibC.mallocCString(linkPath) }
        let rc = unsafe { symlink(targetCs, linkCs) }
        unsafe { free(targetCs) }
        unsafe { free(linkCs) }
        @Assert(rc == 0)
        @Assert(fs.exists(linkPath))

        let fdBound = testCountFds()
        @Assert(MRuleImage.OpenValidated(linkPath, None, None, None).isNone())
        @Assert(MRuleImage.OpenValidated(dir, None, None, None).isNone())
        @Assert(MRuleRegistry.Live() == 0)
        @Assert(testCountFds() <= fdBound)

        let good = fs.File.readFrom(goodPath)
        let extra = Array<Byte>(good.size + 1, repeat: 0)
        extra[0..good.size] = good
        extra[good.size] = 0
        let extraPath = "${dir}/extra.mrule"
        fs.File.writeTo(extraPath, extra)
        @Assert(MRuleImage.OpenValidated(extraPath, None, None, None).isNone())
        @Assert(MRuleRegistry.Live() == 0)
        @Assert(testCountFds() <= fdBound)
    }

    @TestCase
    func staleLockFileRecoveredAfterCrash() {
        let dir = testTempDir("stale-lock")
        constant.Path.SetRuleCacheDir("${dir}/cache")
        let srcPath = "${dir}/rules.txt"
        let buf = testWriteText(srcPath, "stale.example\n*.stale.example\n")
        let v = FileVehicle(srcPath)
        let identity = "prov-stale-1|${P.RuleBehavior.Domain.toString()}|${P.RuleFormat.TextRule.toString()}|${v.Url()}"
        let cachePath = constant.Path.RuleCachePath(identity)
        let lockPath = cachePath + ".lock"
        try {
            fs.Directory.create("${dir}/cache", recursive: true)
            // 模拟上次进程崩溃遗留的锁文件：旧实现会永久降级。
            testWriteText(lockPath, "stale-pid-999999\n")
            let fdBound = testCountFds()
            let r1 = TryLoadOrBuildImage("prov-stale-1", P.RuleBehavior.Domain, P.RuleFormat.TextRule, v, buf)
            @Assert(r1.isSome())
            @Assert(r1.getOrThrow().DomainContains("stale.example"))
            r1.getOrThrow().Release()
            @Assert(MRuleRegistry.Live() == 0)
            @Assert(!fs.exists(lockPath))
            @Assert(testCountFds() <= fdBound)

            // 缓存损坏 + 遗留锁：应接管锁并重建，结束后同样清理锁文件。
            testWriteText(cachePath, "broken-cache")
            testWriteText(lockPath, "stale-pid-999998\n")
            let r2 = TryLoadOrBuildImage("prov-stale-1", P.RuleBehavior.Domain, P.RuleFormat.TextRule, v, buf)
            @Assert(r2.isSome())
            @Assert(r2.getOrThrow().DomainContains("x.stale.example"))
            r2.getOrThrow().Release()
            @Assert(MRuleRegistry.Live() == 0)
            @Assert(!fs.exists(lockPath))
            @Assert(testCountFds() <= fdBound)
        } finally {
            constant.Path.SetRuleCacheDir("")
        }
    }

    @TestCase
    func cacheBuildHitCorruptRebuildAndFallback() {
        let dir = testTempDir("cache")
        constant.Path.SetRuleCacheDir("${dir}/cache")
        let srcPath = "${dir}/rules.txt"
        let buf = testWriteText(srcPath, "cache.example\n*.cache.example\n")
        let v = FileVehicle(srcPath)
        let r1 = TryLoadOrBuildImage("prov-cache-1", P.RuleBehavior.Domain, P.RuleFormat.TextRule, v, buf)
        @Assert(r1.isSome())
        @Assert(r1.getOrThrow().ruleCount == 2)
        @Assert(r1.getOrThrow().DomainContains("cache.example"))
        @Assert(r1.getOrThrow().DomainContains("x.cache.example"))
        r1.getOrThrow().Release()
        @Assert(MRuleRegistry.Live() == 0)

        let identity = "prov-cache-1|${P.RuleBehavior.Domain.toString()}|${P.RuleFormat.TextRule.toString()}|${v.Url()}"
        let cachePath = constant.Path.RuleCachePath(identity)
        @Assert(fs.exists(cachePath))
        @Assert(!fs.exists(cachePath + ".lock"))

        let im1 = fs.File.readFrom(cachePath)
        let r2 = TryLoadOrBuildImage("prov-cache-1", P.RuleBehavior.Domain, P.RuleFormat.TextRule, v, buf)
        @Assert(r2.isSome())
        r2.getOrThrow().Release()
        let im2 = fs.File.readFrom(cachePath)
        @Assert(im1.size == im2.size)
        var same = true
        var k: Int64 = 0
        while (k < im1.size) {
            if (im1[k] != im2[k]) {
                same = false
                break
            }
            k += 1
        }
        @Assert(same)

        fs.File.writeTo(cachePath, "broken-cache".toArray())
        let r3 = TryLoadOrBuildImage("prov-cache-1", P.RuleBehavior.Domain, P.RuleFormat.TextRule, v, buf)
        @Assert(r3.isSome())
        @Assert(r3.getOrThrow().DomainContains("cache.example"))
        r3.getOrThrow().Release()
        @Assert(MRuleRegistry.Live() == 0)

        let buf2 = testWriteText(srcPath, "changed.example\n")
        let r4 = TryLoadOrBuildImage("prov-cache-1", P.RuleBehavior.Domain, P.RuleFormat.TextRule, v, buf2)
        @Assert(r4.isSome())
        @Assert(r4.getOrThrow().DomainContains("changed.example"))
        @Assert(!r4.getOrThrow().DomainContains("cache.example"))
        r4.getOrThrow().Release()
        @Assert(MRuleRegistry.Live() == 0)

        constant.Path.SetRuleCacheDir("/proc/definitely-not-writable-mrule")
        let r5 = TryLoadOrBuildImage("prov-cache-2", P.RuleBehavior.Domain, P.RuleFormat.TextRule, v, buf2)
        @Assert(r5.isNone())
        @Assert(MRuleRegistry.Live() == 0)
        constant.Path.SetRuleCacheDir("")
    }
}

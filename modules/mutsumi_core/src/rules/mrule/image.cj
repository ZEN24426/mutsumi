package mutsumi_core.rules.mrule

// .mrule 只读镜像对象：open → 严格校验（Header/段表/全量 CRC/视图形状）→ mmap。
// 所有校验在构造视图或计算数据指针前完成；镜像内不含任何绝对指针。

import mutsumi_base.common.mmap.*
import mutsumi_base.common.netip
import mutsumi_core.component.cidr.{Ip4RangeView, Ip6RangeView}
import mutsumi_core.component.trie.DomainSetView
import mutsumi_contract.constant.provider as P
import mutsumi_log.log.Warnln

public interface RegionBacked {
    func ImageRegion(): Option<MMapRegion>
}

private func reject(path: String, why: String): Unit {
    Warnln("[mrule] reject ${path}: ${why}")
}

private func findSection(secs: Array<MRuleSection>, kind: Int64): Option<MRuleSection> {
    for (s in secs) {
        if (s.kind == kind) {
            return Some(s)
        }
    }
    return None
}

public class MRuleImage {
    public let path: String
    public let region: MMapRegion
    public let behavior: P.RuleBehavior
    public let ruleCount: Int64
    public let sourceHash: UInt64
    public let sourceMtimeNs: Int64
    private let domainViewV: DomainSetView
    private let ip4ViewV: Ip4RangeView
    private let ip6ViewV: Ip6RangeView
    private let hasDomainV: Bool
    private let hasIp4V: Bool
    private let hasIp6V: Bool

    init(path: String, region: MMapRegion, behavior: P.RuleBehavior, ruleCount: Int64,
        sourceHash: UInt64, sourceMtimeNs: Int64, domainView: DomainSetView,
        ip4View: Ip4RangeView, ip6View: Ip6RangeView, hasDomain: Bool, hasIp4: Bool, hasIp6: Bool) {
        this.path = path
        this.region = region
        this.behavior = behavior
        this.ruleCount = ruleCount
        this.sourceHash = sourceHash
        this.sourceMtimeNs = sourceMtimeNs
        this.domainViewV = domainView
        this.ip4ViewV = ip4View
        this.ip6ViewV = ip6View
        this.hasDomainV = hasDomain
        this.hasIp4V = hasIp4
        this.hasIp6V = hasIp6
    }

    public func DomainView(): DomainSetView {
        return domainViewV
    }

    public func Ip4View(): Ip4RangeView {
        return ip4ViewV
    }

    public func Ip6View(): Ip6RangeView {
        return ip6ViewV
    }

    public func HasDomainSection(): Bool {
        return hasDomainV
    }

    public func DomainContains(host: String): Bool {
        if (!hasDomainV) {
            return false
        }
        return domainViewV.Has(host)
    }

    public func IpContains(ip: netip.Addr): Bool {
        if (!ip.IsValid()) {
            return false
        }
        if (ip.Is4()) {
            if (!hasIp4V) {
                return false
            }
            let v = UInt32(ip.RawLo() & 0xffffffff)
            return ip4ViewV.Contains(v)
        }
        if (ip.Is6()) {
            if (!hasIp6V) {
                return false
            }
            return ip6ViewV.Contains(ip.RawHi(), ip.RawLo())
        }
        return false
    }

    // 显式释放 owner 引用（单测/非 StrategyNode 持有路径使用）。
    public func Release(): Unit {
        region.Retire()
    }

    public static func OpenValidated(path: String, expectedBehavior: Option<P.RuleBehavior>,
        expectedHash: Option<UInt64>, expectedMtime: Option<Int64>): Option<MRuleImage> {
        let fd = OpenReadNoFollow(path)
        if (fd < 0) {
            reject(path, "open_read")
            return None
        }
        let (statOk, isRegular, fileSize) = FstatFd(fd)
        if (!statOk) {
            reject(path, "fstat_failed")
            CloseFd(fd)
            return None
        }
        if (!isRegular) {
            reject(path, "not_regular_file")
            CloseFd(fd)
            return None
        }
        var hdr: Option<MRuleHeader> = None
        let scratch = MapAnon(64)
        if (scratch.isNull()) {
            reject(path, "scratch_alloc")
            CloseFd(fd)
            return None
        }
        let n = PreadExact(fd, scratch, 64, 0)
        if (n == 64) {
            let hb = Array<Byte>(64, repeat: 0)
            unsafe {
                var i: Int64 = 0
                while (i < 64) {
                    hb[i] = (scratch + i).read()
                    i += 1
                }
            }
            let (parsed, why) = ParseMRuleHeaderDiag(hb)
            hdr = parsed
            if (parsed.isNone()) {
                reject(path, "header:${why}")
            }
        }
        UnmapRegion(scratch, 64)
        if (hdr.isNone()) {
            if (n != 64) {
                reject(path, "header_read")
            }
            CloseFd(fd)
            return None
        }
        let h = hdr.getOrThrow()
        if (expectedHash.isSome() && expectedHash.getOrThrow() != h.sourceHash) {
            reject(path, "source_hash_mismatch")
            CloseFd(fd)
            return None
        }
        if (expectedMtime.isSome() && expectedMtime.getOrThrow() != h.sourceMtimeNs) {
            reject(path, "source_mtime_mismatch")
            CloseFd(fd)
            return None
        }
        if (fileSize != h.imageSize) {
            reject(path, "file_size_mismatch")
            CloseFd(fd)
            return None
        }
        // 段表读入前先校验 table 偏移/长度已在 ParseMRuleHeader 内做过。
        let tableBytes = h.sectionCount * MRuleSectionEntrySize
        var secsOpt: Option<Array<MRuleSection>> = None
        let tscratch = MapAnon(tableBytes)
        if (!tscratch.isNull()) {
            let tn = PreadExact(fd, tscratch, tableBytes, h.sectionTableOff)
            if (tn == tableBytes) {
                let tb = Array<Byte>(tableBytes, repeat: 0)
                unsafe {
                    var i: Int64 = 0
                    while (i < tableBytes) {
                        tb[i] = (tscratch + i).read()
                        i += 1
                    }
                }
                let (parsed, why) = ParseMRuleSectionsDiag(tb, h.sectionCount, h.imageSize)
                secsOpt = parsed
                if (parsed.isNone()) {
                    reject(path, "section:${why}")
                }
            }
            UnmapRegion(tscratch, tableBytes)
        }
        if (secsOpt.isNone()) {
            if (tscratch.isNull()) {
                reject(path, "section_scratch_alloc")
            } else {
                reject(path, "section_table_read")
            }
            CloseFd(fd)
            return None
        }
        let secs = secsOpt.getOrThrow()
        let domainSec = findSection(secs, SecDomainSet)
        let ip4Sec = findSection(secs, SecIp4Range)
        let ip6Sec = findSection(secs, SecIp6Range)
        let strPoolSec = findSection(secs, SecStrPool)
        let ruleIdxSec = findSection(secs, SecRuleIndex)
        if (strPoolSec.isNone() || ruleIdxSec.isNone()) {
            reject(path, "missing_str_pool_or_rule_index")
            CloseFd(fd)
            return None
        }
        match (expectedBehavior) {
            case Some(b) =>
                if (b == P.RuleBehavior.Domain && domainSec.isNone()) {
                    reject(path, "behavior_domain_section_missing")
                    CloseFd(fd)
                    return None
                }
                if (b == P.RuleBehavior.IPCIDR && (ip4Sec.isNone() || ip6Sec.isNone())) {
                    reject(path, "behavior_ip_sections_missing")
                    CloseFd(fd)
                    return None
                }
                if (b == P.RuleBehavior.Classical) {
                    reject(path, "behavior_classical_unsupported")
                    CloseFd(fd)
                    return None
                }
            case None =>
                ()
        }
        let base = MapReadOnly(fd, h.imageSize)
        if (base.isNull()) {
            reject(path, "mmap_readonly")
            CloseFd(fd)
            return None
        }
        if (Crc32cImageZeroField(base, h.imageSize) != h.crc32c) {
            reject(path, "crc32c_full")
            UnmapRegion(base, h.imageSize)
            CloseFd(fd)
            return None
        }
        var domainView = DomainSetView(CPointer<UInt8>(), 0)
        var hasDomain = false
        if (let Some(ds) <- domainSec) {
            domainView = unsafe { DomainSetView(base + ds.off, ds.size) }
            if (!domainView.Valid()) {
                reject(path, "domain_view_invalid")
                UnmapRegion(base, h.imageSize)
                CloseFd(fd)
                return None
            }
            hasDomain = true
        }
        var ip4View = Ip4RangeView(CPointer<UInt8>(), 0)
        var hasIp4 = false
        if (let Some(s4) <- ip4Sec) {
            ip4View = unsafe { Ip4RangeView(base + s4.off, s4.size) }
            if (!ip4View.Valid()) {
                reject(path, "ip4_view_invalid")
                UnmapRegion(base, h.imageSize)
                CloseFd(fd)
                return None
            }
            hasIp4 = true
        }
        var ip6View = Ip6RangeView(CPointer<UInt8>(), 0)
        var hasIp6 = false
        if (let Some(s6) <- ip6Sec) {
            ip6View = unsafe { Ip6RangeView(base + s6.off, s6.size) }
            if (!ip6View.Valid()) {
                reject(path, "ip6_view_invalid")
                UnmapRegion(base, h.imageSize)
                CloseFd(fd)
                return None
            }
            hasIp6 = true
        }
        let behavior = match (expectedBehavior) {
            case Some(b) => b
            case None =>
                if (hasDomain) {
                    P.RuleBehavior.Domain
                } else if (hasIp4 || hasIp6) {
                    P.RuleBehavior.IPCIDR
                } else {
                    P.RuleBehavior.Domain
                }
        }
        let region = MRuleRegistry.Map(path, fd, base, RoundUpPage(h.imageSize))
        return Some(MRuleImage(path, region, behavior, h.ruleCount, h.sourceHash, h.sourceMtimeNs,
            domainView, ip4View, ip6View, hasDomain, hasIp4, hasIp6))
    }
}

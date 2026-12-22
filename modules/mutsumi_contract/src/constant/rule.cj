package mutsumi_contract.constant

type RuleTypeT = RuleType

public enum RuleType {
    Domain | DomainSuffix | DomainKeyword | DomainRegex | DomainWildcard |
    GEOSITE | GEOIP | SrcGEOIP |
    IPASN | SrcIPASN |
    IPCIDR | SrcIPCIDR |
    IPSuffix | SrcIPSuffix |
    SrcPort | DstPort |
    InPort |
    DSCP |
    InUser | InName | InType |
    ProcessName | ProcessPath | ProcessNameRegex | ProcessPathRegex | ProcessNameWildcard | ProcessPathWildcard |
    RematchName |
    RuleSet |
    Network |
    Uid |
    SubRules |
    MATCH |
    AND | OR | NOT

    public func toString(): String {
        match (this) {
            case RuleType.Domain =>
                return "Domain"
            case RuleType.DomainSuffix =>
                return "DomainSuffix"
            case RuleType.DomainKeyword =>
                return "DomainKeyword"
            case RuleType.DomainRegex =>
                return "DomainRegex"
            case RuleType.DomainWildcard =>
                return "DomainWildcard"
            case RuleType.GEOSITE =>
                return "GeoSite"
            case RuleType.GEOIP =>
                return "GeoIP"
            case RuleType.SrcGEOIP =>
                return "SrcGeoIP"
            case RuleType.IPASN =>
                return "IPASN"
            case RuleType.SrcIPASN =>
                return "SrcIPASN"
            case RuleType.IPCIDR =>
                return "IPCIDR"
            case RuleType.SrcIPCIDR =>
                return "SrcIPCIDR"
            case RuleType.IPSuffix =>
                return "IPSuffix"
            case RuleType.SrcIPSuffix =>
                return "SrcIPSuffix"
            case RuleType.SrcPort =>
                return "SrcPort"
            case RuleType.DstPort =>
                return "DstPort"
            case RuleType.InPort =>
                return "InPort"
            case RuleType.DSCP =>
                return "DSCP"
            case RuleType.InUser =>
                return "InUser"
            case RuleType.InName =>
                return "InName"
            case RuleType.InType =>
                return "InType"
            case RuleType.ProcessName =>
                return "ProcessName"
            case RuleType.ProcessPath =>
                return "ProcessPath"
            case RuleType.ProcessNameRegex =>
                return "ProcessNameRegex"
            case RuleType.ProcessPathRegex =>
                return "ProcessPathRegex"
            case RuleType.ProcessNameWildcard =>
                return "ProcessNameWildcard"
            case RuleType.ProcessPathWildcard =>
                return "ProcessPathWildcard"
            case RuleType.RematchName =>
                return "RematchName"
            case RuleType.MATCH =>
                return "Match"
            case RuleType.RuleSet =>
                return "RuleSet"
            case RuleType.Network =>
                return "Network"
            case RuleType.Uid =>
                return "Uid"
            case RuleType.SubRules =>
                return "SubRules"
            case RuleType.AND =>
                return "AND"
            case RuleType.OR =>
                return "OR"
            case RuleType.NOT =>
                return "NOT"
        }
    }

    public operator func ==(other: RuleType): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: RuleType): Bool {
        return toString() != other.toString()
    }
}

public interface Rule {
    func RuleType(): RuleTypeT
    func Match(metadata: Metadata, helper: RuleMatchHelper): (Bool, String)
    func Adapter(): String
    func Payload(): String
    func ProviderNames(): Array<String>
}

public interface RuleWrapper <: Rule {
    func SetDisabled(v: Bool): Unit
    func IsDisabled(): Bool
    func HitCount(): UInt64
    func HitAt(): Int64
    func MissCount(): UInt64
    func MissAt(): Int64
    func Unwrap(): Rule
}

public struct RuleMatchHelper {
    public let ResolveIP: Option<() -> Unit>
    public let FindProcess: Option<() -> Unit>
    public let CheckPassRule: Option<(String) -> Bool>

    public init(resolveIP: Option<() -> Unit>, findProcess: Option<() -> Unit>, checkPassRule: Option<(String) -> Bool>) {
        this.ResolveIP = resolveIP
        this.FindProcess = findProcess
        this.CheckPassRule = checkPassRule
    }
}

public interface RuleGroup <: Rule {
    func GetRecodeSize(): Int64
}

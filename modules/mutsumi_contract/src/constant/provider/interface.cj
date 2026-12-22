package mutsumi_contract.constant.provider

import std.collection.HashMap
import std.sync.AtomicUInt64

import mutsumi_base.common.context
import mutsumi_base.common.utils
import mutsumi_contract.constant

type VehicleTypeT = VehicleType

public enum VehicleType {
    File | HTTP | Compatible | Inline

    public func toString(): String {
        match (this) {
            case VehicleType.File =>
                return "File"
            case VehicleType.HTTP =>
                return "HTTP"
            case VehicleType.Compatible =>
                return "Compatible"
            case VehicleType.Inline =>
                return "Inline"
        }
    }

    public operator func ==(other: VehicleType): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: VehicleType): Bool {
        return toString() != other.toString()
    }
}

public interface Vehicle {
    func Read(ctx: context.Context, oldHash: utils.HashType): (Array<Byte>, utils.HashType)
    func Write(buf: Array<Byte>): Unit
    func Path(): String
    func Url(): String
    func Proxy(): String
    func Type(): VehicleType
}

public enum ProviderType {
    Proxy | Rule

    public func toString(): String {
        match (this) {
            case ProviderType.Proxy =>
                return "Proxy"
            case ProviderType.Rule =>
                return "Rule"
        }
    }

    public operator func ==(other: ProviderType): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: ProviderType): Bool {
        return toString() != other.toString()
    }
}

public interface Provider {
    func Name(): String
    func VehicleType(): VehicleTypeT
    func Type(): ProviderType
    func Initial(): Unit
    func Update(): Unit

    // Close 终止本 provider 的全部后台纤程（HealthCheck.process 的轮询循环、
    // Fetcher.pullLoop 的拉取循环）。上游 mihomo 的 Provider 接口本就带 Close()，
    // 本仓此前只在具体类上实现（provider.cj:130/275/395/489、rules 侧 :191），接口里没有
    // ⇒ 任何按 Provider 持有的调用方都关不掉旧对象，于是每次 reload 泄漏一组永久驻留的循环
    // （任务 #109 取证、#114 落地）。
    func Close(): Unit

    // Serial 进程内对象身份戳。为什么需要它：本 SDK（Cangjie 1.0.6）的类与接口值
    // **既没有 `===`**（实测编译错 "expected expression here"），**也没有内建引用 `==`**
    // （编译器提示 "you may want to implement operator func ==(right: Interface-I)"）
    // ⇒ 重载时要区分"同名但换了新对象"（该关旧的）与"同一个对象又被应用一遍"（绝不能关），
    // 只能自带身份戳。别用 AtomicReference 的 CAS 绕：它的约束是 T <: Object，
    // 接口值当实参会被编译器拒（rules/provider/provider.cj:68-69 已踩过一次）。
    func Serial(): UInt64

    // Closed 只读探针：本 provider 的后台纤程是否已全部终止。
    // 为什么要挂进接口（而不是让测试各摸内部字段）：Close 的效果只是取消 ctx，而
    // HealthCheck.ctx 与 Fetcher.ctx 都是 private ⇒ "旧的确实停了"这件事原先在包外无法断言，
    // 回归面只能退化成人肉 sleep + 翻日志，反向对照（NC）也就永远变不了红。
    // 口径：只读、无副作用、控制面专用——数据面热路径不许调它（红线①）。
    // 注意无后台纤程的实现（rules 侧 InlineProvider）恒返回 true，因此**不能**拿它当
    // "尚未关闭"的反面判据用。
    func Closed(): Bool
}

// providerSerial / NextProviderSerial：provider 构造期取号，见 Provider.Serial 注释。
private let providerSerial: AtomicUInt64 = AtomicUInt64(0)

public func NextProviderSerial(): UInt64 {
    return providerSerial.fetchAdd(1)
}

public interface ProxyProvider <: Provider {
    func Proxies(): Array<constant.Proxy>
    func Count(): Int64
    func Touch(): Unit
    func HealthCheck(): Unit
    func Version(): UInt32
    func RegisterHealthCheckTask(url: String, expectedStatus: utils.IntRanges<UInt16>, filter: String, interval: UInt64): Unit
    func HealthCheckURL(): String
}

public interface RuleProvider <: Provider {
    func Behavior(): RuleBehavior
    func Count(): Int64
    func Match(metadata: constant.Metadata, helper: constant.RuleMatchHelper): Bool
    func Strategy(): Any
}

public enum RuleBehavior {
    Domain | IPCIDR | Classical

    public func toString(): String {
        match (this) {
            case RuleBehavior.Domain =>
                return "Domain"
            case RuleBehavior.IPCIDR =>
                return "IPCIDR"
            case RuleBehavior.Classical =>
                return "Classical"
        }
    }

    public operator func ==(other: RuleBehavior): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: RuleBehavior): Bool {
        return toString() != other.toString()
    }

    public func Byte(): UInt8 {
        match (this) {
            case RuleBehavior.Domain =>
                return 0
            case RuleBehavior.IPCIDR =>
                return 1
            case RuleBehavior.Classical =>
                return 2
        }
    }
}

public func ParseBehavior(s: String): RuleBehavior {
    match (s) {
        case "domain" =>
            return RuleBehavior.Domain
        case "ipcidr" =>
            return RuleBehavior.IPCIDR
        case "classical" =>
            return RuleBehavior.Classical
        case _ =>
            throw IllegalArgumentException("unsupported behavior type: ${s}")
    }
}

public enum RuleFormat {
    YamlRule | TextRule | MrsRule

    public func toString(): String {
        match (this) {
            case RuleFormat.YamlRule =>
                return "YamlRule"
            case RuleFormat.TextRule =>
                return "TextRule"
            case RuleFormat.MrsRule =>
                return "MrsRule"
        }
    }

    public operator func ==(other: RuleFormat): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: RuleFormat): Bool {
        return toString() != other.toString()
    }
}

public func ParseRuleFormat(s: String): RuleFormat {
    match (s) {
        case "" =>
            return RuleFormat.YamlRule
        case "yaml" =>
            return RuleFormat.YamlRule
        case "text" =>
            return RuleFormat.TextRule
        case "mrs" =>
            return RuleFormat.MrsRule
        case _ =>
            throw IllegalArgumentException("unsupported format type: ${s}")
    }
}

public interface Tunnel {
    func Providers(): HashMap<String, ProxyProvider>
    func RuleProviders(): HashMap<String, RuleProvider>
    func RuleUpdateCallback(): utils.Callback<RuleProvider>
}

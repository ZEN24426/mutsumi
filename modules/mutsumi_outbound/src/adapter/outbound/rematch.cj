package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/rematch.go。
// 差异：targetRematchName/targetSubRule 的 *string → Option<String>。

import mutsumi_base.common.context
import mutsumi_schema.common.json.Tag
import mutsumi_schema.common.structure.OptVal
import mutsumi_contract.constant

public class Rematch <: Base {
    private let targetRematchName: Option<String>
    private let targetSubRule: Option<String>

    init(opt: BaseOption, targetRematchName: Option<String>, targetSubRule: Option<String>) {
        super(opt)
        this.targetRematchName = targetRematchName
        this.targetSubRule = targetSubRule
    }

    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        applyMetadata(metadata)
        return NewConn(nopConn(), this)
    }

    public func ListenPacketContext(ctx: context.Context, metadata: constant.Metadata): constant.PacketConn {
        applyMetadata(metadata)
        return NewPacketConn(nopPacketConn(), this)
    }

    private func applyMetadata(metadata: constant.Metadata): Unit {
        match (targetRematchName) {
            case Some(n) =>
                metadata.RematchName = n
            case None =>
                ()
        }
        match (targetSubRule) {
            case Some(r) =>
                metadata.SpecialRules = r
            case None =>
                ()
        }
    }
}

public class RematchOption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["target-rematch-name,omitempty"]
    public var TargetRematchName: OptVal<String> = OptVal<String>()
    @Tag["target-sub-rule,omitempty"]
    public var TargetSubRule: OptVal<String> = OptVal<String>()

    public init() {
    }
}

public func NewRematch(option: RematchOption): (Rematch, Option<Exception>) {
    if (!option.TargetRematchName.isSet() && !option.TargetSubRule.isSet()) {
        return (Rematch(BaseOption(), None, None),
            Some(Exception("rematch ${option.Name} requires at least one of target-rematch-name or target-sub-rule")))
    }
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Type = constant.AdapterType.Rematch
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = true
    let targetRematchName: Option<String> = if (option.TargetRematchName.isSet()) {
        Some(option.TargetRematchName.get())
    } else {
        None
    }
    let targetSubRule: Option<String> = if (option.TargetSubRule.isSet()) {
        Some(option.TargetSubRule.get())
    } else {
        None
    }
    return (Rematch(opt, targetRematchName, targetSubRule), None)}

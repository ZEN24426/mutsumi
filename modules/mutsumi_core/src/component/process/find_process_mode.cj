package mutsumi_core.component.process

// 对齐 mihomo component/process/find_process_mode.go。
// 差异：进程查找本体未移植（平台特定，[-]）；本文件仅提供 FindProcessMode 枚举，
// config 包解析 general.find-process-mode 时使用。

import mutsumi_base.common.utils

public enum FindProcessMode {
    FindProcessStrict | FindProcessAlways | FindProcessOff

    public func toString(): String {
        match (this) {
            case FindProcessMode.FindProcessAlways =>
                return "always"
            case FindProcessMode.FindProcessOff =>
                return "off"
            case FindProcessMode.FindProcessStrict =>
                return "strict"
        }
    }

    public operator func ==(other: FindProcessMode): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: FindProcessMode): Bool {
        return toString() != other.toString()
    }
}

// 对齐上游 FindProcessMode.Set：大小写不敏感，非法值报 "invalid find process mode"
public func ParseFindProcessMode(value: String): FindProcessMode {
    match (utils.ToLower(value)) {
        case "always" =>
            return FindProcessMode.FindProcessAlways
        case "off" =>
            return FindProcessMode.FindProcessOff
        case "strict" =>
            return FindProcessMode.FindProcessStrict
        case _ =>
            throw IllegalArgumentException("invalid find process mode")
    }
}

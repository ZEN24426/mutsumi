package mutsumi_log.log

import mutsumi_base.common.utils

public enum LogLevel {
    DEBUG | INFO | WARNING | ERROR | SILENT

    public func toString(): String {
        match (this) {
            case LogLevel.DEBUG =>
                return "debug"
            case LogLevel.INFO =>
                return "info"
            case LogLevel.WARNING =>
                return "warning"
            case LogLevel.ERROR =>
                return "error"
            case LogLevel.SILENT =>
                return "silent"
        }
    }

    public operator func ==(other: LogLevel): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: LogLevel): Bool {
        return toString() != other.toString()
    }
}

public func LogLevelValue(l: LogLevel): Int64 {
    match (l) {
        case LogLevel.DEBUG =>
            return 0
        case LogLevel.INFO =>
            return 1
        case LogLevel.WARNING =>
            return 2
        case LogLevel.ERROR =>
            return 3
        case LogLevel.SILENT =>
            return 4
    }
}

public func ParseLogLevel(data: String): LogLevel {
    match (utils.ToLower(data)) {
        case "debug" =>
            return LogLevel.DEBUG
        case "info" =>
            return LogLevel.INFO
        case "warning" =>
            return LogLevel.WARNING
        case "error" =>
            return LogLevel.ERROR
        case "silent" =>
            return LogLevel.SILENT
        case _ =>
            throw IllegalArgumentException("invalid log-level")
    }
}

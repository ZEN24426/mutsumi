package mutsumi_log.log

public open class SingLoggerImpl {
    public init() {
    }

    public func Trace(msg: String): Unit {
        Debugln(msg)
    }

    public func Debug(msg: String): Unit {
        Debugln(msg)
    }

    public open func Info(msg: String): Unit {
        Infoln(msg)
    }

    public func Warn(msg: String): Unit {
        Warnln(msg)
    }

    public func Error(msg: String): Unit {
        Errorln(msg)
    }

    public func Fatal(msg: String): Unit {
        Fatalln(msg)
    }

    public func Panic(msg: String): Unit {
        Fatalln(msg)
    }
}

public class SingInfoToDebugLoggerImpl <: SingLoggerImpl {
    public init() {
        super()
    }

    public override func Info(msg: String): Unit {
        Debugln(msg)
    }
}

public let SingLogger: SingLoggerImpl = SingLoggerImpl()
public let SingInfoToDebugLogger: SingLoggerImpl = SingInfoToDebugLoggerImpl()

package mutsumi_log.log

import std.console.Console
import std.sync.{AtomicBool, AtomicUInt32}
import mutsumi_base.common.observable
import std.time.{DateTime, TimeZone}
import std.env.getVariable
import mutsumi_base.common.utils.GoQuote

type LogLevelT = LogLevel

private let logIterable: observable.Iterable<Event> = observable.Iterable<Event>()
private let logSource: observable.Observable<Event> = observable.Observable<Event>(logIterable)
// level 与颜色开关都是「控制面写、数据面每条日志读」的跨线程量。放原子量而不是 Mutex：
// 热路径不许取锁（规范 §1 红线①），而裸 var 编译器可以合法地把旧值缓存在寄存器里，
// 换 AtomicUInt32 存 LogLevelValue 的序数，读侧是一次原子读 + 整数比较。
private let levelRef: AtomicUInt32 = AtomicUInt32(UInt32(LogLevelValue(LogLevel.INFO)))
// 颜色开关（对照 logrus EnvironmentOverrideColors：Cangjie std 无 isatty 检测，
// 默认关闭；SetColors(true) 或环境变量 CLICOLOR_FORCE 非 0 时启用）
private let colorsRef: AtomicBool = AtomicBool(false)
// #84：CLICOLOR_FORCE 的探测结果缓存（0=未决 1=开 2=关）。环境变量在进程生命周期内基本不变，
// 原实现却在"每条已输出的日志"上重跑一次 getenv + Option<String> 装箱——printLog 的级别门
// 已经挡掉不输出的那条路径，剩下的这份纯属重复劳动（红线①：热路径禁逐条堆分配）。
private let envColorRef: AtomicUInt32 = AtomicUInt32(0)

// 序数→枚举：写侧只有 SetLevel 一个入口，正常不会落到 case _；兜底给 INFO，
// 与「从没设置过级别」的默认行为一致。
private func levelFromOrd(ord: UInt32): LogLevel {
    match (ord) {
        case 0 =>
            return LogLevel.DEBUG
        case 1 =>
            return LogLevel.INFO
        case 2 =>
            return LogLevel.WARNING
        case 3 =>
            return LogLevel.ERROR
        case 4 =>
            return LogLevel.SILENT
        case _ =>
            return LogLevel.INFO
    }
}

public struct Event {
    public let LogLevel: LogLevelT
    public let Payload: String

    public init(logLevel: LogLevelT, payload: String) {
        this.LogLevel = logLevel
        this.Payload = payload
    }

    public func Type(): String {
        return LogLevel.toString()
    }
}

public func Infoln(msg: String): Unit {
    let event = Event(LogLevel.INFO, msg)
    logIterable.Add(event)
    printLog(event)
}

public func Warnln(msg: String): Unit {
    let event = Event(LogLevel.WARNING, msg)
    logIterable.Add(event)
    printLog(event)
}

public func Errorln(msg: String): Unit {
    let event = Event(LogLevel.ERROR, msg)
    logIterable.Add(event)
    printLog(event)
}

public func Debugln(msg: String): Unit {
    let event = Event(LogLevel.DEBUG, msg)
    logIterable.Add(event)
    printLog(event)
}

public func Fatalln(msg: String): Unit {
    println(msg)
    Console.stdOut.flush()
    throw Exception(msg)
}

// FatalLine 对齐上游 logrus `log.Fatalf`（main.go:217 初始装配失败走这条）：
// 输出 `level=fatal` 行、不受级别过滤、不进事件流；但**不 exit**——退出码由调用方
// 返回（app 桥里杀进程会带走宿主，坑 412）。
public func FatalLine(msg: String): Unit {
    if (ColorsEnabled()) {
        let sb = StringBuilder()
        sb.append("\u{1b}[31mFATA\u{1b}[0m[${FormatLogTimestamp(DateTime.now())}]")
        appendColoredMessage(sb, msg)
        Console.stdOut.writeln(sb.toString())
    } else {
        let sb = StringBuilder()
        sb.append("time=\"")
        sb.append(FormatLogTimestamp(DateTime.now()))
        sb.append("\" level=fatal msg=")
        appendValue(sb, msg)
        Console.stdOut.writeln(sb.toString())
    }
    Console.stdOut.flush()
}

// SubscriberCount：当前控制器日志订阅者数量（与 #80 零锁短路判的 subs 同一个数）。
// 探针为 t_logs179 面而设（机制同 #114 的 Closed()）：没有它，"断连必须摘订阅"就只能 sleep+翻日志，
// 反向对照 NC 永远红不了。
public func SubscriberCount(): Int64 {
    return logSource.SubscriberCount()
}

public func Subscribe(): observable.Subscription<Event> {
    return logSource.Subscribe()
}

public func UnSubscribe(sub: observable.Subscription<Event>): Unit {
    logSource.UnSubscribe(sub)
}

public func Level(): LogLevelT {
    return levelFromOrd(levelRef.load())
}

public func SetLevel(newLevel: LogLevelT): Unit {
    levelRef.store(UInt32(LogLevelValue(newLevel)))
}

// ---------------------------------------------------------------------------
// 颜色控制
// ---------------------------------------------------------------------------

public func SetColors(enabled: Bool): Unit {
    colorsRef.store(enabled)
}

// 对齐 logrus isColored 的 EnvironmentOverrideColors 分支（text_formatter.go:117-130）：
// CLICOLOR_FORCE 只要被设置且不等于 "0" 就启用（空串也算）；CLICOLOR=="0" 只能关色，
// 而 Cangjie std 无 isatty、其余情形本就是关，故无需再读 CLICOLOR。
// 语义边界：探测结果进程内只算一次 ⇒ 启动后再 setenv("CLICOLOR_FORCE") 不会被观测到。
// 对齐 logrus（EnvironmentOverrideColors 也是 formatter 装配期读一次），且仓内无一处运行期改这个量
// （SetColors 走 colorsRef 那条独立通道，优先级更高，行为不变）。
public func ColorsEnabled(): Bool {
    if (colorsRef.load()) {
        return true
    }
    // 惰性求值一次后走纯原子读。竞态只是多个线程各算一遍同一个值，所以不引锁（红线①），
    // 也不用 CAS——缓存的是幂等结果，覆盖写无害。
    let cached = envColorRef.load()
    if (cached != 0) {
        return cached == 1
    }
    var resolved: UInt32 = 2
    if (let Some(v) <- getVariable("CLICOLOR_FORCE")) {
        if (v != "0") {
            resolved = 1
        }
    }
    envColorRef.store(resolved)
    return resolved == 1
}

// ---------------------------------------------------------------------------
// 时间戳：对照 mihomo logrus TimestampFormat "2006-01-02T15:04:05.000000000Z07:00"
// （纳秒精度 ISO8601 + 本地时区偏移；偏移为 0 时输出 Z）
// Cangjie DateTimeFormat 无 Z07:00 等价模式（O 仅 +hh），故手工拼装。
// ---------------------------------------------------------------------------

private func padTo(sb: StringBuilder, v: Int64, width: Int64): Unit {
    // 零装箱：位数用除法算出，前导补 "0"，末了走 StringBuilder 的原生整数 append。
    // 旧写法先 `v.toString()` 再按其长度补零，每条日志要装箱 9 次（撞红线①的逐条堆分配）；
    // 改写后输出逐字节相同（面 177A 在「瞬时 × 时区 × 纳秒」矩阵上对拍旧算法，bench95 亦为 0 差异）。
    // 域名内 v 非负：年月日时分秒与纳秒皆非负，时区偏移取过绝对值。
    var digits: Int64 = 1
    var t = v
    while (t >= 10) {
        t = t / 10
        digits += 1
    }
    var z = width - digits
    while (z > 0) {
        sb.append("0")
        z -= 1
    }
    sb.append(v)
}

public func FormatLogTimestamp(dt: DateTime): String {
    let sb = StringBuilder()
    padTo(sb, dt.year, 4)
    sb.append("-")
    padTo(sb, dt.monthValue, 2)
    sb.append("-")
    padTo(sb, dt.dayOfMonth, 2)
    sb.append("T")
    padTo(sb, dt.hour, 2)
    sb.append(":")
    padTo(sb, dt.minute, 2)
    sb.append(":")
    padTo(sb, dt.second, 2)
    sb.append(".")
    padTo(sb, dt.nanosecond, 9)
    let offMs = dt.zoneOffset.toMilliseconds()
    if (offMs == 0) {
        sb.append("Z")
    } else {
        let neg = offMs < 0
        let a = if (neg) { -offMs } else { offMs }
        sb.append(if (neg) { "-" } else { "+" })
        padTo(sb, a / 3600000, 2)
        sb.append(":")
        padTo(sb, (a % 3600000) / 60000, 2)
    }
    return sb.toString()
}

// ---------------------------------------------------------------------------
// 行构造：对照 logrus TextFormatter
//   非 TTY: time="..." level=info msg=...（msg 按 logrus needsQuoting 白名单加引号）
//   TTY:    \x1b[<color>m<LEVL>\x1b[0m[<ts>] <payload>
// ---------------------------------------------------------------------------

// logrus needsQuoting：非 [a-zA-Z0-9-._/@^+] 的任一字节即加引号（含空格、中文等）
private func needsQuoting(text: String): Bool {
    if (text.size == 0) {
        return true
    }
    for (b in text.toArray()) {
        let c = Int32(UInt8(b))
        let ok = (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) ||
            c == 45 || c == 46 || c == 95 || c == 47 || c == 64 || c == 94 || c == 43
        if (!ok) {
            return true
        }
    }
    return false
}

private func appendValue(sb: StringBuilder, text: String): Unit {
    if (!needsQuoting(text)) {
        sb.append(text)
        return
    }
    // 需要转义：按 Go %q（strconv.Quote）逐 rune 输出
    sb.append(GoQuote(text))
}

// logrus 颜色常量（text_formatter.go:17-20）：red=31 yellow=33 **blue=36** gray=37；
// InfoLevel 与 default 分支同为 blue(36)，debug/trace=gray(37)，warn=yellow(33)，
// error/fatal/panic=red(31)。levelText = 大写前 4 位（DEBU/INFO/WARN/ERRO）。
private func levelColorAndText(l: LogLevel): (Int64, String) {
    match (l) {
        case LogLevel.DEBUG =>
            return (37, "DEBU")
        case LogLevel.INFO =>
            return (36, "INFO")
        case LogLevel.WARNING =>
            return (33, "WARN")
        case LogLevel.ERROR =>
            return (31, "ERRO")
        case LogLevel.SILENT =>
            return (36, "SILE")
    }
}

// 对齐 logrus printColored 的消息段 `[%s]%s %-44s `（caller 恒空）：`]` 后一个空格、
// 消息去掉末尾单个换行、按字符数左对齐补足 44、末尾再固定一个空格（字段接在其后）。
private func appendColoredMessage(sb: StringBuilder, msg: String): Unit {
    let bytes = msg.toArray()
    var end = bytes.size
    if (end > 0 && bytes[end - 1] == 0x0a) {
        end -= 1
    }
    // Go 的 %-44s 按码点计宽，Cangjie String.size 是 UTF-8 字节数，故取码点数组长度
    let body = String.fromUtf8(bytes[0..end])
    sb.append(" ")
    sb.append(body)
    var n = Int64(body.toRuneArray().size)
    while (n < 44) {
        sb.append(" ")
        n += 1
    }
    sb.append(" ")
}

public func FormatEventLine(data: Event): String {
    if (ColorsEnabled()) {
        let (color, levelText) = levelColorAndText(data.LogLevel)
        let sb = StringBuilder()
        sb.append("\u{1b}[${color}m${levelText}\u{1b}[0m[${FormatLogTimestamp(DateTime.now())}]")
        appendColoredMessage(sb, data.Payload)
        return sb.toString()
    }
    let sb = StringBuilder()
    sb.append("time=\"")
    sb.append(FormatLogTimestamp(DateTime.now()))
    sb.append("\" level=")
    sb.append(data.LogLevel.toString())
    sb.append(" msg=")
    appendValue(sb, data.Payload)
    return sb.toString()
}

private func printLog(data: Event): Unit {
    if (LogLevelValue(data.LogLevel) < Int64(levelRef.load())) {
        return
    }
    // println 走缓冲写：重定向到文件时 tail 有延迟、进程被 kill 还会丢日志。
    // 上游 logrus 逐条直写 os.Stderr，这里用 Console.stdOut + 显式 flush 对齐。
    Console.stdOut.writeln(FormatEventLine(data))
    Console.stdOut.flush()
}

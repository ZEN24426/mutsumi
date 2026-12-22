package mutsumi_base.common.io

public class EOFException <: Exception {
    public init() {
        super("EOF")
    }

    public init(msg: String) {
        super(msg)
    }
}

// 对齐 Go io.ErrUnexpectedEOF：ReadFull/ReadAtLeast 中途 EOF 的部分读
public class ErrUnexpectedEOFException <: Exception {
    public init() {
        super("unexpected EOF")
    }
}

// 对齐 Go io.ErrShortBuffer：目标缓冲区空间不足
public class ErrShortBufferException <: Exception {
    public init() {
        super("short buffer")
    }
}

// Reader 契约（对齐 Go io.Reader）：
// Read 从数据流读取最多 length 字节写入 buffer[offset..offset+length)。
// 返回 (n, err)：
//   - n > 0 且 err == None：正常读取 n 字节
//   - n == 0 且 err == Some(EOFException)：流结束
//   - err 为其他异常：读错误
// 实现不应返回 (0, None)（无进展且无错误）。
public interface Reader {
    func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>)
}

// Writer 契约（对齐 Go io.Writer）：
// Write 将 buffer[offset..offset+length) 写入底层流，返回 (n, err)。
public interface Writer {
    func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>)
}

public interface Closer {
    func Close(): Unit
}

// ReadWriter：Go io.ReadWriter 的具名交集（Cangjie 不支持 A & B 作参数类型表达式，
// 接口为结构化类型，任何同时实现 Reader/Writer 的类型均可传入）。
public interface ReadWriter <: Reader & Writer {
}

// 对齐 Go io.ReadAtLeast：至少读取 min 字节。
// 不足 min 时：有部分读且遇 EOF → ErrUnexpectedEOFException；否则返回底层错误。
public func ReadAtLeast(reader: Reader, buffer: Array<Byte>, offset: Int64, min: Int64): (Int64, Option<Exception>) {
    if (min < 0) {
        throw IllegalArgumentException("io: negative min")
    }
    if (buffer.size - offset < min) {
        return (0, Some(ErrShortBufferException()))
    }
    var total: Int64 = 0
    var lastErr: Option<Exception> = None
    while (total < min && lastErr.isNone()) {
        let (n, err) = reader.Read(buffer, offset + total, buffer.size - offset - total)
        if (n < 0) {
            return (total, Some(EOFException("reader returned negative count")))
        }
        total += n
        lastErr = err
        if (n == 0 && err.isNone()) {
            break // 防御：无进展且无错误，避免死循环
        }
    }
    if (total >= min) {
        return (total, None)
    }
    match (lastErr) {
        case Some(e) =>
            if (total > 0 && e is EOFException) {
                return (total, Some(ErrUnexpectedEOFException()))
            }
            return (total, Some(e))
        case None =>
            if (total > 0) {
                return (total, Some(ErrUnexpectedEOFException()))
            }
            return (total, Some(EOFException()))
    }
}

// 对齐 Go io.ReadFull：读满 length 字节到 buffer[offset..offset+length)。
// 读完前遇 EOF：0 字节 → EOFException；部分读 → ErrUnexpectedEOFException。
public func ReadFull(reader: Reader, buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
    if (length < 0) {
        throw IllegalArgumentException("io: negative length")
    }
    if (buffer.size - offset < length) {
        return (0, Some(ErrShortBufferException()))
    }
    var total: Int64 = 0
    var lastErr: Option<Exception> = None
    while (total < length && lastErr.isNone()) {
        let (n, err) = reader.Read(buffer, offset + total, length - total)
        if (n < 0) {
            return (total, Some(EOFException("reader returned negative count")))
        }
        total += n
        lastErr = err
        if (n == 0 && err.isNone()) {
            break // 防御：无进展且无错误，避免死循环
        }
    }
    if (total >= length) {
        return (total, None)
    }
    match (lastErr) {
        case Some(e) =>
            if (total > 0 && e is EOFException) {
                return (total, Some(ErrUnexpectedEOFException()))
            }
            return (total, Some(e))
        case None =>
            if (total > 0) {
                return (total, Some(ErrUnexpectedEOFException()))
            }
            return (total, Some(EOFException()))
    }
}

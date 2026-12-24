package mutsumi_base.common.net

import mutsumi_base.common.buf
import mutsumi_base.common.utils

public interface WriteCloser <: Closer {
    func CloseWrite(): Unit
}

public interface EarlyConn {
    func NeedHandshake(): Bool
}

public func NeedHandshake(conn: Any): Bool {
    match (conn as EarlyConn) {
        case Some(ec) =>
            return ec.NeedHandshake()
        case None =>
            return false
    }
}

// NewDeadlineConn 已移至 deadline.cj（真实现：读超时包装）。

func closeWrite(writer: Closer): Unit {
    match (writer as WriteCloser) {
        case Some(c) =>
            c.CloseWrite()
        case None =>
            writer.Close()
    }
}

// Copy 将 src 的数据持续拷贝到 dst，直到 src 返回 EOF。
// 返回 (拷贝字节数, 错误)：EOF 为正常结束（err == None），
// 非_EOF 读错误或写错误经 err 返回。
// 缓冲整条连接只取一次，循环内 Reset 复用，finally 归还池中；
// 写侧可能短写，故必须把缓冲写空再进下一轮，否则尾部字节会被 Reset 丢掉。
public func Copy(dst: Writer, src: Reader): (Int64, Option<Exception>) {
    var total: Int64 = 0
    var retErr: Option<Exception> = None
    let buffer = buf.NewRelay()
    try {
        while (true) {
            buffer.Reset()
            let (n, rerr) = buffer.ReadOnceFrom(src)
            if (n > 0) {
                while (buffer.Len() > 0) {
                    let (m, werr) = buffer.WriteTo(dst)
                    total += m
                    if (werr.isSome()) {
                        return (total, werr)
                    }
                    if (m <= 0) {
                        return (total, Some(Exception("net: Copy 写侧无进展")))
                    }
                }
            }
            if (n <= 0) {
                // 源结束：EOF 正常，其余错误上抛
                match (rerr) {
                    case Some(e) =>
                        if (!(e is EOFException)) {
                            retErr = Some(e)
                        }
                    case None => ()
                }
                break
            }
        }
    } finally {
        buffer.Release()
    }
    return (total, retErr)
}

public func Relay(leftConn: Conn, rightConn: Conn): Unit {
    let wg = utils.WaitGroup()
    wg.Add(1)
    spawn {
        try {
            let (_, err) = CopyDir(leftConn, rightConn)
            if (err.isSome()) {
                throw err.getOrThrow()
            }
            closeWrite(leftConn)
        } catch (e: Exception) {
            try {
                leftConn.Close()
            } catch (e2: Exception) {
                let _ = 1
            }
        }
        wg.Done()
    }
    try {
        let (_, err) = CopyDir(rightConn, leftConn)
        if (err.isSome()) {
            throw err.getOrThrow()
        }
        closeWrite(rightConn)
    } catch (e: Exception) {
        try {
            rightConn.Close()
        } catch (e2: Exception) {
            let _ = 1
        }
    }
    wg.Wait()
    try {
        leftConn.Close()
    } catch (e: Exception) {
        let _ = 1
    }
    try {
        rightConn.Close()
    } catch (e: Exception) {
        let _ = 1
    }
}

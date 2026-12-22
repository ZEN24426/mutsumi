package mutsumi_proto.transport.shadowtls

// 对照 mihomo transport/shadowtls v1/v2（client.go + v2.go + protocol.go）：
// v1：真实 TLS 握手（上游强制 TLS1.2 上限）后**裸转**，无记录框架；
// v2：握手期客户端 HMAC-SHA1(password) 覆盖"从网络读到的密文"、服务端覆盖
//   "写出的密文"；握手结束后两侧都改用明文"假 TLS 记录"（23 03 03 <len>），
//   客户端首条记录再前置 8 字节 HMAC，服务端按 current/previous 校验后剥掉。
// 差异：[-] v3（需 ClientHello sessionID 注入/服务端 TLS1.3 随机钩子）；
//   ALPN 由调用方配置。服务端侧的中继模型（handshake.dest / fallback /
//   authenticatedConn）见 server.cj + protocol.cj。

import std.sync.Mutex

import mutsumi_base.common.crypto.HMAC
import mutsumi_base.common.net
import mutsumi_base.common.sha1.SHA1

func hmacKey(password: String): HMAC {
    return HMAC(SHA1(), password.toArray())
}

// HashReadConn：握手期间统计读到字节的 HMAC（客户端侧挂在内层 conn 上）。
// Sum8() 只能取一次：本仓 HMAC.sum() 走 Digest.finish()，取完即重置流状态。
public class HashReadConn <: net.Conn {
    private let conn: net.Conn
    private let mac: HMAC
    private let mux: Mutex

    public init(conn: net.Conn, password: String) {
        this.conn = conn
        this.mac = hmacKey(password)
        this.mux = Mutex()
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let (n, e) = conn.Read(b, offset, length)
        if (n > 0) {
            mux.lock()
            try {
                mac.write(b[offset..(offset + n)])
            } finally {
                mux.unlock()
            }
        }
        return (n, e)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(b, offset, length)
    }

    public func Sum8(): Array<Byte> {
        mux.lock()
        try {
            let s = mac.sum()
            let out = Array<Byte>(8, repeat: 0)
            out[0..8] = s[0..8]
            return out
        } finally {
            mux.unlock()
        }
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// HashWriteConn：握手期间统计写出字节的 HMAC（服务端侧挂在内层 conn 上）。
// 对齐 v2.go:39-79：Write 全程持锁（上游把 c.mu 锁在底层 Write 外面），
// lastSum 只在"已经写过内容"时更新为**本次写之前**的 sum；Fallback() 停止哈希
// （上游把 hmac 置 nil），此后 Sums() 的 current 为空。
//
// 差异（坑）：Go 的 hash.Hash.Sum 是**非破坏性**的，服务端每收到一条 app-data 帧
// 都要重新取一次 current；本仓 HMAC.sum() 走 Digest.finish()，**取完即重置**，
// 第二次 sum 就与流状态无关了（Sums() 每次都得重新计算，实测第二次即失配）。
// 因此这里改为"缓存握手期写出的全部字节 + 按需重算 HMAC"：握手数据量只有几 KB，
// 且 Fallback/Stop 之后不再统计，成本与内存都可接受，语义与上游逐字对齐。
public class HashWriteConn <: net.Conn {
    private let conn: net.Conn
    private let mux: Mutex
    private let password: String
    private var stopped: Bool = false
    private var hashing: Bool = true
    private var hasContent: Bool = false
    private var buf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var prevLen: Int64 = 0

    public init(conn: net.Conn, password: String) {
        this.conn = conn
        this.password = password
        this.mux = Mutex()
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        mux.lock()
        try {
            // Stop() 之后**一个字节都不再写到客户端**：握手判定完成后，数据面
            // 由 ShadowConn 接管，伪装站点的残留响应若继续写出会污染假记录流。
            // 同锁检查也让"停止"与数据面的首帧写入严格有序。
            if (stopped) {
                return (0, Some(net.ErrClosedException()))
            }
            let (n, e) = conn.Write(b, offset, length)
            if (hashing && n > 0) {
                if (hasContent) {
                    prevLen = buf.size
                }
                let grown = Array<Byte>(buf.size + n, repeat: 0)
                grown[0..buf.size] = buf[0..buf.size]
                grown[buf.size..grown.size] = b[offset..(offset + n)]
                buf = grown
                hasContent = true
            }
            return (n, e)
        } finally {
            mux.unlock()
        }
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Read(b, offset, length)
    }

    // sumLocked：前 len 个写出字节的 HMAC-SHA1 前 8 字节（调用方持锁）。
    func sumLocked(len: Int64): Array<Byte> {
        let m = hmacKey(password)
        if (len > 0) {
            m.write(buf[0..len])
        }
        let s = m.sum()
        let out = Array<Byte>(8, repeat: 0)
        out[0..8] = s[0..8]
        return out
    }

    // Sums：v2.go:65-73 的 (current, previous, hasContent)，三值同锁取出。
    public func Sums(): (Array<Byte>, Array<Byte>, Bool) {
        mux.lock()
        try {
            let current = if (hashing) {
                sumLocked(buf.size)
            } else {
                Array<Byte>(0, repeat: 0)
            }
            let previous = if (prevLen > 0) {
                sumLocked(prevLen)
            } else {
                Array<Byte>(0, repeat: 0)
            }
            return (current, previous, hasContent)
        } finally {
            mux.unlock()
        }
    }

    // Fallback：v2.go:75-79，判定为真实 TLS 客户端后停止统计（lastSum 仍保留，
    // 与上游一样只把 hmac 置 nil）。
    public func Fallback(): Unit {
        mux.lock()
        hashing = false
        mux.unlock()
    }

    // Stop：本仓新增（cjnative 语义）。Go 侧靠 conn.Close() 打断仍在阻塞读伪装
    // 站点的 io.Copy goroutine，仓颉 cjnative 的阻塞 read 不会被同进程 Close 唤醒，
    // 于是握手结束后那个 goroutine 既关不掉也不能再往客户端写。Stop 让它的下一次
    // Write 直接失败（net.Copy 随即返回），数据面接手时不会与残留响应交错。
    public func Stop(): Unit {
        mux.lock()
        stopped = true
        // 握手已结束，统计缓存不再有用，立刻释放
        buf = Array<Byte>(0, repeat: 0)
        prevLen = 0
        mux.unlock()
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

// ===== 假 TLS 记录框架（对齐上游 protocol.go:11-28 + v2.go:81-180）=====
//
// 握手结束后 shadow-tls **不再使用 TLS**：两侧都把载荷塞进
// "23 03 03 <len16>" 形状的明文假记录，读侧剥 5 字节头。
// 客户端首条记录再前置 8 字节 HMAC（= 握手期从服务端读到的全部字节的
// HMAC-SHA1 前 8 字节）；服务端用自己"写出"的 current/previous 校验，
// 命中即剥掉这 8 字节，之后不再带前缀。
// v1 完全没有框架（上游 client.go:102-106 直接返回裸 conn）。

let stlsHeaderSize: Int64 = 5

let stlsApplicationData: Byte = UInt8(23)

let stlsMaxPlaintext: Int64 = 16384

func stlsReadAll(conn: net.Conn, b: Array<Byte>, offset: Int64,
    length: Int64): (Int64, Option<Exception>) {
    var off = offset
    let end = offset + length
    while (off < end) {
        let (n, e) = conn.Read(b, off, end - off)
        if (e.isSome()) {
            return (off - offset, e)
        }
        if (n <= 0) {
            return (off - offset, Some(Exception("shadow-tls: short read")))
        }
        off += n
    }
    return (length, None)
}

// 一条逻辑写 = 若干条假记录；prefix 只挂在最前（上游 clientConn.Write 把
// sum8 与 p 合成一次 shadowConn.Write，所以 8+len 跨记录时前缀落在首条）。
func stlsFrameWrite(conn: net.Conn, b: Array<Byte>, offset: Int64,
    length: Int64, prefix: Array<Byte>): (Int64, Option<Exception>) {
    let total = prefix.size + length
    if (total == 0) {
        let hdr = Array<Byte>(stlsHeaderSize, repeat: 0)
        hdr[0] = stlsApplicationData
        hdr[1] = UInt8(3)
        hdr[2] = UInt8(3)
        let (_, e) = writeAll(conn, hdr, 0, hdr.size)
        return (0, e)
    }
    let buf = Array<Byte>(total, repeat: 0)
    if (prefix.size > 0) {
        buf[0..prefix.size] = prefix[0..prefix.size]
    }
    buf[prefix.size..total] = b[offset..(offset + length)]
    var pos: Int64 = 0
    while (pos < total) {
        let n = if (total - pos > stlsMaxPlaintext) { stlsMaxPlaintext } else { total - pos }
        let frame = Array<Byte>(stlsHeaderSize + n, repeat: 0)
        frame[0] = stlsApplicationData
        frame[1] = UInt8(3)
        frame[2] = UInt8(3)
        frame[3] = UInt8((n >> 8) & 0xff)
        frame[4] = UInt8(n & 0xff)
        frame[stlsHeaderSize..frame.size] = buf[pos..(pos + n)]
        let (_, e) = writeAll(conn, frame, 0, frame.size)
        if (e.isSome()) {
            let done = pos - prefix.size
            return (if (done > 0) { done } else { 0 }, e)
        }
        pos += n
    }
    return (length, None)
}

// ShadowRecordReader：假记录读侧，按流语义吐出明文载荷。
public class ShadowRecordReader {
    private var buf: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var off: Int64 = 0

    // 读一整条记录（5 字节头 + 长度）的载荷；类型非 23 即对端没在说 shadow-tls。
    public func NextRecord(conn: net.Conn): (Array<Byte>, Option<Exception>) {
        let empty = Array<Byte>(0, repeat: 0)
        let hdr = Array<Byte>(stlsHeaderSize, repeat: 0)
        let (_, e0) = stlsReadAll(conn, hdr, 0, stlsHeaderSize)
        if (e0.isSome()) {
            return (empty, e0)
        }
        if (hdr[0] != stlsApplicationData) {
            return (empty, Some(Exception(
                "shadow-tls: unexpected TLS record type: ${Int64(hdr[0])}")))
        }
        let length = (Int64(hdr[3]) << 8) | Int64(hdr[4])
        let payload = Array<Byte>(length, repeat: 0)
        if (length > 0) {
            let (_, e1) = stlsReadAll(conn, payload, 0, length)
            if (e1.isSome()) {
                return (empty, e1)
            }
        }
        return (payload, None)
    }

    public func Read(conn: net.Conn, b: Array<Byte>, offset: Int64,
        length: Int64): (Int64, Option<Exception>) {
        // 空记录（上游 shadowConn 允许 0 长度载荷）直接跳过，不返回 0 让上层空转
        while (off >= buf.size) {
            let (payload, e) = NextRecord(conn)
            if (e.isSome()) {
                return (0, e)
            }
            buf = payload
            off = 0
        }
        let n = if (length < buf.size - off) { length } else { buf.size - off }
        b[offset..(offset + n)] = buf[off..(off + n)]
        off += n
        return (n, None)
    }
}

// ShadowTLSClientConn：客户端握手后的数据面。构造时传**原始 conn**而不是
// TLS conn——TLS 只负责握手（并借此让 HashReadConn 统计出 HMAC），
// 握手后按上游一样走明文假记录。
public class ShadowTLSClientConn <: net.Conn {
    private let conn: net.Conn
    private let sum8: Array<Byte>
    private let framed: Bool
    private let mux: Mutex
    private let reader = ShadowRecordReader()
    private var sent: Bool = false

    public init(conn: net.Conn, sum8: Array<Byte>, version: Int64) {
        this.conn = conn
        this.sum8 = sum8
        this.framed = version >= 2
        this.mux = Mutex()
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (!framed) {
            return conn.Write(b, offset, length)
        }
        mux.lock()
        try {
            var prefix = Array<Byte>(0, repeat: 0)
            if (!sent) {
                sent = true
                if (sum8.size == 8) {
                    prefix = sum8
                }
            }
            return stlsFrameWrite(conn, b, offset, length, prefix)
        } finally {
            mux.unlock()
        }
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (!framed) {
            return conn.Read(b, offset, length)
        }
        return reader.Read(conn, b, offset, length)
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

func writeAll(conn: net.Conn, b: Array<Byte>, offset: Int64,
    length: Int64): (Int64, Option<Exception>) {
    var off = offset
    let end = offset + length
    while (off < end) {
        let (n, e) = conn.Write(b, off, end - off)
        if (e.isSome()) {
            return (off - offset, e)
        }
        if (n <= 0) {
            return (off - offset, Some(Exception("shadow-tls: short write")))
        }
        off += n
    }
    return (length, None)
}
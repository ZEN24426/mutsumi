package mutsumi_proto.transport.shadowtls

// 对照 mihomo transport/shadowtls/v3.go + server.go 的 relayV3Handshake
// （v1.19.35 全量）：v3 的**逐记录 HMAC 链**。
//
// v3 与 v1/v2 的根本差别：握手不再是"真 TLS 会话 + 前缀命中"，而是
//   - 客户端把 4 字节 HMAC-SHA1(password) 写进 ClientHello 的 session_id 尾部
//     （服务端靠它认人，见 StlsVerifyClientHello）；
//   - 伪装站点返回的 ServerHello 里的 server_random 派生两把钥匙：
//     kdf = SHA256(password||serverRandom) 用于 XOR，
//     HMAC-SHA1(password) 以 serverRandom 播种用于逐记录校验；
//   - 握手期服务端把伪装站点的 app-data 记录 XOR 后**改写长度**再发给客户端，
//     直到客户端发来一条 HMAC 对得上的 app-data 记录（= 握手完成，载荷即 request）；
//   - 数据面是 verifiedConn：明文假记录，但每条带 4 字节 HMAC，读侧逐条核验，
//     写侧链式累加。
//
// 上游同一文件里的客户端侧（generateSessionID / streamWrapper）也在此一并移植，
// 出站接线见批 154-H。

import std.sync.Mutex

import mutsumi_base.common.crypto.{cryptoRand, HMAC, SHA256}
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.sha1.SHA1
import mutsumi_base.common.utils.HexEncode

// v3.go:14（tlsHMACHeaderSize；hmacSize/headerSize/maxTLSPlaintext 复用上游同名常量）
let stlsTlsHMACHeaderSize: Int64 = 9

// hmacReset 的 side 实参（Go 源码里的 'C' / 'S'）
let stlsSideByteClient: Byte = UInt8(67)

let stlsSideByteServer: Byte = UInt8(83)

// relayV3Handshake 里 resetVerify 回调的类型（对齐 Go 的 func()）。
public type StlsReset = () -> Unit

func stlsHmacSha1(password: String): HMAC {
    return HMAC(SHA1(), password.toArray())
}

// 与上游 hash.Hash 用法的唯一差异：Go 的 Sum 是**非破坏性**的，本仓 HMAC.sum() 会把
// 本次 inner 永久累加进 outer。v3 的链子要在"write → Sum → 继续 write"上反复取摘要，
// 所以一律走 sumKeep()。
func stlsMac4(h: HMAC): Array<Byte> {
    let full = h.sumKeep()
    return full[0..stlsHmacSize]
}

func stlsTimeoutError(e: Exception): Bool {
    return e is net.NetTimeoutException || e.message.contains("i/o timeout")
}

// ===== 客户端侧（v3.go:17-99）=====

// StlsGenerateSessionID：v3.go:17-36。
// clientHello 是**去掉 5 字节 TLS 记录头**的 ClientHello 消息（Go 的
// tls.Config.SessionIDGenerator 收到的正是这一形态）：
//
//	1(type)+3(len)+2(version)+32(random)+1(sidLen) = 39 → session_id 起点
//
// 先填 28 字节随机 + 4 字节 0，再把 HMAC-SHA1(password) 的前 4 字节盖到最后。
public func StlsGenerateSessionID(password: String, clientHello: Array<Byte>,
    sessionID: Array<Byte>): Option<Exception> {
    let sessionIDStart: Int64 = 1 + 3 + 2 + stlsTlsRandomSize + 1
    if (clientHello.size < sessionIDStart + stlsTlsSessionIDSize ||
        sessionID.size < stlsTlsSessionIDSize) {
        return Some(Exception("shadow-tls: unexpected ClientHello length"))
    }
    let rnd = cryptoRand(stlsTlsSessionIDSize - stlsHmacSize)
    sessionID[0..(stlsTlsSessionIDSize - stlsHmacSize)] =
        rnd[0..(stlsTlsSessionIDSize - stlsHmacSize)]
    sessionID[(stlsTlsSessionIDSize - stlsHmacSize)..stlsTlsSessionIDSize] = Array<Byte>(
        stlsHmacSize, repeat: 0)
    let h = stlsHmacSha1(password)
    h.write(clientHello[0..sessionIDStart])
    h.write(sessionID[0..stlsTlsSessionIDSize])
    h.write(clientHello[(sessionIDStart + stlsTlsSessionIDSize)..clientHello.size])
    let mac = stlsMac4(h)
    sessionID[(stlsTlsSessionIDSize - stlsHmacSize)..stlsTlsSessionIDSize] =
        mac[0..stlsHmacSize]
    return None
}

// StlsStreamWrapper：v3.go:38-99。客户端数据面：读侧对每条 app-data 记录核验
// HMAC、XOR 解掩码并重排成合法 TLS 记录；握手期首条 ServerHello 播种链子。
public class StlsStreamWrapper <: net.Conn {
    private let conn: net.Conn
    private let password: String
    private let mux: Mutex
    private var pending: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var serverRandom: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var readHMAC: Option<HMAC> = None
    private var readHMACKey: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var isTLS13: Bool = false
    private var authorized: Bool = false

    public init(conn: net.Conn, password: String) {
        this.conn = conn
        this.password = password
        this.mux = Mutex()
    }

    // Authorized：v3.go:53-55 的 (isTLS13, authorized)（serverRandom 另有取法）。
    public func Authorized(): (Bool, Bool) {
        mux.lock()
        try {
            return (isTLS13, authorized)
        } finally {
            mux.unlock()
        }
    }

    public func ServerRandom(): Array<Byte> {
        mux.lock()
        try {
            return serverRandom
        } finally {
            mux.unlock()
        }
    }

    // ReadHMAC：v3.go:53 四元组里最后那一项（newVerifiedConn 的 hmacIgnore）。
    // 交接后 verifiedConn 靠它把"握手期残留的票证记录"逐条吃掉；链子只在
    // **经过本 wrapper 的读**时前进，所以调用方必须在握手结束后立刻取走，
    // 既不能再读也不能把 wrapper 丢弃后重开一条读路。
    public func ReadHMAC(): Option<HMAC> {
        mux.lock()
        try {
            return readHMAC
        } finally {
            mux.unlock()
        }
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        mux.lock()
        try {
            if (pending.size > 0) {
                return (readPendingLocked(b, offset, length), None)
            }
            let (frame, e) = ReadFrame(conn)
            if (e.isSome()) {
                return (0, e)
            }
            var out = frame
            if (Int64(frame[0]) == stlsHandshake) {
                // 与服务端一致：只在**首条** ServerHello 播种，避免 HelloRetryRequest
                // 让两侧链子错开（v3.go:67-68 的注释）。
                if (frame.size >= stlsServerRandomIndex + stlsTlsRandomSize &&
                    Int64(frame[stlsHeaderSize]) == stlsServerHello && readHMAC.isNone()) {
                    let sr = Array<Byte>(stlsTlsRandomSize, repeat: 0)
                    sr[0..stlsTlsRandomSize] = frame[stlsServerRandomIndex..(
                        stlsServerRandomIndex + stlsTlsRandomSize)]
                    serverRandom = sr
                    let h = stlsHmacSha1(password)
                    h.write(sr)
                    readHMAC = Some(h)
                    readHMACKey = StlsKdf(password, sr)
                    isTLS13 = IsServerHelloSupportTLS13(frame)
                    authorized = !isTLS13
                }
            } else if (frame[0] == stlsApplicationData) {
                authorized = false
                match (readHMAC) {
                    case Some(h) =>
                        if (frame.size > stlsTlsHMACHeaderSize) {
                            h.write(frame[stlsTlsHMACHeaderSize..frame.size])
                            let mac = stlsMac4(h)
                            if (!byteEq(mac, 0, frame, stlsHeaderSize, stlsHmacSize)) {
                                return (0, Some(Exception(
                                    "shadow-tls v3: HMAC mismatch, possible data corruption")))
                            }
                            StlsXorSlice(frame, stlsTlsHMACHeaderSize, readHMACKey)
                            // 上游用"把 5 字节头挪到 MAC 位置再切 4 字节"的技巧得到
                            // (23 03 3 <payloadLen>) + payload；这里直接构造同形记录。
                            let payloadLen = frame.size - stlsTlsHMACHeaderSize
                            let rebuilt = Array<Byte>(stlsHeaderSize + payloadLen, repeat: 0)
                            rebuilt[0] = stlsApplicationData
                            rebuilt[1] = UInt8(3)
                            rebuilt[2] = UInt8(3)
                            rebuilt[3] = UInt8((payloadLen >> 8) & 0xff)
                            rebuilt[4] = UInt8(payloadLen & 0xff)
                            rebuilt[stlsHeaderSize..rebuilt.size] = frame[
                                stlsTlsHMACHeaderSize..frame.size]
                            out = rebuilt
                            authorized = true
                        }
                    case None =>
                        ()
                }
            }
            pending = out
            return (readPendingLocked(b, offset, length), None)
        } finally {
            mux.unlock()
        }
    }

    func readPendingLocked(b: Array<Byte>, offset: Int64, length: Int64): Int64 {
        let n = if (length < pending.size) { length } else { pending.size }
        b[offset..(offset + n)] = pending[0..n]
        pending = pending[n..pending.size]
        return n
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Write(b, offset, length)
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

// ===== 服务端数据面（v3.go:101-221）=====

// StlsVerifiedConn：newVerifiedConn。读侧逐记录核验 HMAC，写侧链式补 4 字节 MAC。
public class StlsVerifiedConn <: net.Conn {
    private let conn: net.Conn
    private let writeMux: Mutex
    private let hmacAdd: HMAC
    private let hmacVerify: HMAC
    private var hmacIgnore: Option<HMAC>
    private var pending: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var readBuffer: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var readOffset: Int64 = 0

    public init(conn: net.Conn, hmacAdd: HMAC, hmacVerify: HMAC,
        hmacIgnore: Option<HMAC>) {
        this.conn = conn
        this.hmacAdd = hmacAdd
        this.hmacVerify = hmacVerify
        this.hmacIgnore = hmacIgnore
        this.writeMux = Mutex()
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (pending.size > 0) {
            return (readPendingLocked(b, offset, length), None)
        }
        while (true) {
            let (frame, e) = readRecord()
            if (e.isSome()) {
                let ex = e.getOrThrow()
                // 读截止只打断"这一次 Read"，不算协议错误，更不能去发 alert
                // （上游 errors.As(net.Error) && Timeout() 分支）。
                if (stlsTimeoutError(ex)) {
                    return (0, e)
                }
                StlsSendAlert(conn)
                return (0, e)
            }
            if (Int64(frame[0]) == stlsAlert) {
                return (0, Some(Exception(
                    "shadow-tls: remote alert: ${net.ErrClosedException().message}")))
            }
            if (frame[0] == stlsApplicationData) {
                match (hmacIgnore) {
                    case Some(ignore) =>
                        if (StlsVerifyApplicationData(frame, ignore, false)) {
                            continue
                        }
                        hmacIgnore = None
                    case None =>
                        ()
                }
                if (!StlsVerifyApplicationData(frame, hmacVerify, true)) {
                    StlsSendAlert(conn)
                    return (0, Some(Exception(
                        "shadow-tls: application data verification failed")))
                }
                pending = frame[stlsTlsHMACHeaderSize..frame.size]
                return (readPendingLocked(b, offset, length), None)
            }
            StlsSendAlert(conn)
            return (0, Some(Exception(
                "shadow-tls: unexpected TLS record type: ${Int64(frame[0])}")))
        }
        throw IllegalStateException("unreachable")
    }

    // readRecord：v3.go:158-183。**保留半条记录**，这样读截止只打断当前这次读，
    // 已到手的前缀不会丢（cjnative 的 deadline 语义下这是必须的）。
    func readRecord(): (Array<Byte>, Option<Exception>) {
        if (readBuffer.size == 0) {
            readBuffer = Array<Byte>(stlsHeaderSize, repeat: 0)
        }
        if (readOffset < stlsHeaderSize) {
            let (n, e) = io.ReadFull(conn, readBuffer, readOffset, stlsHeaderSize - readOffset)
            readOffset += n
            if (e.isSome()) {
                return (Array<Byte>(0, repeat: 0), e)
            }
            let length = be16(readBuffer, 3)
            let full = Array<Byte>(stlsHeaderSize + length, repeat: 0)
            full[0..stlsHeaderSize] = readBuffer[0..stlsHeaderSize]
            readBuffer = full
        }
        if (readOffset < readBuffer.size) {
            let (n, e) = io.ReadFull(conn, readBuffer, readOffset,
                readBuffer.size - readOffset)
            readOffset += n
            if (e.isSome()) {
                return (Array<Byte>(0, repeat: 0), e)
            }
        }
        let frame = readBuffer
        readBuffer = Array<Byte>(0, repeat: 0)
        readOffset = 0
        return (frame, None)
    }

    func readPendingLocked(b: Array<Byte>, offset: Int64, length: Int64): Int64 {
        let n = if (length < pending.size) { length } else { pending.size }
        b[offset..(offset + n)] = pending[0..n]
        pending = pending[n..pending.size]
        return n
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        writeMux.lock()
        try {
            var done: Int64 = 0
            while (done < length) {
                let n = if (length - done > stlsMaxPlaintext) {
                    stlsMaxPlaintext
                } else {
                    length - done
                }
                let e = writeRecord(b, offset + done, n)
                if (e.isSome()) {
                    return (done, e)
                }
                done += n
            }
            return (length, None)
        } finally {
            writeMux.unlock()
        }
    }

    // writeRecord：v3.go:208-219。头是 9 字节（23 03 3 <len=4+payload> 再跟 4 字节 MAC）。
    func writeRecord(b: Array<Byte>, off: Int64, len: Int64): Option<Exception> {
        let header = Array<Byte>(stlsTlsHMACHeaderSize, repeat: 0)
        header[0] = stlsApplicationData
        header[1] = UInt8(3)
        header[2] = UInt8(3)
        let wire = stlsHmacSize + len
        header[3] = UInt8((wire >> 8) & 0xff)
        header[4] = UInt8(wire & 0xff)
        hmacAdd.write(b[off..(off + len)])
        let mac = stlsMac4(hmacAdd)
        hmacAdd.write(mac)
        header[stlsHeaderSize..stlsTlsHMACHeaderSize] = mac[0..stlsHmacSize]
        let buf = Array<Byte>(stlsTlsHMACHeaderSize + len, repeat: 0)
        buf[0..stlsTlsHMACHeaderSize] = header[0..stlsTlsHMACHeaderSize]
        buf[stlsTlsHMACHeaderSize..buf.size] = b[off..(off + len)]
        let (_, e) = writeAll(conn, buf, 0, buf.size)
        return e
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

    public func Upstream(): Any {
        return conn
    }
}

// ===== 核验/中继原语（v3.go:223-331）=====

// StlsVerifyApplicationData：v3.go:223-233。update=false 只核验不推进链
// （hmacIgnore 那"一次性忽略"就用它）。
public func StlsVerifyApplicationData(frame: Array<Byte>, h: HMAC,
    update: Bool): Bool {
    if (frame.size < stlsTlsHMACHeaderSize || frame[0] != stlsApplicationData ||
        frame[1] != UInt8(3) || frame[2] != UInt8(3)) {
        return false
    }
    h.write(frame[stlsTlsHMACHeaderSize..frame.size])
    let mac = stlsMac4(h)
    if (update) {
        h.write(mac)
    }
    return byteEq(frame, stlsHeaderSize, mac, 0, stlsHmacSize)
}

// StlsVerifyClientHello：v3.go:235-258。
// v3 的"认人"完全靠 session_id 尾部那 4 字节 HMAC：密码不对就是 mismatch，
// 服务端随即把这条连接当普通 TLS 客户端裸中继出去（relayFallback）。
public func StlsVerifyClientHello(frame: Array<Byte>,
    users: Array<StlsUser>): (Option<StlsUser>, Option<Exception>) {
    let minLength: Int64 = stlsHeaderSize + 1 + 3 + 2 + stlsTlsRandomSize + 1 +
        stlsTlsSessionIDSize
    let hmacIndex: Int64 = stlsSessionIDLengthIndex + 1 + stlsTlsSessionIDSize - stlsHmacSize
    if (frame.size < minLength) {
        return (None, unexpectedEof())
    }
    if (Int64(frame[0]) != stlsHandshake || Int64(frame[stlsHeaderSize]) != stlsClientHello) {
        return (None, Some(Exception("shadow-tls: unexpected ClientHello record")))
    }
    if (Int64(frame[stlsSessionIDLengthIndex]) != stlsTlsSessionIDSize) {
        return (None, Some(Exception("shadow-tls: unexpected session ID length")))
    }
    let zeros = Array<Byte>(4, repeat: 0)
    for (user in users) {
        let h = stlsHmacSha1(user.Password)
        h.write(frame[stlsHeaderSize..hmacIndex])
        h.write(zeros)
        h.write(frame[(hmacIndex + stlsHmacSize)..frame.size])
        let mac = stlsMac4(h)
        if (byteEq(frame, hmacIndex, mac, 0, stlsHmacSize)) {
            return (Some(user), None)
        }
    }
    return (None, Some(Exception("shadow-tls: ClientHello HMAC mismatch")))
}

// StlsCopyByFrameUntilHMACMatches：v3.go:260-281。客户端→伪装站点方向逐帧中继，
// 遇到"载荷 HMAC 对得上"的 app-data 记录即握手完成，返回其载荷。
public func StlsCopyByFrameUntilHMACMatches(clientConn: io.Reader,
    handshakeConn: net.Conn, hmacVerify: HMAC,
    resetVerify: StlsReset): (Array<Byte>, Option<Exception>) {
    while (true) {
        let (frame, e) = ReadFrame(clientConn)
        if (e.isSome()) {
            return (Array<Byte>(0, repeat: 0), Some(Exception(
                "shadow-tls: read client record: ${e.getOrThrow().message}")))
        }
        if (frame.size > stlsTlsHMACHeaderSize && frame[0] == stlsApplicationData) {
            resetVerify()
            hmacVerify.write(frame[stlsTlsHMACHeaderSize..frame.size])
            let mac = stlsMac4(hmacVerify)
            if (byteEq(mac, 0, frame, stlsHeaderSize, stlsHmacSize)) {
                // 命中后把链子推到"payload + 这 4 字节 MAC"，数据面（同一个
                // hmacVerify 实例）才接得上。
                resetVerify()
                hmacVerify.write(frame[stlsTlsHMACHeaderSize..frame.size])
                hmacVerify.write(frame[stlsHeaderSize..stlsTlsHMACHeaderSize])
                return (frame[stlsTlsHMACHeaderSize..frame.size], None)
            }
        }
        let (_, we) = writeAll(handshakeConn, frame, 0, frame.size)
        if (we.isSome()) {
            return (Array<Byte>(0, repeat: 0), Some(Exception(
                "shadow-tls: write client record: ${we.getOrThrow().message}")))
        }
    }
    throw IllegalStateException("unreachable")
}

// StlsCopyByFrameWithModification：v3.go:283-304。伪装站点→客户端方向：
// app-data 记录 XOR 掩码后把长度改写为 +4（补上 MAC），其余记录原样转发。
public func StlsCopyByFrameWithModification(serverConn: io.Reader,
    clientConn: net.Conn, password: String, serverRandom: Array<Byte>,
    hmacWrite: HMAC): Option<Exception> {
    let writeKey = StlsKdf(password, serverRandom)
    while (true) {
        let (frame, e) = ReadFrame(serverConn)
        if (e.isSome()) {
            return Some(Exception(
                "shadow-tls: read server record: ${e.getOrThrow().message}"))
        }
        if (frame[0] != stlsApplicationData) {
            let (_, we) = writeAll(clientConn, frame, 0, frame.size)
            if (we.isSome()) {
                return Some(Exception(
                    "shadow-tls: write server record: ${we.getOrThrow().message}"))
            }
            continue
        }
        StlsXorSlice(frame, stlsHeaderSize, writeKey)
        hmacWrite.write(frame[stlsHeaderSize..frame.size])
        let wire = frame.size - stlsHeaderSize + stlsHmacSize
        frame[3] = UInt8((wire >> 8) & 0xff)
        frame[4] = UInt8(wire & 0xff)
        let mac = stlsMac4(hmacWrite)
        let (_, we2) = stlsWriteBuffers(clientConn, [
            frame[0..stlsHeaderSize], mac, frame[stlsHeaderSize..frame.size]
        ])
        if (we2.isSome()) {
            return Some(Exception(
                "shadow-tls: write modified server record: ${we2.getOrThrow().message}"))
        }
    }
    throw IllegalStateException("unreachable")
}

// StlsKdf：v3.go:306-311。
public func StlsKdf(password: String, serverRandom: Array<Byte>): Array<Byte> {
    let hasher = SHA256()
    hasher.write(password.toArray())
    hasher.write(serverRandom)
    return hasher.finish()
}

// StlsXorSlice：v3.go:313-317。本仓用"从 off 起、密钥下标相对 off"的形式，
// 免得每个调用点先做切片拷贝（上游两处调用都是 frame[tlsHeaderSize:]）。
public func StlsXorSlice(data: Array<Byte>, off: Int64, key: Array<Byte>): Unit {
    if (key.size == 0) {
        return
    }
    for (i in off..data.size) {
        data[i] = data[i] ^ key[(i - off) % key.size]
    }
}

// StlsSendAlert：v3.go:319-325。31 字节告警记录，载荷是随机数；取随机失败即静默跳过。
public func StlsSendAlert(conn: net.Conn): Unit {
    let recordSize: Int64 = 31
    let record = Array<Byte>(recordSize, repeat: 0)
    record[0] = UInt8(stlsAlert)
    record[1] = UInt8(3)
    record[2] = UInt8(3)
    record[3] = UInt8(0)
    record[4] = UInt8(recordSize - stlsHeaderSize)
    try {
        let rnd = cryptoRand(recordSize - stlsHeaderSize)
        record[stlsHeaderSize..recordSize] = rnd[0..(recordSize - stlsHeaderSize)]
    } catch (e: Exception) {
        return
    }
    let (_, e) = writeAll(conn, record, 0, recordSize)
    let _ = e
}

// StlsHmacReset：v3.go:327-331。链子复位到"serverRandom + 方向字节"的播种态。
public func StlsHmacReset(h: HMAC, serverRandom: Array<Byte>, side: Byte): Unit {
    h.reset()
    h.write(serverRandom)
    h.write(Array<Byte>(1, repeat: side))
}

// StlsHmacSeed：新建一条以 (password, serverRandom, side) 播种的链。
// 上游 serverV3 里 hmacWrite/hmacAdd 都是"hmac.New 后写 serverRandom"，
// hmacAdd 额外写 'S'，hmacWrite 不写方向字节（见 server.go:237-243）。
public func StlsHmacSeed(password: String, serverRandom: Array<Byte>,
    side: Option<Byte>): HMAC {
    let h = stlsHmacSha1(password)
    h.write(serverRandom)
    match (side) {
        case Some(s) =>
            h.write(Array<Byte>(1, repeat: s))
        case None =>
            ()
    }
    return h
}

// stlsWriteBuffers：对齐 v3.go 的 writeBuffers（本仓 Conn 无 writev，合成一次写）。
func stlsWriteBuffers(dst: net.Conn, parts: Array<Array<Byte>>): (Int64, Option<Exception>) {
    var total: Int64 = 0
    for (p in parts) {
        total += p.size
    }
    let buf = Array<Byte>(total, repeat: 0)
    var off: Int64 = 0
    for (p in parts) {
        buf[off..(off + p.size)] = p[0..p.size]
        off += p.size
    }
    return writeAll(dst, buf, 0, total)
}

// StlsWriteGate：cjnative 版的"停止向客户端写"。上游靠 handshakeConn.Close() 打断
// 中继协程，本端阻塞读要靠 StlsTickReader 打断；而**写侧**若有一次写在途中，就会与
// 数据面首帧交错，所以给客户端方向的写加一把可关闭的闸（语义同 v2 的 HashWriteConn.Stop）。
public class StlsWriteGate <: net.Conn {
    private let conn: net.Conn
    private let mux: Mutex
    private var stopped: Bool = false

    public init(conn: net.Conn) {
        this.conn = conn
        this.mux = Mutex()
    }

    public func Stop(): Unit {
        mux.lock()
        stopped = true
        mux.unlock()
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return conn.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        mux.lock()
        try {
            if (stopped) {
                return (0, Some(net.ErrClosedException()))
            }
            return conn.Write(b, offset, length)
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

// StlsV3Request：relayV3Handshake 的首轮载荷通道。Go 把它塞在 channel 消息里
// （server.go:345-349）；本端复用 CopyResults 传"哪个方向 + 错误"，载荷走这里。
// 只有客户端方向的协程写它，主线程在 Take() 拿到该方向结果之后才读，
// CopyResults 的 monitor 加/解锁提供了可见性顺序。
class StlsV3Request {
    private let mux: Mutex
    private var data: Array<Byte> = Array<Byte>(0, repeat: 0)

    init() {
        this.mux = Mutex()
    }

    func Set(d: Array<Byte>): Unit {
        mux.lock()
        data = d
        mux.unlock()
    }

    func Get(): Array<Byte> {
        mux.lock()
        try {
            return data
        } finally {
            mux.unlock()
        }
    }
}

// StlsRelayV3Handshake：server.go:344-372。两个方向各一个协程：
// 客户端方向逐帧中继并等 HMAC 命中，伪装站点方向逐帧 XOR 改写后发给客户端。
public func StlsRelayV3Handshake(clientConn: net.Conn, handshakeConn: net.Conn,
    password: String, serverRandom: Array<Byte>, hmacWrite: HMAC,
    hmacVerify: HMAC): (Array<Byte>, Option<Exception>) {
    let resetVerify: StlsReset = { =>
        StlsHmacReset(hmacVerify, serverRandom, stlsSideByteClient)
    }
    let results = CopyResults()
    let stop = StlsStopFlag()
    let request = StlsV3Request()
    let gate = StlsWriteGate(clientConn)
    spawn {
        let (payload, e) = StlsCopyByFrameUntilHMACMatches(
            StlsTickReader(clientConn, stop), handshakeConn, hmacVerify, resetVerify)
        if (e.isNone()) {
            request.Set(payload)
        }
        results.Put(stlsSideClient, e)
    }
    spawn {
        let e = StlsCopyByFrameWithModification(
            StlsTickReader(handshakeConn, stop), gate, password, serverRandom, hmacWrite)
        results.Put(stlsSideServer, e)
    }
    let (firstSide, firstErr) = results.Take()
    if (firstSide == stlsSideClient && firstErr.isNone()) {
        // 上游：serverConn.Close() 后 <-results。本端要**先闸住对客户端的写**，
        // 再打断中继协程、关掉伪装站点，最后收第二个结果（顺序同 v2）。
        gate.Stop()
        stop.Set()
        closeQuietly(handshakeConn)
        let _ = results.Take()
        return (request.Get(), None)
    }
    gate.Stop()
    stop.Set()
    closeQuietly(handshakeConn)
    // 上游 clientConn.SetDeadline(time.Now())：让另一个方向的下一次读立刻失败。
    try {
        clientConn.SetDeadline(nowMsStls())
    } catch (e: Exception) {
        let _ = 1
    }
    let (_, secondErr) = results.Take()
    if (firstErr.isSome()) {
        return (Array<Byte>(0, repeat: 0), firstErr)
    }
    return (Array<Byte>(0, repeat: 0), secondErr)
}

// 对齐 server.go:233-235 的调试输出（hex 只在 DEBUG 日志里出现）。
func stlsHexDump(b: Array<Byte>): String {
    return HexEncode(b)
}

// TLS 连接层（mutsumi_core.component.tls）
//
// 对照上游：
//   - component/tls/utls.go：Client(c, config)/Server(c, config)/Config —— utls
//     后端；本移植 OpenSSL 后端，fingerprint/uTLS 指纹伪装 [-]（证书链与
//     ClientHello 为 OpenSSL 默认形态，公网环境可被指纹识别，功能不受影响）。
//   - transport/vmess/tls.go TLSConfig.ToStdConfig：ServerName/
//     InsecureSkipVerify/NameCertVerify/NextProtos 对齐（批 106 补
//     name-cert-verify：SSL_set1_host 指定校验名）；FingerPrint/ClientFingerprint
//     [-]（无 utls）；Certificate/PrivateKey 仅服务端（测试）路径消费。
//   - REALITY/ECH/ShadowTLS/Restls/JLS/TLSMirror [-]（依赖 utls/独立协议栈）。
//
// 连接形态：mem BIO 双向泵（对照 Go crypto/tls 的 net.Conn 包装语义）：
//   Read  ← SSL_read ← rbio ←（泵入）← inner.Read
//   Write → SSL_write → wbio →（泵出）→ inner.Write
// WANT_READ/WANT_WRITE 循环驱动握手与记录层；SSL_ERROR_ZERO_RETURN → EOF。
//
// 并发契约（对照 Go tls.Conn）：允许一读一写并发（读锁/写锁分离）；
// 同方向并发由调用方约束（OpenSSL 1.1+ SSL 对象语义）。
package mutsumi_core.component.tls

import std.collection.ArrayList
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.crypto.SHA256
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.pool.{TinySlabPool, SmallSlabPool, LargeSlabPool, RelaySlabPool,
    TinySlabSize, SmallSlabSize, LargeSlabSize, RawSlab, CopyArrayToRaw, CopyRawToArray}

// TLSConfig：对照 vmess.TLSConfig.ToStdConfig 的 std 三要素 + 服务端证书对。
public class TLSConfig {
    // SNI + 证书校验主机名（Go tls.Config.ServerName 语义）
    public var ServerName: String = ""

    // 跳过证书校验（Go InsecureSkipVerify 语义；true → SSL_VERIFY_NONE）
    public var InsecureSkipVerify: Bool = false

    // 用该 DNS 名校验证书链（Go ca.NameCertVerify 语义）：非空时忽略
    // InsecureSkipVerify，始终 PEER 校验并用此名做 hostname 校验（SNI 仍用 ServerName）
    public var NameCertVerify: String = ""

    // ALPN 提议列表（wire format 内部构造；协商结果经 TlsConn.NegotiatedProtocol）
    public var NextProtos: ArrayList<String> = ArrayList<String>()

    // 自定义 CA（PEM 文本；非空时附加进 X509_STORE，系统 CA 池仍生效）
    public var CaPem: String = ""

    // 证书/私钥（PEM 文本）：Server() 用作服务端证书；Client() 非空时作为
    // 客户端证书发送（mTLS，对齐 Go tls.Config.GetClientCertificate）
    public var CertificatePem: String = ""

    public var KeyPem: String = ""

    // 服务端要求客户端证书时的 CA（PEM 文本；非空 → 校验并强制客户端提供证书）
    public var ClientCaPem: String = ""

    // 证书 SHA-256 pin（hex，可含 ':'）；非空时忽略系统链校验，握手后比对
    // 对端证书链（对齐 ca.NewFingerprintVerifier）
    public var Fingerprint: String = ""

    // 握手截止（毫秒，0 = 不限）。对齐上游 http.Transport.TLSHandshakeTimeout：
    // 握手期给内层连接挂绝对 deadline，握手结束（无论成败）立刻清回无限，
    // 否则数据面会继承这个短截止。
    public var HandshakeTimeoutMs: Int64 = 0

    // 版本上限（0=不设；771=0x0303=TLS1.2）。对齐 Go tls.Config.MaxVersion：
    // 上游 shadowtls client.go:164-166 在 version==1 时强制 TLS1.2——v1 的服务端
    // 中继按 TLS1.2 记录形状判定握手结束，TLS1.3 的客户端 Finished 混在
    // application_data 记录里会被判成 "unexpected TLS record type: 23"。
    public var MaxVersion: Int64 = 0

    // 关闭 TLS1.3 NewSessionTicket（num_tickets=0）。批 154-F 起 shadow-tls **入站**
    // 已改回上游的中继模型（证书属于 handshake.dest，入站不终止 TLS），因此内核侧
    // 不再需要它——上游中继到 dest 后即关链路，天然不会追加票证。保留给"本端自己
    // 终止 TLS 又要把裸 conn 交给上层"的场景（测试里的伪装站点就是）：票证记录外层
    // 也是 23 号，握手后才到达的票证会直接落在假 TLS 记录数据面上、把首条记录顶掉，
    // 而 Go crypto/tls 只在 Handshake() 内用零 deadline 捞同批票证，捞不到就解析失败。
    public var DisableSessionTickets: Bool = false

    public init() {
    }
}


func tlsSlabCall<R>(n: Int64, body: (CPointer<UInt8>) -> R): R {
    if (n > LargeSlabSize) {
        throw Exception("tls: pinned buffer too large")
    }
    let tier = if (n <= TinySlabSize) {
        0
    } else if (n <= SmallSlabSize) {
        1
    } else {
        2
    }
    let slab = if (tier == 0) {
        TinySlabPool.Borrow()
    } else if (tier == 1) {
        SmallSlabPool.Borrow()
    } else {
        LargeSlabPool.Borrow()
    }
    try {
        return body(slab.ptr)
    } finally {
        if (tier == 0) {
            TinySlabPool.Release(slab)
        } else if (tier == 1) {
            SmallSlabPool.Release(slab)
        } else {
            LargeSlabPool.Release(slab)
        }
    }
}

// TlsConn：TLS 包装后的 net.Conn（对照 Go tls.Conn）。
public class TlsConn <: net.Conn & net.SlabConn & net.WithUpstream {
    private let ctx: CPointer<Unit>
    private let ssl: CPointer<Unit>
    private let rbio: CPointer<Unit>
    private let wbio: CPointer<Unit>
    private let inner: net.Conn
    private let slabInner: Option<net.SlabConn>
    private let readMu: Mutex = Mutex()
    private let writeMu: Mutex = Mutex()
    // OpenSSL 同一 SSL* 不支持 SSL_read/SSL_write 并发（会偶发 bad record）；
    // 仅串行化 SSL_* 调用本身，BIO 泵仍走 readMu/writeMu。
    private let sslMu: Mutex = Mutex()
    private let closeMu: Mutex = Mutex()
    private var closed: Bool = false
    private let inBuf: Array<Byte> = Array<Byte>(16384, repeat: 0)
    private let pumpBuf: Array<Byte> = Array<Byte>(16384, repeat: 0)

    init(ctx: CPointer<Unit>, ssl: CPointer<Unit>, rbio: CPointer<Unit>,
        wbio: CPointer<Unit>, inner: net.Conn) {
        this.ctx = ctx
        this.ssl = ssl
        this.rbio = rbio
        this.wbio = wbio
        this.inner = inner
        this.slabInner = net.SlabChain(inner)
    }

    // ---- 连接状态（对照 Go tls.ConnectionState）----

    // 协商 TLS 版本（如 "TLSv1.3"）
    public func Version(): String {
        let cs = unsafe { SSL_get_version(ssl) }
        if (cs.isNull()) {
            return ""
        }
        return cs.toString()
    }

    // 协商密码套件名（如 "TLS_AES_256_GCM_SHA384"）
    public func Cipher(): String {
        let c = unsafe { SSL_get_current_cipher(ssl) }
        if (c.isNull()) {
            return ""
        }
        let n = unsafe { SSL_CIPHER_get_name(c) }
        if (n.isNull()) {
            return ""
        }
        return n.toString()
    }

    // ALPN 协商结果（未协商为 ""；对照 Go ConnectionState.NegotiatedProtocol）。
    public func NegotiatedProtocol(): String {
        let slab = TinySlabPool.Borrow()
        try {
            let pData = CPointer<CPointer<UInt8>>(slab.ptr)
            let pLen = unsafe { CPointer<UInt32>(slab.ptr + 8) }
            unsafe {
                pData.write(CPointer<UInt8>())
                pLen.write(UInt32(0))
                SSL_get0_alpn_selected(ssl, pData, pLen)
            }
            let data = unsafe { pData.read() }
            let l = unsafe { pLen.read() }
            if (data.isNull() || l == 0) {
                return ""
            }
            return cptrToString(data, Int64(l))
        } finally {
            TinySlabPool.Release(slab)
        }
    }

    // 握手后把 TLS 层"已读进内存但没解析"的字节交还给调用方：shadow-tls 这类
    // 握手完就回到内层裸 conn 继续读协议的用法必须排空它，否则与客户端 Finished
    // 同批到达的首条记录会永久留在 mem BIO 里。mem BIO 的 BIO_read 只返回现有
    // 字节、不阻塞，因此读到 <=0 即视为排空。
    public func DrainPending(): Array<Byte> {
        var out = Array<Byte>(0, repeat: 0)
        readMu.lock()
        try {
            if (closed) {
                return out
            }
            var go = true
            while (go) {
                let tmp = Array<Byte>(4096, repeat: 0)
                sslMu.lock()
                let n = try {
                    tlsSlabCall(Int64(tmp.size), { p =>
                        let r = unsafe { BIO_read(rbio, p, Int32(tmp.size)) }
                        if (r > 0) {
                            CopyRawToArray(p, tmp, 0, Int64(r))
                        }
                        r
                    })
                } finally {
                    sslMu.unlock()
                }
                if (n <= 0) {
                    go = false
                } else {
                    let merged = Array<Byte>(out.size + Int64(n), repeat: 0)
                    merged[0..out.size] = out[0..out.size]
                    merged[out.size..merged.size] = tmp[0..Int64(n)]
                    out = merged
                }
            }
        } finally {
            readMu.unlock()
        }
        return out
    }

    // TLS1.3 服务端在 Finished 之后紧跟 0~N 条 NewSessionTicket，外层记录号也是 23
    // （application_data）。shadow-tls 的数据面回到裸 conn 后按明文假 TLS 记录解析，
    // 撞上这些密文记录就会把票证当成首条数据（v2 读出乱码、v1 连 5 字节头都是
    // `17 03 03 xx xx`）。Go crypto/tls 在 Handshake() 收尾处用零 deadline 先把票证
    // 读完（所以上游回到裸 conn 时看不到票证），本端必须等价排干：mem BIO 上
    // SSL_read 缺记录时立刻返回 WANT_READ 而不阻塞，因此这里不增加拨号时延。
    // 读出的 >0 字节只可能是票证/重协商数据——真 shadow-tls 服务端在收到我们的
    // HMAC 前缀之前不会发任何假 TLS 记录，故可安全丢弃。
    public func DrainTickets(): Unit {
        readMu.lock()
        try {
            if (closed) {
                return
            }
            var i: Int64 = 0
            while (i < 8) {
                i += 1
                let tmp = Array<Byte>(4096, repeat: 0)
                sslMu.lock()
                let rc = try {
                    tlsSlabCall(Int64(tmp.size), { p =>
                        unsafe { SSL_read(ssl, p, Int32(tmp.size)) }
                    })
                } finally {
                    sslMu.unlock()
                }
                if (rc <= 0) {
                    return
                }
            }
        } finally {
            readMu.unlock()
        }
    }

    // 交接用释放：只回收 OpenSSL 资源，**不关内层连接**（Close() 会把内层一起关掉，
    // 而 shadow-tls 数据面还要继续用那条裸 conn）。调用方保证此后不再并发读写本对象。
    public func ReleaseKeepInner(): Unit {
        readMu.lock()
        try {
            destroy()
        } finally {
            readMu.unlock()
        }
    }

    // ---- io.Reader ----

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        readMu.lock()
        try {
            if (closed) {
                return (0, Some(net.ErrClosedException()))
            }
            if (length < 0 || offset < 0 || offset > buffer.size || length > buffer.size - offset) {
                return (0, Some(IllegalArgumentException("tls: read buffer out of range")))
            }
            if (length == 0) {
                return (0, None)
            }
            while (true) {
                var rc: Int32 = 0
                var err: Int32 = 0
                sslMu.lock()
                try {
                    rc = tlsSlabCall(length, { p =>
                        let r = unsafe { SSL_read(ssl, p, Int32(length)) }
                        if (r > 0) {
                            CopyRawToArray(p, buffer, offset, Int64(r))
                        }
                        r
                    })
                    err = unsafe { SSL_get_error(ssl, rc) }
                } finally {
                    sslMu.unlock()
                }
                if (rc > 0) {
                    return (Int64(rc), None)
                }
                if (err == SSL_ERROR_WANT_READ) {
                    let (_, re) = pumpIn()
                    if (re.isSome()) {
                        return (0, re)
                    }
                    continue
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    writeMu.lock()
                    let (_, we) = pumpOut()
                    writeMu.unlock()
                    if (we.isSome()) {
                        return (0, we)
                    }
                    continue
                }
                if (err == SSL_ERROR_ZERO_RETURN) {
                    return (0, Some(io.EOFException()))
                }
                return (0, Some(tlsReadError(err)))
            }
            // 不可达兜底（Cangjie 不做 while(true) 可达性分析）
            return (0, Some(io.EOFException()))
        } finally {
            readMu.unlock()
        }
    }

    // ---- io.Writer ----

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        writeMu.lock()
        try {
            if (closed) {
                return (0, Some(net.ErrClosedException()))
            }
            if (length < 0 || offset < 0 || offset > buffer.size || length > buffer.size - offset) {
                return (0, Some(IllegalArgumentException("tls: write buffer out of range")))
            }
            if (length == 0) {
                return (0, None)
            }
            var rc: Int32 = 0
            var werr: Int32 = 0
            sslMu.lock()
            try {
                rc = tlsSlabCall(length, { p =>
                    CopyArrayToRaw(buffer, offset, p, length)
                    unsafe { SSL_write(ssl, p, Int32(length)) }
                })
                if (rc <= 0) {
                    werr = unsafe { SSL_get_error(ssl, rc) }
                }
            } finally {
                sslMu.unlock()
            }
            if (rc <= 0) {
                return (0, Some(tlsWriteError(werr)))
            }
            // 默认模式 SSL_write 全量写出；泵出发送
            let (_, we) = pumpOut()
            if (we.isSome()) {
                return (0, we)
            }
            return (length, None)
        } finally {
            writeMu.unlock()
        }
    }

    // ---- SlabConn（堆外直通：SSL_* 直接读写调用方 RawSlab）----

    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        readMu.lock()
        try {
            if (closed) {
                return (0, Some(net.ErrClosedException()))
            }
            if (slab.size <= 0) {
                return (0, None)
            }
            let cap = Int32(slab.size)
            while (true) {
                var rc: Int32 = 0
                var err: Int32 = 0
                sslMu.lock()
                try {
                    rc = unsafe { SSL_read(ssl, slab.ptr, cap) }
                    err = unsafe { SSL_get_error(ssl, rc) }
                } finally {
                    sslMu.unlock()
                }
                if (rc > 0) {
                    return (Int64(rc), None)
                }
                if (err == SSL_ERROR_WANT_READ) {
                    let (_, re) = pumpIn()
                    if (re.isSome()) {
                        return (0, re)
                    }
                    continue
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    writeMu.lock()
                    let (_, we) = pumpOut()
                    writeMu.unlock()
                    if (we.isSome()) {
                        return (0, we)
                    }
                    continue
                }
                if (err == SSL_ERROR_ZERO_RETURN) {
                    return (0, Some(io.EOFException()))
                }
                return (0, Some(tlsReadError(err)))
            }
            return (0, Some(io.EOFException()))
        } finally {
            readMu.unlock()
        }
    }

    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        if (length < 0 || length > slab.size) {
            return Some(IllegalArgumentException("tls: invalid slab write length ${length}"))
        }
        writeMu.lock()
        try {
            if (closed) {
                return Some(net.ErrClosedException())
            }
            if (length == 0) {
                return None
            }
            var rc: Int32 = 0
            var werr: Int32 = 0
            sslMu.lock()
            try {
                rc = unsafe { SSL_write(ssl, slab.ptr, Int32(length)) }
                if (rc <= 0) {
                    werr = unsafe { SSL_get_error(ssl, rc) }
                }
            } finally {
                sslMu.unlock()
            }
            if (rc <= 0) {
                return Some(tlsWriteError(werr))
            }
            let (_, we) = pumpOut()
            return we
        } finally {
            writeMu.unlock()
        }
    }

    public func PendingSlab(slab: RawSlab): (Int64, Option<Exception>) {
        let _ = slab
        return (0, None)
    }

    public func OnSpliced(n: Int64, asRead: Bool): Unit {
        let _ = n
        let _ = asRead
    }

    public func NativePeer(): Option<net.NativeTcpConn> {
        return None
    }

    public func Upstream(): Any {
        return inner
    }

    // ---- Closer ----

    public func Close(): Unit {
        closeMu.lock()
        var alreadyClosed = closed
        closed = true
        closeMu.unlock()
        if (alreadyClosed) {
            return
        }
        // 先关内层以唤醒阻塞中的读线程，再等读/写/SSL 全部退出后释放（防 use-after-free）
        inner.Close()
        writeMu.lock()
        sslMu.lock()
        let _ = unsafe { SSL_shutdown(ssl) }
        sslMu.unlock()
        let _ = pumpOut()
        writeMu.unlock()
        readMu.lock()
        sslMu.lock()
        unsafe {
            SSL_free(ssl) // SSL_set_bio 后 SSL 拥有并释放两个 BIO
            SSL_CTX_free(ctx)
        }
        sslMu.unlock()
        readMu.unlock()
    }

    // 内部销毁（握手失败路径）：仅释放 OpenSSL 资源，不动内层连接
    func destroy(): Unit {
        closeMu.lock()
        var alreadyClosed = closed
        closed = true
        closeMu.unlock()
        if (alreadyClosed) {
            return
        }
        sslMu.lock()
        unsafe {
            SSL_free(ssl)
            SSL_CTX_free(ctx)
        }
        sslMu.unlock()
    }

    // ---- net.Conn 元数据（代理 inner）----

    public func LocalAddr(): net.Addr {
        return inner.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return inner.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        inner.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        inner.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        inner.SetWriteDeadline(t)
    }

    // ---- 内部泵 ----

    // inner → rbio：阻塞读一块网络数据喂给 SSL 读 BIO。
    // 内层整链支持堆外时直接读写 RawSlab，省掉 16KB 托管中转。
    func pumpIn(): (Int64, Option<Exception>) {
        match (slabInner) {
            case Some(si) =>
                let scratch = RelaySlabPool.Borrow()
                try {
                    let (n, e) = si.ReadSlab(scratch)
                    if (e.isSome()) {
                        return (n, e)
                    }
                    if (n <= 0) {
                        return (0, Some(io.EOFException()))
                    }
                    sslMu.lock()
                    let rc = try {
                        unsafe { BIO_write(rbio, scratch.ptr, Int32(n)) }
                    } finally {
                        sslMu.unlock()
                    }
                    if (rc <= 0) {
                        return (0, Some(Exception("tls: BIO_write failed")))
                    }
                    return (Int64(rc), None)
                } finally {
                    RelaySlabPool.Release(scratch)
                }
            case None =>
                let (n, e) = inner.Read(inBuf, 0, 16384)
                if (e.isSome()) {
                    return (n, e)
                }
                if (n <= 0) {
                    return (0, Some(io.EOFException()))
                }
                sslMu.lock()
                let rc = try {
                    tlsSlabCall(n, { p =>
                        CopyArrayToRaw(inBuf, 0, p, n)
                        unsafe { BIO_write(rbio, p, Int32(n)) }
                    })
                } finally {
                    sslMu.unlock()
                }
                if (rc <= 0) {
                    return (0, Some(Exception("tls: BIO_write failed")))
                }
                return (Int64(rc), None)
        }
    }

    // wbio → inner：取出 SSL 待发数据全部写出（调用方持 writeMu）
    func pumpOut(): (Int64, Option<Exception>) {
        match (slabInner) {
            case Some(si) =>
                let scratch = RelaySlabPool.Borrow()
                try {
                    var total: Int64 = 0
                    while (true) {
                        sslMu.lock()
                        let n = try {
                            unsafe { BIO_read(wbio, scratch.ptr, Int32(scratch.size)) }
                        } finally {
                            sslMu.unlock()
                        }
                        if (n <= 0) {
                            break
                        }
                        let we = si.WriteSlab(scratch, Int64(n))
                        if (we.isSome()) {
                            return (total, we)
                        }
                        total += Int64(n)
                    }
                    return (total, None)
                } finally {
                    RelaySlabPool.Release(scratch)
                }
            case None =>
                var total: Int64 = 0
                while (true) {
                    sslMu.lock()
                    let n = try {
                        tlsSlabCall(Int64(pumpBuf.size), { p =>
                            let r = unsafe { BIO_read(wbio, p, Int32(pumpBuf.size)) }
                            if (r > 0) {
                                CopyRawToArray(p, pumpBuf, 0, Int64(r))
                            }
                            r
                        })
                    } finally {
                        sslMu.unlock()
                    }
                    if (n <= 0) {
                        break
                    }
                    let (wn, we) = inner.Write(pumpBuf, 0, Int64(n))
                    if (we.isSome()) {
                        return (total, we)
                    }
                    total += wn
                }
                return (total, None)
        }
    }

    // 握手循环（isServer 区分 SSL_connect/SSL_accept）
    func handshake(isServer: Bool): Option<Exception> {
        while (true) {
            let rc = if (isServer) {
                unsafe { SSL_accept(ssl) }
            } else {
                unsafe { SSL_connect(ssl) }
            }
            if (rc == 1) {
                // TLS 1.3 客户端 Finished 可能仍在 wbio：泵出
                let (_, we) = pumpOut()
                if (we.isSome()) {
                    return we
                }
                return None
            }
            let err = unsafe { SSL_get_error(ssl, rc) }
            if (err == SSL_ERROR_WANT_READ) {
                let (_, we) = pumpOut()
                if (we.isSome()) {
                    return we
                }
                let (_, re) = pumpIn()
                if (re.isSome()) {
                    return re
                }
                continue
            }
            if (err == SSL_ERROR_WANT_WRITE) {
                let (_, we) = pumpOut()
                if (we.isSome()) {
                    return we
                }
                continue
            }
            return Some(tlsHandshakeError(err, isServer))
        }
        // 不可达兜底
        return None
    }
}

// ===== 构造入口（对照 component/tls.Client/Server）=====

// shadow-tls 客户端交接：TLS 只用于握手，握手完就把会话丢弃、数据面回到内层裸连接。
// 顺序必须是"先排票证、再释放"（释放后 SSL* 已失效）。非本包连接（理论上不会发生）
// 直接跳过，保证调用方拿到的裸 conn 语义不变。
public func HandoffPlainClient(conn: net.Conn): Unit {
    match (conn) {
        case tc: TlsConn =>
            tc.DrainTickets()
            tc.ReleaseKeepInner()
        case _ => ()
    }
}

// Client：在已建立的内层连接上发起 TLS 握手（阻塞）。
// 成功返回包装后的 TlsConn；失败返回异常并释放 OpenSSL 资源（内层连接
// 归调用方处置——对照 Go Client 失败语义）。
public func Client(conn: net.Conn, config: TLSConfig): (Option<TlsConn>, Option<Exception>) {
    let ctx = unsafe { SSL_CTX_new(TLS_client_method()) }
    if (ctx.isNull()) {
        return (None, Some(Exception("tls: SSL_CTX_new failed")))
    }
    // 最低版本 TLS 1.2（对齐 Go 客户端默认 + 上游 MinVersion: VersionTLS12）
    let _ = unsafe {
        SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION_HEX, CPointer<Unit>())
    }
    if (config.MaxVersion > 0) {
        let _ = unsafe {
            SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, IntNative(config.MaxVersion),
                CPointer<Unit>())
        }
    }
    var fpPin: Option<FingerprintPin> = None
    if (config.Fingerprint != "") {
        let fpOpt = parseFingerprint(config.Fingerprint)
        if (fpOpt.isNone()) {
            unsafe { SSL_CTX_free(ctx) }
            return (None, Some(Exception("tls: fingerprint string length/decode error, need sha256 fingerprint")))
        }
        var dnsName = config.ServerName
        if (config.NameCertVerify != "") {
            dnsName = config.NameCertVerify
        }
        fpPin = Some(FingerprintPin(fpOpt.getOrThrow(), dnsName))
    }
    // 证书校验策略：name-cert-verify 优先且强制 PEER（对齐 ca.GetTLSConfig：
    // 设置 NameCertVerify 时 Go 侧固定 InsecureSkipVerify=true + VerifyConnection）
    if (fpPin.isSome()) {
        // fingerprint 模式：跳过内置链校验，握手后自行比对（对齐上游）
        unsafe { SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, CPointer<Unit>()) }
    } else if (config.NameCertVerify != "") {
        unsafe { SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, CPointer<Unit>()) }
        if (config.CaPem != "") {
            let caErr = loadCaPem(ctx, config.CaPem)
            if (caErr.isSome()) {
                unsafe { SSL_CTX_free(ctx) }
                return (None, caErr)
            }
        }
        let _ = unsafe { SSL_CTX_set_default_verify_paths(ctx) }
    } else if (config.InsecureSkipVerify) {
        unsafe { SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, CPointer<Unit>()) }
    } else {
        unsafe { SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, CPointer<Unit>()) }
        if (config.CaPem != "") {
            let caErr = loadCaPem(ctx, config.CaPem)
            if (caErr.isSome()) {
                unsafe { SSL_CTX_free(ctx) }
                return (None, caErr)
            }
        }
        let _ = unsafe { SSL_CTX_set_default_verify_paths(ctx) }
    }
    // 客户端证书（mTLS）：对齐 ca.GetTLSConfig 的 Certificate/PrivateKey
    if (config.CertificatePem != "" || config.KeyPem != "") {
        if (config.CertificatePem == "" || config.KeyPem == "") {
            unsafe { SSL_CTX_free(ctx) }
            return (None, Some(Exception("tls: both certificate and private key are required")))
        }
        let ckErr = useCertKey(ctx, config.CertificatePem, config.KeyPem)
        if (ckErr.isSome()) {
            unsafe { SSL_CTX_free(ctx) }
            return (None, ckErr)
        }
    }
    // ALPN
    if (config.NextProtos.size > 0) {
        setAlpn(ctx, config.NextProtos)
    }
    let ssl = unsafe { SSL_new(ctx) }
    if (ssl.isNull()) {
        unsafe { SSL_CTX_free(ctx) }
        return (None, Some(Exception("tls: SSL_new failed")))
    }
    // SNI + 校验主机名
    if (config.ServerName != "") {
        let sni = toCString(config.ServerName)
        try {
            let _ = unsafe { SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, sni) }
        } finally {
            freeCString(sni)
        }
    }
    if (fpPin.isSome()) {
        // 指纹模式不做 hostname 预校验（握手后按链验证）
    } else if (config.NameCertVerify != "") {
        let host = toCString(config.NameCertVerify)
        try {
            let _ = unsafe { SSL_set1_host(ssl, host) }
        } finally {
            freeCString(host)
        }
    } else if (config.ServerName != "" && !config.InsecureSkipVerify) {
        let host = toCString(config.ServerName)
        try {
            let _ = unsafe { SSL_set1_host(ssl, host) }
        } finally {
            freeCString(host)
        }
    }
    return finishSetup(ctx, ssl, conn, false, verifyFp: fpPin,
        handshakeTimeoutMs: config.HandshakeTimeoutMs)
}

// Server：在已接受的连接上进行服务端 TLS 握手（阻塞；测试/入站路径用）。
public func Server(conn: net.Conn, config: TLSConfig): (Option<TlsConn>, Option<Exception>) {
    let ctx = unsafe { SSL_CTX_new(TLS_server_method()) }
    if (ctx.isNull()) {
        return (None, Some(Exception("tls: SSL_CTX_new(server) failed")))
    }
    if (config.CertificatePem == "" || config.KeyPem == "") {
        unsafe { SSL_CTX_free(ctx) }
        return (None, Some(Exception("tls: server requires certificate and key")))
    }
    let certErr = useCertKey(ctx, config.CertificatePem, config.KeyPem)
    if (certErr.isSome()) {
        unsafe { SSL_CTX_free(ctx) }
        return (None, certErr)
    }
    // 可选客户端证书校验（mTLS 服务端；非空 CA → 强制客户端证书）
    if (config.ClientCaPem != "") {
        let caErr = loadCaPem(ctx, config.ClientCaPem)
        if (caErr.isSome()) {
            unsafe { SSL_CTX_free(ctx) }
            return (None, caErr)
        }
        unsafe { SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER + 2, CPointer<Unit>()) }
    }
    if (config.NextProtos.size > 0) {
        setServerAlpn(ctx)
    }
    // num_tickets 必须在 SSL_new 之前设（SSL_new 会拷贝到 SSL*）
    if (config.DisableSessionTickets) {
        let _ = unsafe { SSL_CTX_set_num_tickets(ctx, UIntNative(0)) }
    }
    let ssl = unsafe { SSL_new(ctx) }
    if (ssl.isNull()) {
        unsafe { SSL_CTX_free(ctx) }
        return (None, Some(Exception("tls: SSL_new(server) failed")))
    }
    return finishSetup(ctx, ssl, conn, true, handshakeTimeoutMs: config.HandshakeTimeoutMs)
}

// ===== 内部构造 =====


// ===== 证书指纹 pin（批 108，对齐 ca.NewFingerprintVerifier）=====

class FingerprintPin {
    let bytes: Array<Byte>
    let dnsName: String

    init(bytes: Array<Byte>, dnsName: String) {
        this.bytes = bytes
        this.dnsName = dnsName
    }
}

func hexNibble(b: Byte): Int64 {
    if (b >= 48 && b <= 57) {
        return Int64(b) - 48
    }
    if (b >= 97 && b <= 102) {
        return Int64(b) - 87
    }
    if (b >= 65 && b <= 70) {
        return Int64(b) - 55
    }
    return -1
}

// parseFingerprint：去 ':' 后按 hex 解析 32 字节 SHA-256。
func parseFingerprint(s: String): Option<Array<Byte>> {
    let out = ArrayList<Byte>()
    var hi: Int64 = -1
    for (b in s.toArray()) {
        if (b == 58) {
            continue
        }
        let v = hexNibble(b)
        if (v < 0) {
            return None
        }
        if (hi < 0) {
            hi = v
        } else {
            out.add(UInt8((hi << 4) | v))
            hi = -1
        }
    }
    if (hi >= 0 || out.size != 32) {
        return None
    }
    return Some(out.toArray())
}

func bytesEqual(a: Array<Byte>, b: Array<Byte>): Bool {
    if (a.size != b.size) {
        return false
    }
    for (i in 0..a.size) {
        if (a[i] != b[i]) {
            return false
        }
    }
    return true
}

// certSha256：X509 DER（i2d）→ SHA-256。
func certSha256(x509: CPointer<Unit>): Array<Byte> {
    let slab = TinySlabPool.Borrow()
    var der = Array<Byte>(0, repeat: 0)
    try {
        let pbox = CPointer<CPointer<UInt8>>(slab.ptr)
        unsafe { pbox.write(CPointer<UInt8>()) }
        let n = unsafe { i2d_X509(x509, pbox) }
        let p = unsafe { pbox.read() }
        if (n > 0 && p.isNotNull()) {
            let len = Int64(n)
            der = Array<Byte>(len, { i => unsafe { p.read(i) } })
            unsafe { CRYPTO_free(p, CPointer<Unit>(), 0) }
        }
    } finally {
        TinySlabPool.Release(slab)
    }
    if (der.size == 0) {
        return der
    }
    let d = SHA256()
    d.write(der)
    return d.finish()
}

func skCert(chain: CPointer<Unit>, idx: Int64): CPointer<Unit> {
    return unsafe { OPENSSL_sk_value(chain, Int32(idx)) }
}

// verifyFingerprint：对端证书链逐环比对 SHA-256；命中非叶子时以该证书为根
// 校验 leaf 链（对齐上游 FingerprintVerifier）。
func verifyFingerprint(ssl: CPointer<Unit>, pin: FingerprintPin): Option<Exception> {
    let leaf = unsafe { SSL_get1_peer_certificate(ssl) }
    if (leaf.isNull()) {
        return Some(Exception("tls: no peer certificates"))
    }
    let leafHash = certSha256(leaf)
    if (bytesEqual(leafHash, pin.bytes)) {
        unsafe { X509_free(leaf) }
        return None
    }
    let chain = unsafe { SSL_get_peer_cert_chain(ssl) }
    if (chain.isNull()) {
        unsafe { X509_free(leaf) }
        return Some(Exception("tls: fingerprint does not match any peer certificate"))
    }
    let n = Int64(unsafe { OPENSSL_sk_num(chain) })
    var matched: CPointer<Unit> = CPointer<Unit>()
    var matchedIdx: Int64 = -1
    for (k in 0..n) {
        let c = skCert(chain, k)
        if (!c.isNull() && bytesEqual(certSha256(c), pin.bytes)) {
            matched = c
            matchedIdx = k
            break
        }
    }
    if (matched.isNull()) {
        unsafe { X509_free(leaf) }
        return Some(Exception("tls: fingerprint does not match any peer certificate"))
    }
    // 匹配非叶子证书：以它为信任根验证 leaf（intermediates = chain[0..idx]）
    let store = unsafe { X509_STORE_new() }
    let vctx = unsafe { X509_STORE_CTX_new() }
    let untrusted = unsafe { OPENSSL_sk_new_null() }
    var ok = false
    if (!store.isNull() && !vctx.isNull() && !untrusted.isNull()) {
        let _ = unsafe { X509_STORE_add_cert(store, matched) }
        for (j in 0..(matchedIdx + 1)) {
            let c = skCert(chain, j)
            if (!c.isNull()) {
                let _ = unsafe { OPENSSL_sk_push(untrusted, c) }
            }
        }
        if (unsafe { X509_STORE_CTX_init(vctx, store, leaf, untrusted) } == 1) {
            if (pin.dnsName != "") {
                let param = unsafe { X509_STORE_CTX_get0_param(vctx) }
                if (!param.isNull()) {
                    let name = toCString(pin.dnsName)
                    try {
                        let _ = unsafe { X509_VERIFY_PARAM_set1_host(param, name, 0) }
                    } finally {
                        freeCString(name)
                    }
                }
            }
            ok = unsafe { X509_verify_cert(vctx) } == 1
        }
    }
    if (!vctx.isNull()) {
        unsafe { X509_STORE_CTX_free(vctx) }
    }
    if (!untrusted.isNull()) {
        unsafe { OPENSSL_sk_free(untrusted) }
    }
    if (!store.isNull()) {
        unsafe { X509_STORE_free(store) }
    }
    unsafe { X509_free(leaf) }
    if (!ok) {
        return Some(Exception("tls: certificate chain verification failed for pinned fingerprint"))
    }
    return None
}

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func finishSetup(ctx: CPointer<Unit>, ssl: CPointer<Unit>, conn: net.Conn,
    isServer: Bool, verifyFp!: Option<FingerprintPin> = None,
    handshakeTimeoutMs!: Int64 = 0): (Option<TlsConn>, Option<Exception>) {
    let rbio = unsafe { BIO_new(BIO_s_mem()) }
    let wbio = unsafe { BIO_new(BIO_s_mem()) }
    if (rbio.isNull() || wbio.isNull()) {
        unsafe {
            if (!rbio.isNull()) {
                let _ = BIO_free(rbio)
            }
            if (!wbio.isNull()) {
                let _ = BIO_free(wbio)
            }
            SSL_free(ssl)
            SSL_CTX_free(ctx)
        }
        return (None, Some(Exception("tls: BIO_new failed")))
    }
    unsafe { SSL_set_bio(ssl, rbio, wbio) }
    // 握手截止挂在内层连接上（BIO 是内存 BIO，只有内层读写能被 deadline 打断）
    if (handshakeTimeoutMs > 0) {
        conn.SetDeadline(nowMs() + handshakeTimeoutMs)
    }
    let tc = TlsConn(ctx, ssl, rbio, wbio, conn)
    let hsErr = tc.handshake(isServer)
    if (handshakeTimeoutMs > 0) {
        conn.SetDeadline(0)
    }
    if (hsErr.isSome()) {
        tc.destroy()
        return (None, hsErr)
    }
    if (let Some(pin) <- verifyFp) {
        let ferr = verifyFingerprint(ssl, pin)
        if (ferr.isSome()) {
            tc.destroy()
            return (None, ferr)
        }
    }
    return (Some(tc), None)
}

// ===== PEM/ALPN 装载 =====

// 自定义 CA PEM → X509_STORE（支持多证书 PEM 连续装载）
func loadCaPem(ctx: CPointer<Unit>, caPem: String): Option<Exception> {
    let bytes = caPem.toArray()
    if (Int64(bytes.size) > LargeSlabSize) {
        return Some(Exception("tls: CA PEM too large (${bytes.size} > ${LargeSlabSize})"))
    }
    let ok = pinned(bytes, { p =>
        let bio = unsafe { BIO_new_mem_buf(p, Int32(bytes.size)) }
        if (bio.isNull()) {
            false
        } else {
            let store = unsafe { SSL_CTX_get_cert_store(ctx) }
            var any = false
            while (true) {
                let x509 = unsafe { PEM_read_bio_X509(bio, CPointer<Unit>(), CPointer<Unit>(), CPointer<Unit>()) }
                if (x509.isNull()) {
                    break
                }
                let r = unsafe { X509_STORE_add_cert(store, x509) }
                unsafe { X509_free(x509) }
                if (r == 1) {
                    any = true
                }
            }
            let _ = unsafe { BIO_free(bio) }
            any
        }
    })
    if (!ok) {
        return Some(Exception("tls: failed to parse CA PEM"))
    }
    return None
}

// CertUseState：useCertKey 循环装载状态（lambda 捕获可变状态用持有类）
class CertUseState {
    var first: Bool = true
    var any: Bool = false
    var ok: Bool = true
}

// 服务端证书 + 私钥 PEM（证书 PEM 可含多张：首张为 leaf，其余为附加链）
func useCertKey(ctx: CPointer<Unit>, certPem: String, keyPem: String): Option<Exception> {
    // 证书
    let cb = certPem.toArray()
    if (Int64(cb.size) > LargeSlabSize) {
        return Some(Exception("tls: certificate PEM too large (${cb.size} > ${LargeSlabSize})"))
    }
    let st = CertUseState()
    let certOk = pinned(cb, { p =>
        let bio = unsafe { BIO_new_mem_buf(p, Int32(cb.size)) }
        if (bio.isNull()) {
            false
        } else {
            while (true) {
                let x509 = unsafe { PEM_read_bio_X509(bio, CPointer<Unit>(), CPointer<Unit>(), CPointer<Unit>()) }
                if (x509.isNull()) {
                    break
                }
                if (st.first) {
                    st.first = false
                    let u = unsafe { SSL_CTX_use_certificate(ctx, x509) }
                    unsafe { X509_free(x509) }
                    st.ok = st.ok && u == 1
                } else {
                    // SSL_CTX_add_extra_chain_cert 宏：ctrl 接管 x509 所有权，勿 free
                    let u = unsafe { SSL_CTX_ctrl(ctx, SSL_CTRL_EXTRA_CHAIN_CERT, 0, x509) }
                    st.ok = st.ok && u == 1
                }
                st.any = true
            }
            let _ = unsafe { BIO_free(bio) }
            st.any && st.ok
        }
    })
    if (!certOk) {
        return Some(Exception("tls: failed to load certificate PEM"))
    }
    // 私钥
    let kb = keyPem.toArray()
    if (Int64(kb.size) > LargeSlabSize) {
        return Some(Exception("tls: key PEM too large (${kb.size} > ${LargeSlabSize})"))
    }
    let keyOk = pinned(kb, { p =>
        let bio = unsafe { BIO_new_mem_buf(p, Int32(kb.size)) }
        if (bio.isNull()) {
            false
        } else {
            let pkey = unsafe { PEM_read_bio_PrivateKey(bio, CPointer<Unit>(), CPointer<Unit>(), CPointer<Unit>()) }
            var r = false
            if (!pkey.isNull()) {
                let u = unsafe { SSL_CTX_use_PrivateKey(ctx, pkey) }
                unsafe { EVP_PKEY_free(pkey) }
                r = u == 1
            }
            let _ = unsafe { BIO_free(bio) }
            r
        }
    })
    if (!keyOk) {
        return Some(Exception("tls: failed to load key PEM"))
    }
    return None
}

// ALPN wire format：[len][proto]…，喂给 SSL_CTX_set_alpn_protos
func setAlpn(ctx: CPointer<Unit>, protos: ArrayList<String>): Unit {
    let wire = ArrayList<Byte>()
    for (proto in protos) {
        let pb = proto.toArray()
        if (pb.size == 0 || pb.size > 255) {
            continue
        }
        wire.add(UInt8(pb.size))
        for (b in pb) {
            wire.add(b)
        }
    }
    if (wire.size == 0) {
        return
    }
    let arr = Array<Byte>(wire.size, repeat: 0)
    var i: Int64 = 0
    for (b in wire) {
        arr[i] = b
        i += 1
    }
    pinned(arr, { p =>
        unsafe {
            let _ = SSL_CTX_set_alpn_protos(ctx, p, UInt32(arr.size))
        }
    })
}

// 服务端 ALPN 选择：h2 优先，其次 http/1.1（供 Go gun/HTTP2 TLS 客户端；
// 未提供时 NOACK）。CFunc 回调不可捕获变量，策略固定。
type AlpnSelectFunc = CFunc<(CPointer<Unit>, CPointer<CPointer<UInt8>>, CPointer<UInt8>, CPointer<UInt8>, UInt32, CPointer<Unit>) -> Int32>

let alpnSelectH2First: AlpnSelectFunc = { ssl: CPointer<Unit>, out: CPointer<CPointer<UInt8>>,
    outlen: CPointer<UInt8>, inp: CPointer<UInt8>, inlen: UInt32, arg: CPointer<Unit> =>
    let _ = ssl
    let _ = arg
    unsafe {
        var off: UInt32 = 0
        var http1Off: Int64 = -1
        while (off < inlen) {
            let l = Int64(inp.read(Int64(off)))
            if (l <= 0 || UInt32(l) + off + 1 > inlen) {
                break
            }
            if (l == 2 && inp.read(Int64(off) + 1) == 104 && inp.read(Int64(off) + 2) == 50) {
                out.write(inp + (Int64(off) + 1))
                outlen.write(UInt8(2))
                return 0
            }
            if (l == 8 && inp.read(Int64(off) + 1) == 104 && inp.read(Int64(off) + 2) == 116 &&
                inp.read(Int64(off) + 3) == 116 && inp.read(Int64(off) + 4) == 112 &&
                inp.read(Int64(off) + 5) == 47 && inp.read(Int64(off) + 6) == 49 &&
                inp.read(Int64(off) + 7) == 46 && inp.read(Int64(off) + 8) == 49) {
                http1Off = Int64(off) + 1
            }
            off += UInt32(l) + 1
        }
        if (http1Off >= 0) {
            out.write(inp + http1Off)
            outlen.write(UInt8(8))
            return 0
        }
    }
    return 3
}

func setServerAlpn(ctx: CPointer<Unit>): Unit {
    unsafe {
        SSL_CTX_set_alpn_select_cb(ctx, alpnSelectH2First, CPointer<Unit>())
    }
}

// ===== 错误包装 =====

func tlsHandshakeError(err: Int32, isServer: Bool): Exception {
    let verb = if (isServer) {
        "SSL_accept"
    } else {
        "SSL_connect"
    }
    return Exception("tls: handshake failed: ${verb} error=${err}")
}

func tlsReadError(err: Int32): Exception {
    return Exception("tls: read failed: SSL_read error=${err}")
}

func tlsWriteError(err: Int32): Exception {
    return Exception("tls: write failed: SSL_write error=${err}")
}

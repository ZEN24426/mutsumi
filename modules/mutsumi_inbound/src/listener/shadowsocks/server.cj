package mutsumi_inbound.listener.shadowsocks

// 对齐 mihomo listener/sing_shadowsocks（v1.19.34：Users 多用户）+ shadowsocks
// AEAD 服务端语义。
//
// 实现范围：
//   - AEAD 密码（aes-128/192/256-gcm、chacha20-ietf-poly1305、xchacha20-ietf-poly1305）；
//     流密码[-]
//   - 2022-blake3 TCP/UDP（单用户 password / 多用户 password=iPSK + users=uPSK，EIH）
//   - 单密码（Password）与多用户（Users: username→password）互斥，上游遗留 AEAD 语义
//   - TCP：读盐 + 首个加密长度块 → 逐用户试解定位身份 → 解析目标地址 → tunnel
//   - UDP：逐包 [salt][Seal([目标addr][payload])]；响应 [新salt][Seal([远端addr][数据])]
//   - 服务端写向：随机盐 + AeadWriter（惰性）
//
// 差异（[-]）：mux-option/res-tls/jls/kcp-tun、2022 UDP session 表无 TTL 淘汰、
// 多地址监听之外的 QoS 未移植。shadow-tls 自批 154-F 起按上游**中继模型**在
// 监听器层包装（listener/shadowtls.Builder），simple-obfs 仍按原样在连接层包裹。

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.context
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.pool.{RawSlab, SmallSlabPool, CopyArrayToRaw}
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_proto.transport.socks5
import mutsumi_proto.transport.shadowsocks as ss
import mutsumi_proto.transport.simpleobfs as obfs
import mutsumi_inbound.listener.shadowtls as stlsListener

let payloadMask: Int64 = 0x3FFF

// SSUser：一个密码候选（username 为空表示单密码模式）。
class SSUser {
    let name: String
    let cipher: ss.AeadMetaCipher

    init(name: String, cipher: ss.AeadMetaCipher) {
        this.name = name
        this.cipher = cipher
    }
}

public class Listener {
    let mux: Mutex
    var closed: Bool = false
    let config: LC.ShadowsocksServer
    let listeners: ArrayList<net.Listener>
    let udpConns: ArrayList<net.PacketConn>
    let users: ArrayList<SSUser>
    let saltSize: Int64
    let method2022: Option<ss.Method2022>
    let users2022: Array<ss.SS2022User>
    let udp2022: Option<ss.SS2022UDPHandler>
    let replay2022: Option<ss.SS2022ReplayFilter>
    let obfsMode: String
    let shadowBuilder: Option<stlsListener.Builder>

    init(config: LC.ShadowsocksServer, users: ArrayList<SSUser>, saltSize: Int64,
        method2022: Option<ss.Method2022>, users2022: Array<ss.SS2022User>,
        udp2022: Option<ss.SS2022UDPHandler>, replay2022: Option<ss.SS2022ReplayFilter>,
        obfsMode: String, shadowBuilder: Option<stlsListener.Builder>) {
        this.mux = Mutex()
        this.config = config
        this.listeners = ArrayList<net.Listener>()
        this.udpConns = ArrayList<net.PacketConn>()
        this.users = users
        this.saltSize = saltSize
        this.method2022 = method2022
        this.users2022 = users2022
        this.udp2022 = udp2022
        this.replay2022 = replay2022
        this.obfsMode = obfsMode
        this.shadowBuilder = shadowBuilder
    }

    public func Close(): Unit {
        mux.lock()
        this.closed = true
        mux.unlock()
        for (l in this.listeners) {
            try {
                l.Close()
            } catch (_: Exception) {
                ()
            }
        }
        for (pc in this.udpConns) {
            try {
                pc.Close()
            } catch (_: Exception) {
                ()
            }
        }
    }

    public func AddressList(): Array<net.Addr> {
        let out = ArrayList<net.Addr>()
        for (l in this.listeners) {
            out.add(l.Addr())
        }
        return out.toArray()
    }

    public func Config(): String {
        return "shadowsocks{listen=${this.config.Listen},cipher=${this.config.Cipher},udp=${this.config.Udp}}"
    }
}

// buildCipher：method + password → AeadMetaCipher（仅 AEAD；流密码/2022 报错）。
func buildCipher(method: String, password: String): (Option<ss.AeadMetaCipher>, Option<Exception>) {
    let (c, err) = ss.PickCipher(method, Array<Byte>(0, repeat: 0), password)
    if (err.isSome()) {
        return (None, err)
    }
    let core = c as ss.CoreAeadCipher
    if (core.isNone()) {
        return (None, Some(Exception("shadowsocks: unsupported method: ${method} (only AEAD supported)")))
    }
    let meta = core.getOrThrow().Aead as ss.AeadMetaCipher
    if (meta.isNone()) {
        return (None, Some(Exception("shadowsocks: unsupported method: ${method} (only AEAD supported)")))
    }
    return (Some(meta.getOrThrow()), None)
}

// New：对照上游 sing_shadowsocks.New 的 AEAD 子集。
public func New(config: LC.ShadowsocksServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    if (config.Password == "" && config.Users.size == 0) {
        return (None, Some(Exception("shadowsocks: missing password")))
    }
    if (config.Password != "" && config.Users.size > 0 &&
        !config.Cipher.startsWith("2022-blake3-")) {
        return (None, Some(Exception(
            "shadowsocks: password must be empty when users is set for method: ${config.Cipher}")))
    }

    let users = ArrayList<SSUser>()
    var method2022: Option<ss.Method2022> = None
    var users2022 = Array<ss.SS2022User>(0, repeat: ss.SS2022User("", Array<Byte>(0, repeat: 0)))
    var udp2022: Option<ss.SS2022UDPHandler> = None
    var replay2022: Option<ss.SS2022ReplayFilter> = None
    var obfsMode = ""
    var shadowBuilder: Option<stlsListener.Builder> = None
    // 对照 tcp.go:67-73：启用时先建 Builder，配置校验全在 NewServerConfig 里
    // （版本、wildcard-sni、默认握手信息是否齐全）。中继模型下服务端**不需要证书**。
    if (config.ShadowTLS.Enable) {
        let (b, berr) = stlsListener.New(config.ShadowTLS, tunnel)
        if (berr.isSome()) {
            return (None, berr)
        }
        shadowBuilder = b
    }
    var saltSize: Int64 = 0
    if (config.Cipher.startsWith("2022-blake3-")) {
        let (m, merr) = ss.NewSS2022WithPassword(config.Cipher, config.Password)
        if (merr.isSome()) {
            return (None, merr)
        }
        let method = m.getOrThrow()
        method2022 = Some(method)
        saltSize = method.KeySaltLength
        if (config.Users.size > 0) {
            let ul = ArrayList<ss.SS2022User>()
            for (name in config.Users.keys()) {
                let pwd = config.Users.get(name).getOrThrow()
                let kb = try {
                    StdEncoding.decode(pwd)
                } catch (e: Exception) {
                    return (None, Some(Exception("shadowsocks 2022 user ${name}: decode key: ${e.message}")))
                }
                let (uk, uerr) = ss.NormalizePSK2022(kb, method.KeySaltLength)
                if (uerr.isSome()) {
                    return (None, Some(Exception("shadowsocks 2022 user ${name}: ${uerr.getOrThrow().message}")))
                }
                ul.add(ss.SS2022User(name, uk))
            }
            users2022 = ul.toArray()
        }
        replay2022 = Some(ss.SS2022ReplayFilter())
        if (config.Udp) {
            udp2022 = Some(ss.SS2022UDPHandler(method, users2022))
        }
    } else {
        if (config.Users.size > 0) {
            for (name in config.Users.keys()) {
                let pwd = config.Users.get(name).getOrThrow()
                let (c, err) = buildCipher(config.Cipher, pwd)
                if (err.isSome()) {
                    return (None, err)
                }
                users.add(SSUser(name, c.getOrThrow()))
            }
        } else {
            let (c, err) = buildCipher(config.Cipher, config.Password)
            if (err.isSome()) {
                return (None, err)
            }
            users.add(SSUser("", c.getOrThrow()))
        }
        if (users.size == 0) {
            return (None, Some(Exception("shadowsocks: no users")))
        }
        saltSize = users[0].cipher.SaltSize()
    }

    if (config.SimpleObfs.Enable) {
        if (config.SimpleObfs.Mode != "http" && config.SimpleObfs.Mode != "tls") {
            return (None, Some(Exception(
                "unsupported simple obfs mode: ${config.SimpleObfs.Mode}")))
        }
        obfsMode = config.SimpleObfs.Mode
    }

    var adds = additions
    if (adds.size == 0) {
        adds = [inbound.WithInName("DEFAULT-SHADOWSOCKS"), inbound.WithSpecialRules("")]
    }
    let finalAdds = adds

    let sl = Listener(config, users, saltSize, method2022, users2022, udp2022, replay2022, obfsMode, shadowBuilder)
    for (addr in config.Listen.split(",")) {
        var l: net.Listener = try {
            lc.Listen(context.Background(), "tcp", addr)
        } catch (e: Exception) {
            sl.Close()
            return (None, Some(e))
        }
        // 对照 tcp.go:116-118：shadow-tls 包在监听器层（res-tls/jls 的分支本仓无）
        match (shadowBuilder) {
            case Some(b) =>
                l = b.NewListener(l)
            case None =>
                ()
        }
        sl.listeners.add(l)
        let acceptL = l
        spawn {
            while (true) {
                let conn: net.Conn
                try {
                    conn = acceptL.Accept()
                } catch (e: Exception) {
                    if (sl.closed) {
                        break
                    }
                    continue
                }
                spawn {
                    // 对照 tcp.go:175-181：v3 握手带回来的用户名进 additions
                    let adds = withStlsUser(conn, finalAdds)
                    let wrapped = obfsWrap(sl, conn)
                    if (sl.method2022.isSome()) {
                        handleConn2022(sl, wrapped, tunnel, adds)
                    } else {
                        handleConn(sl, wrapped, tunnel, adds)
                    }
                }
            }
        }

        if (config.Udp) {
            let pc: net.PacketConn = try {
                lc.ListenPacket(context.Background(), "udp", addr)
            } catch (e: Exception) {
                sl.Close()
                return (None, Some(e))
            }
            sl.udpConns.add(pc)
            let enc = net.NewEnhancePacketConn(pc)
            spawn {
                while (true) {
                    let res = enc.WaitReadFrom()
                    if (res.Err.isSome()) {
                        res.Put()
                        if (sl.closed) {
                            break
                        }
                        continue
                    }
                    handleUDP(sl, pc, res.Data, res.Addr, res.Put, tunnel, finalAdds)
                }
            }
        }
    }
    if (sl.listeners.size == 0) {
        return (None, Some(Exception("shadowsocks: empty listen address")))
    }
    return (Some(sl), None)
}

// incNonce：小端无符号自增（AEAD nonce，自零起逐块 +1）。
func incNonce(n: Array<Byte>): Unit {
    for (i in 0..n.size) {
        n[i] = UInt8((UInt32(n[i]) + 1) & 0xff)
        if (n[i] != 0) {
            return
        }
    }
}

func emptyBytes(): Array<Byte> {
    return Array<Byte>(0, repeat: 0)
}

// withStlsUser：对照 tcp.go:175-181。只有 v3 的用户名认证会带值；v1/v2 无值时
// 原样沿用调用方传入的 additions（不复制一份，避免每条连接多一次分配）。
func withStlsUser(conn: net.Conn,
    adds: Array<inbound.Addition>): Array<inbound.Addition> {
    let (user, loaded) = stlsListener.UserFromConn(conn)
    if (!loaded) {
        return adds
    }
    let out = ArrayList<inbound.Addition>(adds)
    out.add(inbound.WithInUser(user))
    return out.toArray()
}

// obfsWrap：按 simple-obfs 配置包裹原始 TCP（无插件则原样返回）。
func obfsWrap(l: Listener, conn: net.Conn): net.Conn {
    if (l.obfsMode == "http") {
        return obfs.HTTPObfsServer(conn)
    }
    if (l.obfsMode == "tls") {
        return obfs.TLSObfsServer(conn)
    }
    return conn
}

// handleConn：读盐 + 首个加密长度块，逐用户试解（AEAD tag 认证即身份判定）。
func handleConn(l: Listener, conn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): Unit {
    let salt = Array<Byte>(l.saltSize, repeat: 0)
    let (_, serr) = io.ReadFull(conn, salt, 0, l.saltSize)
    if (serr.isSome()) {
        conn.Close()
        return
    }
    // 同一 method 下 tag 长度恒定；用首个用户派生探针（不消费数据）
    let tag = l.users[0].cipher.Decrypter(salt).Overhead()
    let lenBlock = Array<Byte>(2 + tag, repeat: 0)
    let (_, lerr) = io.ReadFull(conn, lenBlock, 0, lenBlock.size)
    if (lerr.isSome()) {
        conn.Close()
        return
    }

    for (u in l.users) {
        let dec = u.cipher.Decrypter(salt)
        let nonce = Array<Byte>(dec.NonceSize(), repeat: 0)
        let (lenPlain, oerr) = dec.Open(nonce, lenBlock, emptyBytes())
        if (oerr.isSome()) {
            continue // 该密码 tag 不匹配，试下一个用户
        }
        if (lenPlain.size < 2) {
            break
        }
        incNonce(nonce)
        let size = ((Int64(lenPlain[0]) << 8) + Int64(lenPlain[1])) & payloadMask
        if (size <= 0) {
            break
        }
        let sealedPay = Array<Byte>(size + tag, repeat: 0)
        let (_, perr) = io.ReadFull(conn, sealedPay, 0, sealedPay.size)
        if (perr.isSome()) {
            conn.Close()
            return
        }
        let (plain, oerr2) = dec.Open(nonce, sealedPay, emptyBytes())
        if (oerr2.isSome()) {
            break
        }
        incNonce(nonce)
        let (t, terr) = ss.ParseSocksTarget(plain)
        if (terr.isSome()) {
            conn.Close()
            return
        }
        let target = socks5.Addr(ss.WriteSocksTarget(t.Atyp, t.Addr, t.Port))
        let reader = PrefixedReader(t.Rest, ss.AeadReader(conn, dec, nonceInit: Some(nonce)))
        let sc = ShadowConn(conn, u.cipher, reader)
        let adds = ArrayList<inbound.Addition>(additions)
        if (u.name != "") {
            adds.add(inbound.WithInUser(u.name))
        }
        let (c2, metadata) = inbound.NewSocket(target, sc, constant.Type.SHADOWSOCKS, adds.toArray())
        tunnel.HandleTCPConn(c2, metadata)
        return
    }
    conn.Close()
}

// handleConn2022：2022-blake3 握手（EIH/单用户）→ 目标地址 → tunnel。
func handleConn2022(l: Listener, conn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): Unit {
    let method = l.method2022.getOrThrow()
    let (res, err) = ss.SS2022Accept(conn, method, l.users2022, replay: l.replay2022)
    if (err.isSome()) {
        conn.Close()
        return
    }
    let r = res.getOrThrow()
    let target = socks5.Addr(r.Target)
    let adds = ArrayList<inbound.Addition>(additions)
    if (r.User != "") {
        adds.add(inbound.WithInUser(r.User))
    }
    let (c2, metadata) = inbound.NewSocket(target, r.Conn, constant.Type.SHADOWSOCKS,
        adds.toArray())
    tunnel.HandleTCPConn(c2, metadata)
}

// PrefixedReader：先吐出试解阶段已解出的余量（首块目标地址之后的载荷）。
class PrefixedReader <: io.Reader {
    private var prefix: Array<Byte>
    private let inner: io.Reader

    init(prefix: Array<Byte>, inner: io.Reader) {
        this.prefix = prefix
        this.inner = inner
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (prefix.size > 0) {
            let n = if (length < prefix.size) { length } else { prefix.size }
            buffer[offset..(offset + n)] = prefix[0..n]
            prefix = prefix[n..prefix.size]
            return (n, None)
        }
        return inner.Read(buffer, offset, length)
    }

    func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        if (slab.size <= 0) {
            return (0, None)
        }
        if (prefix.size > 0) {
            let n = if (slab.size < prefix.size) { slab.size } else { prefix.size }
            CopyArrayToRaw(prefix, 0, slab.ptr, n)
            prefix = prefix[n..prefix.size]
            return (n, None)
        }
        match (inner) {
            case ar: ss.AeadReader =>
                return ar.ReadSlab(slab)
            case _ =>
                let tmp = Array<Byte>(slab.size, repeat: 0)
                let (n, err) = Read(tmp, 0, slab.size)
                if (n > 0) {
                    CopyArrayToRaw(tmp, 0, slab.ptr, n)
                }
                return (n, err)
        }
    }
}

// ShadowConn：服务端 AEAD 连接（读向已建好 reader；写向惰性写随机盐 + AeadWriter）。
class ShadowConn <: net.Conn & net.SlabConn & net.WithUpstream {
    private let conn: net.Conn
    private let cipher: ss.AeadMetaCipher
    private let reader: io.Reader
    private let slabInner: Option<net.SlabConn>
    private var writer: Option<ss.AeadWriter>
    private let saltSize: Int64

    init(conn: net.Conn, cipher: ss.AeadMetaCipher, reader: io.Reader) {
        this.conn = conn
        this.cipher = cipher
        this.reader = reader
        this.slabInner = net.SlabChain(conn)
        this.writer = None
        this.saltSize = cipher.SaltSize()
    }

    private func ensureWriter(): Option<Exception> {
        match (writer) {
            case Some(_) =>
                return None
            case None =>
                let salt = cryptoRand(saltSize)
                let err: Option<Exception> = match (slabInner) {
                    case Some(si) =>
                        let small = SmallSlabPool.Borrow()
                        try {
                            CopyArrayToRaw(salt, 0, small.ptr, salt.size)
                            si.WriteSlab(small, salt.size)
                        } finally {
                            SmallSlabPool.Release(small)
                        }
                    case None =>
                        var off: Int64 = 0
                        var werr: Option<Exception> = None
                        while (off < salt.size) {
                            let (n, e) = conn.Write(salt, off, salt.size - off)
                            if (e.isSome()) {
                                werr = e
                                break
                            }
                            if (n <= 0) {
                                werr = Some(Exception("shadowsocks: short salt write"))
                                break
                            }
                            off += n
                        }
                        werr
                }
                if (err.isSome()) {
                    return err
                }
                writer = Some(ss.AeadWriter(conn, cipher.Encrypter(salt)))
                return None
        }
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return reader.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        let err = ensureWriter()
        if (err.isSome()) {
            return (0, err)
        }
        return writer.getOrThrow().Write(b, offset, length)
    }

    public func ReadSlab(slab: RawSlab): (Int64, Option<Exception>) {
        match (reader) {
            case pr: PrefixedReader =>
                return pr.ReadSlab(slab)
            case ar: ss.AeadReader =>
                return ar.ReadSlab(slab)
            case _ =>
                let tmp = Array<Byte>(slab.size, repeat: 0)
                let (n, err) = reader.Read(tmp, 0, slab.size)
                if (n > 0) {
                    CopyArrayToRaw(tmp, 0, slab.ptr, n)
                }
                return (n, err)
        }
    }

    public func WriteSlab(slab: RawSlab, length: Int64): Option<Exception> {
        let err = ensureWriter()
        if (err.isSome()) {
            return err
        }
        return writer.getOrThrow().WriteSlab(slab, length)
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
        return conn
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

// SsPacket：shadowsocks UDP 入站包；WriteBack 输出 [新盐][Seal([远端addr][数据])]。
class SsPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let pc: net.PacketConn
    private let cipher: ss.AeadMetaCipher
    private let source: net.Addr
    private var payload: Array<Byte>
    private var putFn: Option<() -> Unit>

    init(pc: net.PacketConn, cipher: ss.AeadMetaCipher, source: net.Addr,
        payload: Array<Byte>, put: () -> Unit) {
        this.pc = pc
        this.cipher = cipher
        this.source = source
        this.payload = payload
        this.putFn = Some(put)
    }

    public func Data(): Array<Byte> {
        return payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        match (socks5.ParseAddrToSocksAddr(addr)) {
            case Some(socksAddr) =>
                // SS UDP 响应明文 = [目标addr][payload]（无 SOCKS5 RSV/FRAG 头）
                let ab = socksAddr.B
                let plain = Array<Byte>(ab.size + b.size, repeat: 0)
                plain[0..ab.size] = ab[0..ab.size]
                plain[ab.size..(ab.size + b.size)] = b[0..b.size]
                let (pkt, e2) = ss.AeadPack(plain, cipher)
                if (e2.isSome()) {
                    return (0, e2)
                }
                return pc.WriteTo(pkt, 0, pkt.size, source)
            case None =>
                return (0, Some(socks5.ErrAddressNotSupported))
        }
    }

    public func LocalAddr(): net.Addr {
        return source
    }

    public func InAddr(): net.Addr {
        return pc.LocalAddr()
    }

    public func Drop(): Unit {
        match (putFn) {
            case Some(put) =>
                put()
                putFn = None
            case None =>
                ()
        }
        payload = Array<Byte>(0, repeat: 0)
    }
}

// SsPacket2022：2022 UDP 入站包；WriteBack 走 session（服务器 sessionId/包序）。
class SsPacket2022 <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let pc: net.PacketConn
    private let handler: ss.SS2022UDPHandler
    private let session: ss.SS2022UdpSession
    private let source: net.Addr
    private var payload: Array<Byte>
    private var putFn: Option<() -> Unit>

    init(pc: net.PacketConn, handler: ss.SS2022UDPHandler, session: ss.SS2022UdpSession,
        source: net.Addr, payload: Array<Byte>, put: () -> Unit) {
        this.pc = pc
        this.handler = handler
        this.session = session
        this.source = source
        this.payload = payload
        this.putFn = Some(put)
    }

    public func Data(): Array<Byte> {
        return payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        match (socks5.ParseAddrToSocksAddr(addr)) {
            case Some(socksAddr) =>
                let (pkt, e2) = handler.BuildResponse(session, b, socksAddr.B)
                if (e2.isSome()) {
                    return (0, e2)
                }
                return pc.WriteTo(pkt, 0, pkt.size, source)
            case None =>
                return (0, Some(socks5.ErrAddressNotSupported))
        }
    }

    public func LocalAddr(): net.Addr {
        return source
    }

    public func InAddr(): net.Addr {
        return pc.LocalAddr()
    }

    public func Drop(): Unit {
        match (putFn) {
            case Some(put) =>
                put()
                putFn = None
            case None =>
                ()
        }
        payload = Array<Byte>(0, repeat: 0)
    }
}

// handleUDP：逐用户解密；成功则解析目标并交给 tunnel，失败丢弃。
func handleUDP(l: Listener, pc: net.PacketConn, data: Array<Byte>, from: net.Addr,
    put: () -> Unit, tunnel: constant.Tunnel, additions: Array<inbound.Addition>): Unit {
    if (let Some(h) <- l.udp2022) {
        let (infoOpt, perr) = h.Parse(data, from)
        if (perr.isSome()) {
            put()
            return
        }
        let info = infoOpt.getOrThrow()
        let target = socks5.Addr(info.Target)
        let pkt = SsPacket2022(pc, h, info.Session, from, info.Payload, put)
        let adds = ArrayList<inbound.Addition>(additions)
        if (info.User != "") {
            adds.add(inbound.WithInUser(info.User))
        }
        let (p, metadata) = inbound.NewPacket(target, pkt, constant.Type.SHADOWSOCKS,
            adds.toArray())
        tunnel.HandleUDPPacket(p, metadata)
        return
    }
    for (u in l.users) {
        let saltSize = u.cipher.SaltSize()
        if (data.size < saltSize) {
            continue
        }
        let salt = Array<Byte>(saltSize, repeat: 0)
        salt[0..saltSize] = data[0..saltSize]
        let dec = u.cipher.Decrypter(salt)
        if (data.size < saltSize + dec.Overhead()) {
            continue
        }
        let body = Array<Byte>(data.size - saltSize, repeat: 0)
        body[0..body.size] = data[saltSize..data.size]
        let nonce = Array<Byte>(dec.NonceSize(), repeat: 0)
        let (plain, oerr) = dec.Open(nonce, body, emptyBytes())
        if (oerr.isSome()) {
            continue
        }
        let (t, terr) = ss.ParseSocksTarget(plain)
        if (terr.isSome()) {
            put()
            return
        }
        let target = socks5.Addr(ss.WriteSocksTarget(t.Atyp, t.Addr, t.Port))
        let pkt = SsPacket(pc, u.cipher, from, t.Rest, put)
        let adds = ArrayList<inbound.Addition>(additions)
        if (u.name != "") {
            adds.add(inbound.WithInUser(u.name))
        }
        let (p, metadata) = inbound.NewPacket(target, pkt, constant.Type.SHADOWSOCKS, adds.toArray())
        tunnel.HandleUDPPacket(p, metadata)
        return
    }
    put()
}
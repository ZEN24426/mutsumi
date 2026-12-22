package mutsumi_inbound.listener.socks

// 对齐 mihomo listener/socks/tcp.go。
// 差异：证书 TLS/ECH 链（tls.Config/ca/ech 组件）[-]，无证书 TLS 栈本批剥离；
// REALITY 自批 150-E4 接线（见 listener/reality）——未配 reality-config 即纯明文 SOCKS4/4A/5。

import std.collection.ArrayList

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_inbound.listener.auth as authStore
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.reality as reality
import mutsumi_log.log
import mutsumi_proto.transport.socks4
import mutsumi_proto.transport.socks5

public class Listener <: constant.Listener {
    private let listener: net.Listener
    private let addr: String
    // 注：Cangjie 的 private 为文件级，跨文件访问用包内可见（internal）。
    var closed: Bool = false

    init(listener: net.Listener, addr: String) {
        this.listener = listener
        this.addr = addr
    }

    // RawAddress implements C.Listener
    public func RawAddress(): String {
        return this.addr
    }

    // Address implements C.Listener
    public func Address(): String {
        return this.listener.Addr().toString()
    }

    // Close implements C.Listener
    public func Close(): Unit {
        this.closed = true
        this.listener.Close()
    }
}

public func New(addr: String, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    return NewWithConfig(defaultConfig(addr), inbound.NewListenConfig(), tunnel, additions)
}

public func NewWithConfig(config: LC.AuthServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    var isDefault = false
    var adds = additions
    if (adds.size == 0) {
        isDefault = true
        adds = [inbound.WithInName("DEFAULT-SOCKS"), inbound.WithSpecialRules("")]
    }
    // 闭包不能捕获可变局部变量，先固化为不可变。
    let isDefaultFinal = isDefault
    let finalAdds = adds

    let (rb, rbErr) = reality.BuilderForAuth(config, tunnel)
    if (rbErr.isSome()) {
        return (None, rbErr)
    }
    let rawL = try {
        lc.Listen(context.Background(), "tcp", config.Listen)
    } catch (e: Exception) {
        return (None, Some(e))
    }
    // REALITY 网关（批 150-E4，对照上游 socks/tcp.go：reality 优先于证书 TLS）
    let l: net.Listener = match (rb) {
        case Some(rb) =>
            rb.NewListener(rawL)
        case None =>
            rawL
    }

    let sl = Listener(l, config.Listen)

    spawn {
        while (true) {
            let c = try {
                l.Accept()
            } catch (e: Exception) {
                if (sl.closed) {
                    break
                }
                continue
            }
            var store = config.AuthStore
            if (isDefaultFinal || authStore.IsDefault(config.AuthStore)) {
                // only apply on default listener
                if (!inbound.IsRemoteAddrDisAllowed(c.RemoteAddr())) {
                    c.Close()
                    continue
                }
                if (inbound.SkipAuthRemoteAddr(c.RemoteAddr())) {
                    store = Some(authStore.Nil)
                }
            }
            let finalStore = store
            spawn {
                handleSocks(c, tunnel, finalStore, finalAdds)
            }
        }
    }

    return (Some(sl), None)
}

func handleSocks(conn: net.Conn, tunnel: constant.Tunnel, store: Option<constant.AuthStore>,
    additions: Array<inbound.Addition>): Unit {
    let bufConn = net.NewBufferedConn(conn)
    let (head, err) = bufConn.Peek(1)
    if (err.isSome()) {
        conn.Close()
        return
    }

    match (head[0]) {
        case h =>
            if (h == socks4.Version) {
                HandleSocks4(bufConn, tunnel, store, additions)
            } else if (h == socks5.Version) {
                HandleSocks5(bufConn, tunnel, store, additions)
            } else {
                conn.Close()
            }
    }
}

public func HandleSocks4(conn: net.Conn, tunnel: constant.Tunnel, store: Option<constant.AuthStore>,
    additions: Array<inbound.Addition>): Unit {
    let authenticator = authStoreAuthenticator(store)
    let (addr, _, user, err) = socks4.ServerHandshake(conn, authenticator)
    if (err.isSome()) {
        conn.Close()
        return
    }
    let adds = ArrayList<inbound.Addition>(additions)
    adds.add(inbound.WithInUser(user))
    match (socks5.ParseAddr(addr)) {
        case Some(target) =>
            let (c, metadata) = inbound.NewSocket(target, conn, constant.Type.SOCKS4, adds.toArray())
            tunnel.HandleTCPConn(c, metadata)
        case None =>
            // 防御：非法目标地址（上游此处会向下传递 nil，实际不可达）
            conn.Close()
    }
}

public func HandleSocks5(conn: net.Conn, tunnel: constant.Tunnel, store: Option<constant.AuthStore>,
    additions: Array<inbound.Addition>): Unit {
    let authenticator = authStoreAuthenticator(store)
    let (targetOpt, command, user, err) = socks5.ServerHandshake(conn, authenticator)
    if (err.isSome()) {
        conn.Close()
        return
    }
    if (command == socks5.CmdUDPAssociate) {
        conn.Close()
        discardUntilEOF(conn)
        return
    }
    let adds = ArrayList<inbound.Addition>(additions)
    adds.add(inbound.WithInUser(user))
    match (targetOpt) {
        case Some(target) =>
            let (c, metadata) = inbound.NewSocket(target, conn, constant.Type.SOCKS5, adds.toArray())
            tunnel.HandleTCPConn(c, metadata)
        case None =>
            conn.Close()
    }
}

func authStoreAuthenticator(store: Option<constant.AuthStore>): Option<constant.Authenticator> {
    match (store) {
        case Some(s) =>
            return s.Authenticator()
        case None =>
            return None
    }
}

func discardUntilEOF(conn: net.Conn): Unit {
    let buf = Array<Byte>(8192, repeat: 0)
    while (true) {
        let (n, err) = conn.Read(buf, 0, buf.size)
        if (err.isSome() || n <= 0) {
            return
        }
    }
}

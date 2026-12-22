package mutsumi_inbound.listener.mixed

// 对齐 mihomo listener/mixed/mixed.go。
// 差异：证书 TLS/ECH [-]（tls.Config/ca/ech 组件未接）；REALITY 自批 150-E4 接线
// （见 listener/reality）——未配 reality-config 时即纯明文 mixed（socks4/5 + http 嗅探分派）。

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_inbound.listener.auth as authStore
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.reality as reality
import mutsumi_inbound.listener.http
import mutsumi_inbound.listener.socks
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
    let config = LC.AuthServer()
    config.Enable = true
    config.Listen = addr
    config.AuthStore = Some(authStore.Default)
    return NewWithConfig(config, inbound.NewListenConfig(), tunnel, additions)
}

public func NewWithConfig(config: LC.AuthServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    var isDefault = false
    var adds = additions
    if (adds.size == 0) {
        isDefault = true
        adds = [inbound.WithInName("DEFAULT-MIXED"), inbound.WithSpecialRules("")]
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
    // REALITY 网关（批 150-E4，对照上游 mixed/mixed.go：reality 优先于证书 TLS）
    let l: net.Listener = match (rb) {
        case Some(rb) =>
            rb.NewListener(rawL)
        case None =>
            rawL
    }

    let ml = Listener(l, config.Listen)

    spawn {
        while (true) {
            let c = try {
                l.Accept()
            } catch (e: Exception) {
                if (ml.closed) {
                    break
                }
                continue
            }
            var store = config.AuthStore
            if (isDefaultFinal || authStore.IsDefault(config.AuthStore)) { // only apply on default listener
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
                handleConn(c, tunnel, finalStore, finalAdds)
            }
        }
    }

    return (Some(ml), None)
}

func handleConn(conn: net.Conn, tunnel: constant.Tunnel, store: Option<constant.AuthStore>,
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
                socks.HandleSocks4(bufConn, tunnel, store, additions)
            } else if (h == socks5.Version) {
                socks.HandleSocks5(bufConn, tunnel, store, additions)
            } else {
                http.HandleConn(bufConn, tunnel, store, additions)
            }
    }
}

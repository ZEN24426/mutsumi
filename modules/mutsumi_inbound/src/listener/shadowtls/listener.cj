package mutsumi_inbound.listener.shadowtls

// 对照 mihomo listener/shadowtls/listener.go（v1.19.34）。
//
// 上游没有独立的 "shadow-tls" 入站类型：它只是**监听器包装器**，由 7 个入站
// （shadowsocks / sing_shadowsocks / sing_vless / sing_vmess / trojan / snell /
// anytls）在 config 里嵌一段 shadow-tls 键，然后 `builder.NewListener(l)` 包一层。
// 握手成功的连接被 transport/shadowtls.Server 换成假 TLS 记录数据面（v2）或原样
// 裸 conn（v1）；v3 还会套 authenticatedConn 携带用户名，供内层入站 UserFromConn 取。
//
// 差异：[-] Go 的 panicLog 带 debug.Stack()，仓颉侧无栈可取，只记异常文本；
//   Go 的 handle 有 error 返回通道（拒绝→静默关闭），本仓回调没有，
//   因此普通握手拒绝用 StlsReject 表达并在 panicLog 里降级为 Debug。

import std.collection.{ArrayList, HashMap}

import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.inner
import mutsumi_log.log
import mutsumi_proto.transport.shadowtls as stls

// Builder：对照 shadowtls.Builder（持有已校验的 *shadowtls.ServerConfig）。
public class Builder {
    private let config: stls.ServerConfig

    public init(config: stls.ServerConfig) {
        this.config = config
    }

    // NewListener：listener.go:64-71。handle 抛异常 = Go 的 (nil, err) → 关连接。
    public func NewListener(l: net.Listener): net.Listener {
        let cfg = this.config
        return net.NewHandleContextListener(
            context.Background(),
            l,
            { ctx, c => stlsUpgrade(ctx, cfg, c) },
            Some({ e => stlsPanic(e) })
        )
    }
}

// StlsReject：对照 Go 的 `(nil, err)` 返回值——"这条连接不是我方流量"。
// 与 reality 批同一坑：仓颉侧回调只有 `(ctx, Conn) -> Conn`，没有错误通道，
// 于是上游静默关闭的普通拒绝在本仓必须表现为异常。用专门类型把它和真 panic
// 分开，panicLog 侧降级为 Debug：伪装端口每天的普通访客都会走到这里，
// 记 Error 会把日志淹掉（上游恰恰不会）。
class StlsReject <: Exception {
    init(msg: String) {
        super(msg)
    }
}

// stlsUpgrade：Server 返回 None/异常都表示"这条连接不是我方流量或握手失败"，
// 按上游一样抛出让 HandleContextListener 关掉它。
func stlsUpgrade(ctx: context.Context, cfg: stls.ServerConfig,
    c: net.Conn): net.Conn {
    let (sc, e) = stls.Server(ctx, c, cfg)
    if (e.isSome()) {
        throw StlsReject(e.getOrThrow().message)
    }
    if (sc.isNone()) {
        throw StlsReject("shadow-tls: handshake failed")
    }
    return sc.getOrThrow()
}

func stlsPanic(e: Exception): Unit {
    if (e is StlsReject) {
        log.Debugln("shadowtls: ${e.message}")
    } else {
        log.Errorln("shadowtls server panic: ${e.message}")
    }
}

// New：listener.go:20-62。handshake.dest 的拨号走 inner.HandleTcp(tunnel, …,
// handshake.proxy)，即伪装站点的 TLS 流量本身也可以再套一层出站代理。
public func New(config: LC.ShadowTLS,
    tunnel: constant.Tunnel): (Option<Builder>, Option<Exception>) {
    var handshakeForServerName = HashMap<String, stls.HandshakeConfig>()
    // 上游只在 version > 1 时才建 SNI 表（v1 不解析 ClientHello）
    if (config.Version > 1) {
        for (serverName in config.HandshakeForServerName.keys()) {
            let opts = config.HandshakeForServerName.get(serverName).getOrThrow()
            handshakeForServerName.add(serverName, buildHandshake(opts, tunnel))
        }
    }
    let users = ArrayList<stls.StlsUser>()
    for (user in config.Users.toArray()) {
        users.add(stls.StlsUser(user.Name, user.Password))
    }
    var wildcardSNI = stls.stlsWildcardSNIOff
    match (config.WildcardSNI) {
        case "authed" =>
            wildcardSNI = stls.stlsWildcardSNIAuthed
        case "all" =>
            wildcardSNI = stls.stlsWildcardSNIAll
        case _ =>
            wildcardSNI = stls.stlsWildcardSNIOff
    }
    let (serverConfig, err) = stls.NewServerConfig(config.Version, config.Password,
        users.toArray(), buildHandshake(config.Handshake, tunnel),
        handshakeForServerName, config.StrictMode, wildcardSNI)
    if (err.isSome()) {
        return (None, err)
    }
    return (Some(Builder(serverConfig.getOrThrow())), None)
}

func buildHandshake(handshake: LC.ShadowTLSHandshakeOptions,
    tunnel: constant.Tunnel): stls.HandshakeConfig {
    let proxy = handshake.Proxy
    let t = tunnel
    let dial: stls.StlsDial = { _, _, address => inner.HandleTcp(t, address, proxy) }
    return stls.HandshakeConfig(handshake.Dest, dial)
}

// UserFromConn：listener.go:73-75（v3 才有值；转给 transport 层沿 Upstream 链找）。
public func UserFromConn(conn: net.Conn): (String, Bool) {
    return stls.UserFromConn(conn)
}

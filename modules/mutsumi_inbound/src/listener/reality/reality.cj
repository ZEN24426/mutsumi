package mutsumi_inbound.listener.reality

// 对齐 mihomo listener/reality/reality.go（批 150-E4：REALITY 入站接线）。
//
// Go 侧结构：
//   Config.Build(tunnel) -> *Builder          // inbound 字段 -> utls.RealityConfig
//   Builder.NewListener(l) -> net.Listener    // common/net.NewHandleContextListener 包装
//     handle = utls.RealityServer(ctx, conn, cfg) -> (*utls.Conn, error)
//     成功再套 realityConnWrapper{Upstream/CloseWrite/Reader|WriterReplaceable}
//
// 本仓差异：
//   - utls.RealityServer 的等价物是 component/tls/reality_server.cj 的 realityServer()，
//     它返回 RealityAccept{conn,ours,relayed,lens,serverName,err}。Go 里"认证不过"和
//     "不是我的流量"都表现为返回 error（字节已在内部双向直传完），本仓同样是
//     conn=None/ours=false，由 handle 抛异常 → 连接被丢弃，不会交给协议服务端。
//   - realityConnWrapper 的四个方法已由 component/tls 的 RealityConn 直接实现，不再多包一层。
//   - LimitFallback{Upload,Download} 自批 150-E6 起接线：Build 把两个结构原样搬到
//     RealityServerConfig，访客直传路径在 component/tls/reality_server.cj 里套限速读器
//     （对照 utls/reality.go:449/567/572）。
//   - Build 的错误串与 Go 逐字一致。

import std.collection.ArrayList

import mutsumi_base.common.base64
import mutsumi_base.common.context
import mutsumi_base.common.net
import mutsumi_core.component.tls as ctls
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.inner
import mutsumi_log.log

const REALITY_SHORT_ID_LEN: Int64 = 8

// Builder 对照 reality.Builder：持有一份装配好的 RealityServerConfig。
public class Builder {
    public let config: ctls.RealityServerConfig

    init(config: ctls.RealityServerConfig) {
        this.config = config
    }

    // NewListener 对照 Builder.NewListener。非我方流量在 realityServer 内部已经
    // 双向直传完毕，这里只负责丢弃；只有真异常（越界/空指针之类）才按 panic 记 Error。
    public func NewListener(l: net.Listener): net.Listener {
        let rc = this.config
        net.NewHandleContextListener(
            context.Background(),
            l,
            { _, c => realityUpgrade(rc, c) },
            Some({ e => realityPanic(e) })
        )
    }
}

// RealityReject 表示"不是我方流量"（认证不过/hello 不可解析/目标异常）。
// realityServer 内部已经把该双向流直传并关闭，这里只是让 HandleContextListener
// 把它丢弃。用它而不是普通 Exception，是为了在 panicLog 侧降级为 Debug——
// 掩护站点每天的普通访客都会走到这里，记 Error 会淹掉日志。
class RealityReject <: Exception {
    init(msg: String) {
        super(msg)
    }
}

// realityUpgrade 对照 utls.RealityServer 的 (conn, error)：抛出即"丢弃这条连接"。
func realityUpgrade(rc: ctls.RealityServerConfig, c: net.Conn): net.Conn {
    let res = ctls.realityServer(c, rc)
    if (!res.ours || res.conn.isNone()) {
        throw RealityReject("REALITY: processed invalid connection")
    }
    res.conn.getOrThrow()
}

// realityPanic 对照 NewHandleContextListener 的 panicLog：Go 侧 handle 返回 error 时
// 静默关闭，只有真 panic 才打栈；本仓用异常表达同一区分。
func realityPanic(e: Exception): Unit {
    if (e is RealityReject) {
        log.Debugln("reality: ${e.message}")
    } else {
        log.Errorln("reality server panic: ${e.message}")
    }
}

// BuilderForAuth 对照 http/socks/mixed 三个 server.go 里重复的 reality 装配段
// （Go 逐字重复三遍，这里收成一个函数；错误串仍与 Go 保持一致）。
public func BuilderForAuth(config: LC.AuthServer, tunnel: constant.Tunnel): (Option<Builder>, Option<Exception>) {
    if (!config.Reality.Enabled()) {
        return (None, None)
    }
    if (config.Certificate != "") {
        return (None, Some(Exception("certificate is unavailable in reality")))
    }
    return Build(tunnel, config.Reality.Dest, config.Reality.PrivateKey,
        config.Reality.ShortId.toArray(), config.Reality.ServerNames.toArray(),
        config.Reality.MaxTimeDifference, config.Reality.Proxy,
        config.Reality.LimitFallbackUpload, config.Reality.LimitFallbackDownload)
}

// Build 对照 Config.Build(tunnel)：base64url 私钥、hex short-id（零填充到 8）、
// dest、server-names、max-time-difference(微秒)、以及走 inner.HandleTcp 的拨号器。
// 无限速的便捷形（测试与默认配置用）：上游是整份 Config 进 Build，本仓拆成位置参数，
// 少两个参数就少写两处 constant.LimitFallback() 默认值。
public func Build(tunnel: constant.Tunnel, dest: String, privateKey: String,
    shortIds: Array<String>, serverNames: Array<String>, maxTimeDifference: Int64,
    proxy: String): (Option<Builder>, Option<Exception>) {
    Build(tunnel, dest, privateKey, shortIds, serverNames, maxTimeDifference, proxy,
        constant.LimitFallback(), constant.LimitFallback())
}

public func Build(tunnel: constant.Tunnel, dest: String, privateKey: String,
    shortIds: Array<String>, serverNames: Array<String>, maxTimeDifference: Int64,
    proxy: String, limitUpload: constant.LimitFallback, limitDownload: constant.LimitFallback): (Option<Builder>, Option<Exception>) {
    let rc = ctls.RealityServerConfig()

    let priv = try {
        base64.RawURLEncoding.decode(privateKey)
    } catch (e: Exception) {
        return (None, Some(Exception("decode private key: ${e.message}")))
    }
    if (priv.size != 32) {
        return (None, Some(Exception("invalid private key")))
    }
    rc.privateKey = priv
    rc.dest = dest
    rc.maxTimeDiffUs = maxTimeDifference
    // 对照 reality.go:80-81 —— 结构体整体搬运，0 值即"不启用"
    rc.limitFallbackUpload = limitUpload
    rc.limitFallbackDownload = limitDownload

    let names = ArrayList<String>()
    for (n in serverNames) {
        names.add(n)
    }
    rc.serverNames = names.toArray()

    // Go 用 map[[8]byte]bool：不足 8 字节的 hex 由数组零填充天然补齐，这里复用
    // 客户端那份 parseRealityShortId（同规则、同补零），避免两处 hex 语义漂移。
    // 判定顺序也照 Go：先看 DecodedLen(= len/2) 是否越界，再看解码本身是否失败。
    let ids = ArrayList<Array<Byte>>()
    for (i in 0..shortIds.size) {
        let s = shortIds[i]
        if (s.size / 2 > REALITY_SHORT_ID_LEN) {
            return (None, Some(Exception("invalid short_id[${i}]: ${s}")))
        }
        match (ctls.parseRealityShortId(s)) {
            case None =>
                return (None, Some(Exception("decode short_id[${i}] '${s}': encoding/hex: invalid byte or odd length")))
            case Some(id) =>
                ids.add(id)
        }
    }
    rc.shortIds = ids.toArray()

    let wantProxy = proxy
    rc.dial = { address =>
        let (conn, err) = inner.HandleTcp(tunnel, address, wantProxy)
        match (err) {
            case Some(_) =>
                None
            case None =>
                conn
        }
    }
    rc.log = { m =>
        log.Debugln("REALITY ${m}")
    }

    (Some(Builder(rc)), None)
}

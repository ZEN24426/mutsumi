package mortis_ctl.hub

// 对齐 mihomo hub/hub.go（55 行）：配置入口。
// 覆盖：7 个 With* 选项工厂、ApplyConfig（含 applyRoute）、Parse。
// 差异：
//   1. Go `type Option func(*config.Config)` 的 typealias 会遮蔽 Cangjie
//      std Option，故不设别名：With* 工厂与 Parse 直接使用函数类型
//      `(config.Config) -> Unit`。
//   3. Parse 变参 options 以 Array 承载（默认空数组）。

import mortis_ctl.config
import mortis_ctl.hub.executor
import mortis_ctl.hub.route
import mutsumi_log.log

// WithExternalUI 设置外部 UI 目录。
public func WithExternalUI(externalUI: String): (config.Config) -> Unit {
    return { cfg: config.Config =>
        cfg.Controller.ExternalUI = externalUI
    }
}

// WithExternalController 设置外部控制器地址。
public func WithExternalController(externalController: String): (config.Config) -> Unit {
    return { cfg: config.Config =>
        cfg.Controller.ExternalController = externalController
    }
}

// WithExternalControllerTLS 设置外部控制器 TLS 地址。
public func WithExternalControllerTLS(externalControllerTLS: String): (config.Config) -> Unit {
    return { cfg: config.Config =>
        cfg.Controller.ExternalControllerTLS = externalControllerTLS
    }
}

// WithExternalControllerUnix 设置外部控制器 Unix socket 地址。
public func WithExternalControllerUnix(externalControllerUnix: String): (config.Config) -> Unit {
    return { cfg: config.Config =>
        cfg.Controller.ExternalControllerUnix = externalControllerUnix
    }
}

// WithExternalControllerPipe 设置外部控制器管道地址。
public func WithExternalControllerPipe(externalControllerPipe: String): (config.Config) -> Unit {
    return { cfg: config.Config =>
        cfg.Controller.ExternalControllerPipe = externalControllerPipe
    }
}

// WithExternalControllerRoutingMark 设置外部控制器路由标记。
public func WithExternalControllerRoutingMark(externalControllerRoutingMark: Int64): (config.Config) -> Unit {
    return { cfg: config.Config =>
        cfg.Controller.ExternalControllerRoutingMark = externalControllerRoutingMark
    }
}

// WithSecret 设置外部控制器访问密钥。
public func WithSecret(secret: String): (config.Config) -> Unit {
    return { cfg: config.Config =>
        cfg.Controller.Secret = secret
    }
}

// ApplyConfig 分发配置到所有子系统（含 ExternalController）。
public func ApplyConfig(cfg: config.Config): Unit {
    applyRoute(cfg)
    executor.ApplyConfig(cfg, true)
}

func routeConfigOf(cfg: config.Config): route.Config {
    let rc = route.Config()
    rc.Addr = cfg.Controller.ExternalController
    rc.TLSAddr = cfg.Controller.ExternalControllerTLS
    rc.UnixAddr = cfg.Controller.ExternalControllerUnix
    rc.PipeAddr = cfg.Controller.ExternalControllerPipe
    rc.RoutingMark = cfg.Controller.ExternalControllerRoutingMark
    rc.Secret = cfg.Controller.Secret
    rc.Certificate = cfg.TLS.Certificate
    rc.PrivateKey = cfg.TLS.PrivateKey
    rc.ClientAuthType = cfg.TLS.ClientAuthType
    rc.ClientAuthCert = cfg.TLS.ClientAuthCert
    rc.EchKey = cfg.TLS.EchKey
    rc.DohServer = cfg.Controller.ExternalDohServer
    rc.IsDebug = cfg.General.LogLevel == log.LogLevel.DEBUG
    rc.Cors.AllowOrigins = cfg.Controller.Cors.AllowOrigins
    rc.Cors.AllowPrivateNetwork = cfg.Controller.Cors.AllowPrivateNetwork
    return rc
}

func applyRoute(cfg: config.Config): Unit {
    if (cfg.Controller.ExternalUI != "") {
        route.SetUIPath(cfg.Controller.ExternalUI)
    }
    let rc = routeConfigOf(cfg)
    if (let Some(e) <- route.ValidateControllerAuth(rc)) {
        log.Errorln("External controller refused: ${e.message}")
        return
    }
    route.ReCreateServer(rc)
}

// Parse 程序入口：解析 + 选项 + 分发（上游 Parse）。
public func Parse(configBytes: Array<Byte>,
    options!: Array<(config.Config) -> Unit> = Array<(config.Config) -> Unit>()): Option<Exception> {
    let (cfgOpt, parseErr) = if (configBytes.size != 0) {
        executor.ParseWithBytes(configBytes)
    } else {
        executor.Parse()
    }
    if (let Some(e) <- parseErr) {
        return Some(e)
    }
    if (let Some(cfg) <- cfgOpt) {
        for (option in options) {
            option(cfg)
        }
        let rc = routeConfigOf(cfg)
        if (let Some(e) <- route.ValidateControllerAuth(rc)) {
            return Some(e)
        }
        ApplyConfig(cfg)
    }
    return None
}

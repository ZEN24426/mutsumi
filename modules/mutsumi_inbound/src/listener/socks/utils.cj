package mutsumi_inbound.listener.socks

// 对齐 mihomo listener/socks/utils.go（defaultConfig）。

import mutsumi_inbound.listener.auth as authStore
import mutsumi_inbound.listener.config as LC

func defaultConfig(addr: String): LC.AuthServer {
    let config = LC.AuthServer()
    config.Enable = true
    config.Listen = addr
    config.AuthStore = Some(authStore.Default)
    return config
}

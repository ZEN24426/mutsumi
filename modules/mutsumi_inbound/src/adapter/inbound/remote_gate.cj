package mutsumi_inbound.adapter.inbound

import mutsumi_base.common.net

public func CheckRemoteAuth(conn: net.Conn): (Bool, Bool) {
    try {
        let remote = conn.RemoteAddr()
        let allowed = IsRemoteAddrDisAllowed(remote)
        let skipAuth = allowed && SkipAuthRemoteAddr(remote)
        return (allowed, skipAuth)
    } catch (_: Exception) {
        return (false, false)
    }
}

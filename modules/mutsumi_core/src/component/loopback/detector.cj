package mutsumi_core.component.loopback

// 对齐 mihomo component/loopback/detector.go。
// 差异：Go 的 nil-Detector（DISABLE_LOOPBACK_DETECTOR 时 NewDetector 返回 nil，
// 方法 nil-safe 直通）在 Cangjie 无空引用——NewDetector 返回 Option<Detector>，
// 调用方 match 后直通；CMFA 恒 false，环境变量 DISABLE_LOOPBACK_DETECTOR
// 由调用方解析后传入。

import std.env

import mutsumi_contract.common.callback
import mutsumi_base.common.netip
import mutsumi_base.common.xsync
import mutsumi_core.component.iface
import mutsumi_contract.constant

public let ErrReject: Exception = Exception("reject loopback connection")

public class Detector {
    let connMap = xsync.New<netip.AddrPort, Unit>()
    let packetConnMap = xsync.New<UInt16, Unit>()

    public init() {
    }
}

// NewDetector：DISABLE_LOOPBACK_DETECTOR=true 时返回 None（直通语义）。
public func NewDetector(): Option<Detector> {
    let disabled = match (env.getVariable("DISABLE_LOOPBACK_DETECTOR")) {
        case Some(v) => v == "1" || v == "true" || v == "TRUE" || v == "True"
        case None => false
    }
    if (disabled) {
        return None
    }
    return Some(Detector())
}

// NewConn：注册 conn 本地端点，Close 时注销。
public func NewConn(l: Detector, conn: constant.Conn): constant.Conn {
    let metadata = constant.Metadata()
    metadata.SetRemoteAddr(conn.LocalAddr())
    let connAddr = metadata.AddrPort()
    if (!connAddr.IsValid()) {
        return conn
    }
    l.connMap.Store(connAddr, ())
    return callback.NewCloseCallbackConn(conn, { => l.connMap.Delete(connAddr) })
}

// NewPacketConn：注册 conn 本地端口，Close 时注销。
public func NewPacketConn(l: Detector, conn: constant.PacketConn): constant.PacketConn {
    let metadata = constant.Metadata()
    metadata.SetRemoteAddr(conn.LocalAddr())
    let connAddr = metadata.AddrPort()
    if (!connAddr.IsValid()) {
        return conn
    }
    let port = connAddr.Port()
    l.packetConnMap.Store(port, ())
    return callback.NewCloseCallbackPacketConn(conn, { => l.packetConnMap.Delete(port) })
}

// CheckConn：metadata 源端点是否命中已注册 TCP 连接。
// 命中返回 Some(reject 异常)，否则 None。
public func CheckConn(l: Detector, metadata: constant.Metadata): Option<Exception> {
    let connAddr = metadata.SourceAddrPort()
    if (!connAddr.IsValid()) {
        return None
    }
    match (l.connMap.Load(connAddr)) {
        case Some(_) =>
            return Some(Exception("${ErrReject.message} to: ${metadata.RemoteAddress()}"))
        case None =>
            return None
    }
}

// CheckPacketConn：metadata 源端点（本机/回环 IP）端口是否命中已注册 UDP 端口。
public func CheckPacketConn(l: Detector, metadata: constant.Metadata): Option<Exception> {
    let connAddr = metadata.SourceAddrPort()
    if (!connAddr.IsValid()) {
        return None
    }

    let (isLocalIp, err) = iface.IsLocalIp(connAddr.addr)
    if (err.isSome()) {
        return err
    }
    if (!isLocalIp && !connAddr.addr.IsLoopback()) {
        return None
    }

    match (l.packetConnMap.Load(connAddr.Port())) {
        case Some(_) =>
            return Some(Exception("${ErrReject.message} to: ${metadata.RemoteAddress()}"))
        case None =>
            return None
    }
}

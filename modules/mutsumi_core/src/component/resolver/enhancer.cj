package mutsumi_core.component.resolver

// 对照 mihomo component/resolver/enhancer.go。
// 差异：Go 的 Enhancer 全局门面函数在 mapper 为 nil 时返回零值；
// Cangjie Option<Enhancer> 判空后走同一兜底。

import mutsumi_base.common.netip

public var DefaultHostMapper: Option<Enhancer> = None

// Enhancer 是 Fake-IP / hosts 映射增强接口（对照 Go resolver.Enhancer）
public interface Enhancer {
    func FakeIPEnabled(): Bool
    func MappingEnabled(): Bool
    func IsFakeIP(ip: netip.Addr): Bool
    func IsFakeBroadcastIP(ip: netip.Addr): Bool
    func IsExistFakeIP(ip: netip.Addr): Bool
    func FindHostByIP(ip: netip.Addr): (String, Bool)
    func FlushFakeIP(): Option<Exception>
    func InsertHostByIP(ip: netip.Addr, host: String): Unit
    func StoreFakePoolState(): Unit
}

public func FakeIPEnabled(): Bool {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            return mapper.FakeIPEnabled()
        case None =>
            return false
    }
}

public func MappingEnabled(): Bool {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            return mapper.MappingEnabled()
        case None =>
            return false
    }
}

public func IsFakeIP(ip: netip.Addr): Bool {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            return mapper.IsFakeIP(ip)
        case None =>
            return false
    }
}

public func IsFakeBroadcastIP(ip: netip.Addr): Bool {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            return mapper.IsFakeBroadcastIP(ip)
        case None =>
            return false
    }
}

public func IsExistFakeIP(ip: netip.Addr): Bool {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            return mapper.IsExistFakeIP(ip)
        case None =>
            return false
    }
}

public func InsertHostByIP(ip: netip.Addr, host: String): Unit {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            mapper.InsertHostByIP(ip, host)
        case None =>
            ()
    }
}

public func FindHostByIP(ip: netip.Addr): (String, Bool) {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            return mapper.FindHostByIP(ip)
        case None =>
            return ("", false)
    }
}

public func FlushFakeIP(): Option<Exception> {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            return mapper.FlushFakeIP()
        case None =>
            return None
    }
}

public func StoreFakePoolState(): Unit {
    match (DefaultHostMapper) {
        case Some(mapper) =>
            mapper.StoreFakePoolState()
        case None =>
            ()
    }
}

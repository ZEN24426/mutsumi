package mutsumi_base.common.net

public interface CustomAddr <: Addr {
    func RawAddr(): Addr
}

class CustomAddrImpl <: CustomAddr {
    let networkStr: String
    let addrStr: String
    let rawAddr: Addr

    init(networkStr: String, addrStr: String, rawAddr: Addr) {
        this.networkStr = networkStr
        this.addrStr = addrStr
        this.rawAddr = rawAddr
    }

    public func Network(): String {
        return networkStr
    }

    public func toString(): String {
        return addrStr
    }

    public func RawAddr(): Addr {
        return rawAddr
    }
}

public func NewCustomAddr(networkStr: String, addrStr: String, rawAddr: Addr): CustomAddr {
    return CustomAddrImpl(networkStr, addrStr, rawAddr)
}

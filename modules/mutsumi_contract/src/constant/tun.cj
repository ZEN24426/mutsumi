package mutsumi_contract.constant

import mutsumi_base.common.utils

public enum TUNStack {
    TunGvisor | TunSystem | TunMixed | TunMips

    public func toString(): String {
        match (this) {
            case TUNStack.TunGvisor =>
                return "gVisor"
            case TUNStack.TunSystem =>
                return "System"
            case TUNStack.TunMixed =>
                return "Mixed"
            case TUNStack.TunMips =>
                return "Mips"
        }
    }

    public operator func ==(other: TUNStack): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: TUNStack): Bool {
        return toString() != other.toString()
    }
}

public func ParseTUNStack(data: String): TUNStack {
    match (utils.ToLower(data)) {
        case "gvisor" =>
            return TUNStack.TunGvisor
        case "system" =>
            return TUNStack.TunSystem
        case "mixed" =>
            return TUNStack.TunMixed
        case "mips" =>
            return TUNStack.TunMips
        case _ =>
            throw IllegalArgumentException("invalid tun stack")
    }
}

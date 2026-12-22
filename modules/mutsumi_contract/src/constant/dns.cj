package mutsumi_contract.constant

import mutsumi_base.common.utils

public enum DNSMode {
    DNSNormal | DNSFakeIP | DNSMapping | DNSHosts

    public func toString(): String {
        match (this) {
            case DNSMode.DNSNormal =>
                return "normal"
            case DNSMode.DNSFakeIP =>
                return "fake-ip"
            case DNSMode.DNSMapping =>
                return "redir-host"
            case DNSMode.DNSHosts =>
                return "hosts"
        }
    }

    public operator func ==(other: DNSMode): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: DNSMode): Bool {
        return toString() != other.toString()
    }
}

public func ParseDNSMode(data: String): DNSMode {
    match (utils.ToLower(data)) {
        case "normal" =>
            return DNSMode.DNSNormal
        case "fake-ip" =>
            return DNSMode.DNSFakeIP
        case "redir-host" =>
            return DNSMode.DNSMapping
        case "hosts" =>
            return DNSMode.DNSHosts
        case _ =>
            throw IllegalArgumentException("invalid mode")
    }
}

public enum DNSPrefer {
    DualStack | IPv4Only | IPv6Only | IPv4Prefer | IPv6Prefer

    public func toString(): String {
        match (this) {
            case DNSPrefer.DualStack =>
                return "dual"
            case DNSPrefer.IPv4Only =>
                return "ipv4"
            case DNSPrefer.IPv6Only =>
                return "ipv6"
            case DNSPrefer.IPv4Prefer =>
                return "ipv4-prefer"
            case DNSPrefer.IPv6Prefer =>
                return "ipv6-prefer"
        }
    }

    public operator func ==(other: DNSPrefer): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: DNSPrefer): Bool {
        return toString() != other.toString()
    }
}

public func ParseDNSPrefer(data: String): DNSPrefer {
    match (utils.ToLower(data)) {
        case "dual" =>
            return DNSPrefer.DualStack
        case "ipv4" =>
            return DNSPrefer.IPv4Only
        case "ipv6" =>
            return DNSPrefer.IPv6Only
        case "ipv4-prefer" =>
            return DNSPrefer.IPv4Prefer
        case "ipv6-prefer" =>
            return DNSPrefer.IPv6Prefer
        case _ =>
            return DNSPrefer.DualStack
    }
}

public enum FilterMode {
    FilterBlackList | FilterWhiteList | FilterRule

    public func toString(): String {
        match (this) {
            case FilterMode.FilterBlackList =>
                return "blacklist"
            case FilterMode.FilterWhiteList =>
                return "whitelist"
            case FilterMode.FilterRule =>
                return "rule"
        }
    }

    public operator func ==(other: FilterMode): Bool {
        return toString() == other.toString()
    }

    public operator func !=(other: FilterMode): Bool {
        return toString() != other.toString()
    }
}

public func ParseFilterMode(data: String): FilterMode {
    match (utils.ToLower(data)) {
        case "blacklist" =>
            return FilterMode.FilterBlackList
        case "whitelist" =>
            return FilterMode.FilterWhiteList
        case "rule" =>
            return FilterMode.FilterRule
        case _ =>
            throw IllegalArgumentException("invalid mode")
    }
}

public type HTTPVersion = String

public let HTTPVersion11: HTTPVersion = "http/1.1"
public let HTTPVersion2: HTTPVersion = "h2"
public let HTTPVersion3: HTTPVersion = "h3"

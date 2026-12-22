package mutsumi_base.common.net

public struct NetworkTypeResult {
    public let Scheme: String
    public let HostPort: String

    public init(scheme: String, hostPort: String) {
        this.Scheme = scheme
        this.HostPort = hostPort
    }
}

public func SplitNetworkType(s: String): NetworkTypeResult {
    var scheme: String = ""
    var hostPort: String = ""
    let result = s.split("://")
    if (result.size == 2) {
        scheme = result[0]
        hostPort = result[1]
    } else if (result.size == 1) {
        hostPort = result[0]
    } else {
        throw IllegalArgumentException("tcp/udp style error")
    }
    if (scheme.isEmpty()) {
        scheme = "udp"
    }
    if (scheme != "tcp" && scheme != "udp") {
        throw IllegalArgumentException("scheme should be tcp:// or udp://")
    }
    return NetworkTypeResult(scheme, hostPort)
}

public struct HostPortOpt {
    public let Host: String
    public let Port: String
    public let HasPort: Bool

    public init(host: String, port: String, hasPort: Bool) {
        this.Host = host
        this.Port = port
        this.HasPort = hasPort
    }
}

public func SplitHostPortOpt(s: String): HostPortOpt {
    var temp: String = s
    var hasPort: Bool = true
    if (!s.contains(":") && !s.contains("]:")) {
        temp = "${s}:0"
        hasPort = false
    }
    let hp = SplitHostPort(temp)
    return HostPortOpt(hp.Host, hp.Port, hasPort)
}

package mutsumi_contract.constant.features

import std.collection.ArrayList

public let CMFA: Bool = false
public let WithLowMemory: Bool = false
public let NoFakeTCP: Bool = true
public let NoTailscale: Bool = true
public let NoZeroTier: Bool = true
public let NoEasyTier: Bool = true
public let WithGVisor: Bool = false

public var WindowsMajorVersion: UInt32 = 0
public var WindowsMinorVersion: UInt32 = 0
public var WindowsBuildNumber: UInt32 = 0

public var GOARM: String = ""
public var GOMIPS: String = ""
public var GOAMD64: String = ""

public func Tags(): Array<String> {
    let tags = ArrayList<String>()
    if (CMFA) {
        tags.add("cmfa")
    }
    if (WithLowMemory) {
        tags.add("with_low_memory")
    }
    if (NoFakeTCP) {
        tags.add("no_fake_tcp")
    }
    if (NoTailscale) {
        tags.add("no_tailscale")
    }
    if (NoZeroTier) {
        tags.add("no_zerotier")
    }
    if (NoEasyTier) {
        tags.add("no_easytier")
    }
    if (WithGVisor) {
        tags.add("with_gvisor")
    }
    return tags.toArray()
}

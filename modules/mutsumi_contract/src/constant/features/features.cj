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
    let flags: Array<(Bool, String)> = [
        (CMFA, "cmfa"),
        (WithLowMemory, "with_low_memory"),
        (NoFakeTCP, "no_fake_tcp"),
        (NoTailscale, "no_tailscale"),
        (NoZeroTier, "no_zerotier"),
        (NoEasyTier, "no_easytier"),
        (WithGVisor, "with_gvisor")
    ]
    for ((on, tag) in flags) {
        if (on) {
            tags.add(tag)
        }
    }
    return tags.toArray()
}

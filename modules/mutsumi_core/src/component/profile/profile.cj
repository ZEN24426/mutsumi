package mutsumi_core.component.profile

// 对齐 mihomo component/profile/profile.go。

import std.sync.AtomicBool

// StoreSelected 是否持久化存储 Selector 选择（cachefile 承载）。
public let StoreSelected = AtomicBool(false)

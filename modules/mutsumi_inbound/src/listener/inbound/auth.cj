package mutsumi_inbound.listener.inbound

// 对齐 mihomo listener/inbound/auth.go。
// 差异：Go AuthUsers 切片有 nil/空二义性（nil → Default，空 → Nil）；
// Cangjie ArrayList 无 nil，缺省 users（size==0）视为未设置 → Default。

import std.collection.ArrayList

import mutsumi_schema.common.json.Tag
import mutsumi_core.component.auth
import mutsumi_contract.constant
import mutsumi_inbound.listener.auth as authStore

public class AuthUser {
    @Tag["username"]
    public var Username: String = ""
    @Tag["password"]
    public var Password: String = ""

    public init() {
    }
}

// GetAuthStore：users → AuthStore（对齐 AuthUsers.GetAuthStore）。
public func GetAuthStore(a: ArrayList<AuthUser>): constant.AuthStore {
    if (a.size == 0) {
        return authStore.Default
    }
    let users = ArrayList<auth.AuthUser>()
    for (user in a) {
        users.add(auth.AuthUser(user: user.Username, pass: user.Password))
    }
    let authenticator = auth.NewAuthenticator(users.toArray())
    return authStore.NewAuthStore(authenticator)
}

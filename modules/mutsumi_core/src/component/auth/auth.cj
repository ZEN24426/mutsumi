package mutsumi_core.component.auth

// 对齐 mihomo component/auth/auth.go。
// 差异：Go 的 nilable 接口（Authenticator/AuthStore 可为 nil）在 Cangjie
// 侧由调用方以 Option<T> 表达（NewAuthenticator 空用户列表返回 None，
// AuthStore 的 Authenticator() 返回 Option<Authenticator>）。

import std.collection.{ArrayList, HashMap}
import mutsumi_contract.constant.Authenticator

// Authenticator / AuthenticatorT / AuthStore 三个接口声明已下沉到 mutsumi_contract.constant
// （#123 接缝边 1）：配置层与传输层只需要接口形状，实现与工厂（NewAuthenticator /
// AlwaysValid / AuthUser）留在这里。

public class AuthUser {
    public let User: String
    public let Pass: String

    public init(user!: String = "", pass!: String = "") {
        this.User = user
        this.Pass = pass
    }
}

class InMemoryAuthenticator <: Authenticator {
    private let storage: HashMap<String, String>
    private let usernames: Array<String>

    init(users: Array<AuthUser>) {
        this.storage = HashMap<String, String>()
        let names = ArrayList<String>()
        for (user in users) {
            this.storage.add(user.User, user.Pass)
            names.add(user.User)
        }
        this.usernames = names.toArray()
    }

    public func Verify(user: String, pass: String): Bool {
        match (this.storage.get(user)) {
            case Some(realPass) =>
                return realPass == pass
            case None =>
                return false
        }
    }

    public func Users(): Array<String> {
        return this.usernames
    }
}

// NewAuthenticator：users 为空时返回 None（对齐 Go 返回 nil）。
public func NewAuthenticator(users: Array<AuthUser>): Option<Authenticator> {
    if (users.size == 0) {
        return None
    }
    return Some(InMemoryAuthenticator(users))
}

class AlwaysValidImpl <: Authenticator {
    public func Verify(user: String, pass: String): Bool {
        return true
    }

    public func Users(): Array<String> {
        return Array<String>(0, repeat: "")
    }
}

public let AlwaysValid: Authenticator = AlwaysValidImpl()

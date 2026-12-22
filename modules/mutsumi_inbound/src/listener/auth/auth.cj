package mutsumi_inbound.listener.auth

// 对齐 mihomo listener/auth/auth.go。
// 差异：Go 以接口 ==（引用同一性）判 Default/Nil；Cangjie 接口值不可 ==，
// 故 Default/Nil 各用私有单例子类承载，判定经 IsDefault/IsNil（类型 is）完成，
// 语义与上游「同一实例」一致（构造器私有，实例唯一）。

import mutsumi_contract.constant

class AuthStoreImpl <: constant.AuthStore {
    private var authenticator: Option<constant.Authenticator>

    init(authenticator: Option<constant.Authenticator>) {
        this.authenticator = authenticator
    }

    public func Authenticator(): Option<constant.Authenticator> {
        return this.authenticator
    }

    public func SetAuthenticator(authenticator: Option<constant.Authenticator>): Unit {
        this.authenticator = authenticator
    }
}

public func NewAuthStore(authenticator: Option<constant.Authenticator>): constant.AuthStore {
    return AuthStoreImpl(authenticator)
}

// Default：默认 store（SetAuthenticator 生效），对齐上游 var Default = NewAuthStore(nil)。
class DefaultAuthStore <: constant.AuthStore {
    private var authenticator: Option<constant.Authenticator> = None

    public func Authenticator(): Option<constant.Authenticator> {
        return this.authenticator
    }

    public func SetAuthenticator(authenticator: Option<constant.Authenticator>): Unit {
        this.authenticator = authenticator
    }
}

public let Default: constant.AuthStore = DefaultAuthStore()

// NilAuthStore：恒返回 None，即便调用 SetAuthenticator（对齐上游 nilAuthStore）。
class NilAuthStore <: constant.AuthStore {
    public func Authenticator(): Option<constant.Authenticator> {
        return None
    }

    public func SetAuthenticator(authenticator: Option<constant.Authenticator>): Unit {
    }
}

public let Nil: constant.AuthStore = NilAuthStore()

// IsDefault：Go `store == authStore.Default` 的等价判定。
public func IsDefault(store: Option<constant.AuthStore>): Bool {
    match (store) {
        case Some(s) =>
            return s is DefaultAuthStore
        case None =>
            return false
    }
}

// IsNil：Go `store == authStore.Nil` 的等价判定。
public func IsNil(store: Option<constant.AuthStore>): Bool {
    match (store) {
        case Some(s) =>
            return s is NilAuthStore
        case None =>
            return false
    }
}

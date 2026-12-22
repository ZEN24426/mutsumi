package mutsumi_contract.constant

// 认证契约（#123 接缝边 1 下沉件，原在 mutsumi_core.component.auth）。
//
// 为什么在契约层而不是组件层：`listener.config.AuthServer.AuthStore` 只是"配置里挂一个 store"，
// 它不该为了拿一个接口去 import 数据面的实现体 —— 那会让 schema 反向引 core（模块最小割 4 条之一）。
// 实现（InMemoryAuthenticator / AlwaysValid / NewAuthenticator / AuthUser）仍留在 component.auth。
//
// 对齐 mihomo component/auth/auth.go 的接口形状；差异同原件：Go 的 nilable 接口在仓颉侧
// 由调用方以 Option<T> 表达。

public interface Authenticator {
    func Verify(user: String, pass: String): Bool
    func Users(): Array<String>
}

// AuthenticatorT：接口方法名 Authenticator() 与同名类型在接口体内解析冲突
// （方法名遮蔽类型名），别名供接口签名引用（惯例同 constant.NatTableT）。
public type AuthenticatorT = Authenticator

public interface AuthStore {
    func Authenticator(): Option<AuthenticatorT>
    func SetAuthenticator(authenticator: Option<AuthenticatorT>): Unit
}

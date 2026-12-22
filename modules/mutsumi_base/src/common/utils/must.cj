package mutsumi_base.common.utils

public func MustOK<T>(result: T, ok: Bool): T {
    if (ok) {
        return result
    }
    throw IllegalStateException("operation failed")
}

package mutsumi_base.common.net

public interface WithUpstream {
    func Upstream(): Any
}

public func FindUpstream<T>(value: Any): Option<T> {
    return FindUpstream<T>(value, None)
}

public func FindUpstream<T>(value: Any, accept: (T) -> Bool): Option<T> {
    return FindUpstream<T>(value, Some(accept))
}

public func FindUpstream<T>(value: Any, accept: Option<(T) -> Bool>): Option<T> {
    var cur: Any = value
    while (true) {
        match (cur as T) {
            case Some(candidate) =>
                var accepted: Bool = true
                match (accept) {
                    case Some(f) =>
                        accepted = f(candidate)
                    case None =>
                        accepted = true
                }
                if (accepted) {
                    return Some(candidate)
                }
            case None =>
                let _ = 1
        }
        match (cur as WithUpstream) {
            case Some(w) =>
                cur = w.Upstream()
            case None =>
                return None
        }
    }
    return None
}

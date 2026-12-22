package mutsumi_core.component.http

// 对齐 mihomo component/http/http.go。
// 差异：上游 HttpRequest 依赖 net/http + sing http 栈 [-]（TLS/HTTP 客户端
// 待 transport 批次评估）；本文件仅承载 UA 全局（executor/GetGeneral 使用）。

var ua: String = ""

// UA 返回全局 User-Agent。
public func UA(): String {
    return ua
}

// SetUA 设置全局 User-Agent。
public func SetUA(newUA: String): Unit {
    ua = newUA
}

package mutsumi_core.component.ca

// 对齐 mihomo component/ca（cert 池桩）。
// 差异：上游完整 x509 证书池（AddCertificate/GetTLSConfig/ResetCertificate/
// fingerprint/keypair 等，1012 行）依赖 crypto/x509——Cangjie std 无 x509
// 解析 [-]。本桩仅对齐 executor.ApplyConfig 调用面：
//   - ResetCertificate()：空操作（无证书池可重置）；
//   - AddCertificate(path)：恒返回错误，让 ApplyConfig 的 Warnln 路径可见。
// TLS 真实证书池待 transport/TLS 批次评估。

// ResetCertificate 重置证书池（桩：空操作）。
public func ResetCertificate(): Unit {
}

// AddCertificate 添加 PEM 证书到证书池（桩：不支持，恒返回错误）。
public func AddCertificate(certPath: String): Option<Exception> {
    return Some(Exception("adding custom certificate is not supported: ${certPath}"))
}

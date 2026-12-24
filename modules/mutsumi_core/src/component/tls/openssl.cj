// OpenSSL FFI 绑定（mutsumi_core.component.tls）
//
// 定位：对照上游 mihomo component/tls（utls 薄壳：Client/UClient/Server +
// fingerprint/REALITY）。本移植以系统 OpenSSL 为 TLS 后端：
//   - Linux：链接期直链 libssl/libcrypto（verify cjpm.toml
//     [target.x86_64-unknown-linux-gnu] link-option = "-l:libssl.so.4
//     -l:libcrypto.so.4"；Arch 实测 OpenSSL 4.1.0）；
//   - OHOS：[-] 待接线（应用层无法链接期引用 libssl，需 dlsym 运行时装载，
//     MihomoHarbor API26 先例；本文件 FFI 声明面保持稳定，届时仅换绑定层）。
//
// FFI 实测要点（probe-tls 探针，2026-12-05）：
//   - @C foreign func 声明 C 符号名 = Cangjie 函数名（不可别名）；
//   - 调用须 unsafe 上下文；
//   - LibC.mallocCString(String): CString（unsafe，std.core 公开）；
//   - CString.toString(): String（extend CString <: ToString）；
//   - CPointer<T>.isNull()/isNotNull()；CPointer<T> + Int64 指针算术；
//   - Array 不再用 acquireArrayRawData 钉住：pinned() 把字节拷进堆外 Slab 后传裸指针；
//   - mem BIO 模式（BIO_new(BIO_s_mem()) + SSL_set_bio）替代 SSL_set_fd：
//     std.net TcpSocket 不暴露 fd，且 TlsConn 可包装任意 net.Conn。
package mutsumi_core.component.tls

import mutsumi_base.common.pool.{RawSlab, SmallSlabPool, LargeSlabPool, SmallSlabSize,
    LargeSlabSize, CopyArrayToRaw}

@C
foreign func free(p: CString): Unit

// ===== libssl =====

@C
foreign func TLS_client_method(): CPointer<Unit>

@C
foreign func TLS_server_method(): CPointer<Unit>

@C
foreign func SSL_CTX_new(method: CPointer<Unit>): CPointer<Unit>

@C
foreign func SSL_CTX_free(ctx: CPointer<Unit>): Unit

@C
foreign func SSL_CTX_set_verify(ctx: CPointer<Unit>, mode: Int32, verifyCb: CPointer<Unit>): Unit

@C
foreign func SSL_CTX_ctrl(ctx: CPointer<Unit>, cmd: Int32, larg: IntNative, parg: CPointer<Unit>): IntNative

@C
foreign func SSL_CTX_set_alpn_protos(ctx: CPointer<Unit>, protos: CPointer<UInt8>, protosLen: UInt32): Int32

@C
foreign func SSL_CTX_set_alpn_select_cb(ctx: CPointer<Unit>,
    cb: CFunc<(CPointer<Unit>, CPointer<CPointer<UInt8>>, CPointer<UInt8>, CPointer<UInt8>, UInt32, CPointer<Unit>) -> Int32>,
    arg: CPointer<Unit>): Unit

@C
foreign func SSL_CTX_set_default_verify_paths(ctx: CPointer<Unit>): Int32

@C
foreign func SSL_CTX_get_cert_store(ctx: CPointer<Unit>): CPointer<Unit>

@C
foreign func SSL_CTX_use_certificate(ctx: CPointer<Unit>, cert: CPointer<Unit>): Int32

@C
foreign func SSL_CTX_use_PrivateKey(ctx: CPointer<Unit>, pkey: CPointer<Unit>): Int32

@C
foreign func SSL_new(ctx: CPointer<Unit>): CPointer<Unit>

@C
foreign func SSL_free(ssl: CPointer<Unit>): Unit

@C
foreign func SSL_set_bio(ssl: CPointer<Unit>, rbio: CPointer<Unit>, wbio: CPointer<Unit>): Unit

// SNI：SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME=55, TLSEXT_NAMETYPE_host_name=0, name)
@C
foreign func SSL_ctrl(ssl: CPointer<Unit>, cmd: Int32, larg: IntNative, parg: CString): IntNative

@C
foreign func SSL_set1_host(ssl: CPointer<Unit>, host: CString): Int32

@C
foreign func SSL_connect(ssl: CPointer<Unit>): Int32

@C
foreign func SSL_accept(ssl: CPointer<Unit>): Int32

@C
foreign func SSL_read(ssl: CPointer<Unit>, buf: CPointer<UInt8>, num: Int32): Int32

@C
foreign func SSL_write(ssl: CPointer<Unit>, buf: CPointer<UInt8>, num: Int32): Int32

@C
foreign func SSL_get_error(ssl: CPointer<Unit>, ret: Int32): Int32

@C
foreign func SSL_shutdown(ssl: CPointer<Unit>): Int32

@C
foreign func SSL_get_version(ssl: CPointer<Unit>): CString

@C
foreign func SSL_get_current_cipher(ssl: CPointer<Unit>): CPointer<Unit>

@C
foreign func SSL_CIPHER_get_name(cipher: CPointer<Unit>): CString

@C
foreign func SSL_get0_alpn_selected(ssl: CPointer<Unit>, data: CPointer<CPointer<UInt8>>, len: CPointer<UInt32>): Unit

// ===== libcrypto =====

@C
foreign func BIO_new(typ: CPointer<Unit>): CPointer<Unit>

@C
foreign func BIO_free(bio: CPointer<Unit>): Int32

@C
foreign func BIO_s_mem(): CPointer<Unit>

@C
foreign func BIO_new_mem_buf(buf: CPointer<UInt8>, len: Int32): CPointer<Unit>

@C
foreign func BIO_read(bio: CPointer<Unit>, data: CPointer<UInt8>, len: Int32): Int32

@C
foreign func BIO_write(bio: CPointer<Unit>, data: CPointer<UInt8>, len: Int32): Int32

@C
foreign func PEM_read_bio_X509(bio: CPointer<Unit>, x: CPointer<Unit>, cb: CPointer<Unit>, u: CPointer<Unit>): CPointer<Unit>

@C
foreign func PEM_read_bio_PrivateKey(bio: CPointer<Unit>, x: CPointer<Unit>, cb: CPointer<Unit>, u: CPointer<Unit>): CPointer<Unit>

@C
foreign func X509_STORE_add_cert(store: CPointer<Unit>, x509: CPointer<Unit>): Int32

@C
foreign func X509_free(x509: CPointer<Unit>): Unit

@C
foreign func EVP_PKEY_free(pkey: CPointer<Unit>): Unit

@C
foreign func SSL_get1_peer_certificate(ssl: CPointer<Unit>): CPointer<Unit>

@C
foreign func SSL_get_peer_cert_chain(ssl: CPointer<Unit>): CPointer<Unit>

@C
foreign func OPENSSL_sk_num(sk: CPointer<Unit>): Int32

@C
foreign func OPENSSL_sk_value(sk: CPointer<Unit>, idx: Int32): CPointer<Unit>

@C
foreign func i2d_X509(x509: CPointer<Unit>, out: CPointer<CPointer<UInt8>>): Int32

@C
foreign func CRYPTO_free(addr: CPointer<UInt8>, file: CPointer<Unit>, line: Int32): Unit

@C
foreign func X509_STORE_new(): CPointer<Unit>

@C
foreign func X509_STORE_free(store: CPointer<Unit>): Unit

@C
foreign func X509_STORE_CTX_new(): CPointer<Unit>

@C
foreign func X509_STORE_CTX_free(ctx: CPointer<Unit>): Unit

@C
foreign func X509_STORE_CTX_init(ctx: CPointer<Unit>, store: CPointer<Unit>,
    x509: CPointer<Unit>, chain: CPointer<Unit>): Int32

@C
foreign func X509_verify_cert(ctx: CPointer<Unit>): Int32

@C
foreign func X509_STORE_CTX_get0_param(ctx: CPointer<Unit>): CPointer<Unit>

@C
foreign func X509_VERIFY_PARAM_set1_host(param: CPointer<Unit>, name: CString, namelen: IntNative): Int32

@C
foreign func OPENSSL_sk_new_null(): CPointer<Unit>

@C
foreign func OPENSSL_sk_push(sk: CPointer<Unit>, p: CPointer<Unit>): Int32

@C
foreign func OPENSSL_sk_free(sk: CPointer<Unit>): Unit


// ===== 常量（openssl 头文件语义对齐）=====

// SSL_CTX_ctrl：附加证书链（SSL_CTX_add_extra_chain_cert 宏）
public let SSL_CTRL_EXTRA_CHAIN_CERT: Int32 = 14

// SSL_set_verify mode
public let SSL_VERIFY_NONE: Int32 = 0

public let SSL_VERIFY_PEER: Int32 = 1

// SSL_get_error 返回值
public let SSL_ERROR_NONE: Int32 = 0

public let SSL_ERROR_SSL: Int32 = 1

public let SSL_ERROR_WANT_READ: Int32 = 2

public let SSL_ERROR_WANT_WRITE: Int32 = 3

public let SSL_ERROR_ZERO_RETURN: Int32 = 6

// SSL_ctrl 命令
let SSL_CTRL_SET_TLSEXT_HOSTNAME: Int32 = 55

let TLSEXT_NAMETYPE_host_name: IntNative = 0

// SSL_CTX_ctrl 命令
let SSL_CTRL_SET_MIN_PROTO_VERSION: Int32 = 123

let SSL_CTRL_SET_MAX_PROTO_VERSION: Int32 = 124

// TLS1.3 服务端 NewSessionTicket 条数（=0 即完全不发）。OpenSSL 3.x/4.x 只提供函数版
// （`int SSL_CTX_set_num_tickets(SSL_CTX *, size_t)`），没有 SSL_CTRL_SET_NUM_TICKETS；
// size_t 形参按本仓 FFI 惯例写 UIntNative。
@C
foreign func SSL_CTX_set_num_tickets(ctx: CPointer<Unit>, num_tickets: UIntNative): Int32

// TLS 版本（对齐 tls.VersionTLS12）
let TLS1_2_VERSION_HEX: IntNative = 0x0303

// ===== 底层辅助 =====

// String → C 字符串（NUL 结尾；LibC.mallocCString 分配，交给 SSL_ctrl/SSL_set1_host
// 内部复制后由调用方在 finally 中 freeCString 释放）。
func toCString(s: String): CString {
    return unsafe { LibC.mallocCString(s) }
}

func freeCString(p: CString): Unit {
    if (!p.isNull()) {
        unsafe { free(p) }
    }
}

// CPointer<UInt8> 前 n 字节 → String（ALPN 等短串）
func cptrToString(p: CPointer<UInt8>, n: Int64): String {
    let arr = Array<Byte>(n, repeat: 0)
    for (i in 0..n) {
        arr[i] = unsafe { p.read(i) }
    }
    return String.fromUtf8(arr)
}

// 把托管字节数组拷进堆外 Slab 后调用 FFI（返回值模式，不钉住托管数组）。
func pinned<R>(arr: Array<Byte>, body: (CPointer<UInt8>) -> R): R {
    let n = Int64(arr.size)
    if (n > LargeSlabSize) {
        throw Exception("tls: pinned buffer too large")
    }
    let small = n <= SmallSlabSize
    let slab = if (small) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
    try {
        if (n > 0) {
            CopyArrayToRaw(arr, 0, slab.ptr, n)
        }
        return body(slab.ptr)
    } finally {
        if (small) { SmallSlabPool.Release(slab) } else { LargeSlabPool.Release(slab) }
    }
}

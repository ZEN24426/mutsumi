package mutsumi_core.component.quic

// OpenSSL QUIC-TLS 外部栈桥（third_party/quictls/quic_tls_bridge.c）。
// TLS 1.3 由 OpenSSL 完成；QUIC 报文/帧/流由本包实现。

import std.collection.ArrayList

@C
foreign func qh_tls_new_client(serverName: CString, alpn: CString, verify: Int32): CPointer<Unit>

@C
foreign func qh_tls_new_server(certFile: CString, keyFile: CString, alpn: CString,
    clientCaFile: CString, requireClientCert: Int32): CPointer<Unit>

@C
foreign func qh_tls_new_server_pem(certPem: CString, keyPem: CString, alpn: CString,
    clientCaPem: CString, requireClientCert: Int32): CPointer<Unit>

@C
foreign func qh_tls_set_transport_params(handle: CPointer<Unit>, params: CPointer<UInt8>, len: UIntNative): Int32

@C
foreign func qh_tls_export_keying_material(handle: CPointer<Unit>, label: CPointer<UInt8>,
    labelLen: UIntNative, context: CPointer<UInt8>, contextLen: UIntNative, useContext: Int32,
    out: CPointer<UInt8>, outLen: UIntNative): Int32

@C
foreign func qh_tls_handshake(handle: CPointer<Unit>): Int32

@C
foreign func qh_tls_feed(handle: CPointer<Unit>, data: CPointer<UInt8>, len: UIntNative): Int32

@C
foreign func qh_tls_take_crypto(handle: CPointer<Unit>, out: CPointer<CPointer<UInt8>>, outLen: CPointer<UIntNative>): Int32

@C
foreign func qh_tls_take_secret(handle: CPointer<Unit>, level: CPointer<UInt32>, dir: CPointer<UInt32>,
    secret: CPointer<UInt8>, cap: UIntNative, secretLen: CPointer<UIntNative>): Int32

@C
foreign func qh_tls_take_peer_params(handle: CPointer<Unit>, out: CPointer<CPointer<UInt8>>, outLen: CPointer<UIntNative>): Int32

@C
foreign func qh_tls_is_done(handle: CPointer<Unit>): Int32

@C
foreign func qh_tls_alert_code(handle: CPointer<Unit>): Int32

@C
foreign func qh_tls_free_crypto(p: CPointer<UInt8>): Unit

@C
foreign func qh_tls_free(handle: CPointer<Unit>): Unit

@C
foreign func qh_tls_last_error(): CString

@C
foreign func free(p: CString): Unit

func quicPinned<T, R>(arr: Array<T>, body: (CPointer<T>) -> R): R where T <: CType {
    let h = unsafe { acquireArrayRawData(arr) }
    let r = unsafe { body(h.pointer) }
    unsafe { releaseArrayRawData(h) }
    return r
}

public class TlsSecret {
    public let level: UInt32
    public let direction: UInt32
    public let data: Array<Byte>

    public init(level: UInt32, direction: UInt32, data: Array<Byte>) {
        this.level = level
        this.direction = direction
        this.data = data
    }
}

public open class QuicTlsSession {
    protected var handle: CPointer<Unit> = CPointer<Unit>()

    protected init() {
    }

    public func Valid(): Bool {
        return !handle.isNull()
    }

    public func SetTransportParams(params: Array<Byte>): Bool {
        if (handle.isNull()) {
            return false
        }
        let r = quicPinned(params, { p => unsafe {
            qh_tls_set_transport_params(handle, p, UIntNative(params.size))
        } })
        return r == 1
    }

    public func Handshake(): Int32 {
        if (handle.isNull()) {
            return -1
        }
        return unsafe { qh_tls_handshake(handle) }
    }

    public func Feed(data: Array<Byte>): Int32 {
        if (handle.isNull()) {
            return -1
        }
        return quicPinned(data, { p => unsafe {
            qh_tls_feed(handle, p, UIntNative(data.size))
        } })
    }

    // RFC 5705 / TLS 1.3 exporter（TUIC v5 token 用）。
    public func ExportKeyingMaterial(label: Array<Byte>, context: Array<Byte>, length: Int64): Option<Array<Byte>> {
        if (handle.isNull() || length <= 0) {
            return None
        }
        let out = Array<Byte>(length, repeat: 0)
        let ctx = if (context.size > 0) { context } else { Array<Byte>(1, repeat: 0) }
        let r = quicPinned(label, { lp =>
            quicPinned(ctx, { cp =>
                quicPinned(out, { op => unsafe {
                    qh_tls_export_keying_material(handle, lp, UIntNative(label.size),
                        cp, UIntNative(context.size), 1, op, UIntNative(length))
                } })
            })
        })
        if (r != 0) {
            return None
        }
        return Some(out)
    }

    public func TakeCrypto(): Array<Byte> {
        if (handle.isNull()) {
            return Array<Byte>(0, repeat: 0)
        }
        let outBox = Array<CPointer<UInt8>>(1, { _ => CPointer<UInt8>() })
        let lenBox = Array<UIntNative>(1, repeat: 0)
        let h1 = unsafe { acquireArrayRawData(outBox) }
        let h2 = unsafe { acquireArrayRawData(lenBox) }
        let ok = unsafe { qh_tls_take_crypto(handle, h1.pointer, h2.pointer) }
        unsafe {
            releaseArrayRawData(h1)
            releaseArrayRawData(h2)
        }
        let ptr = outBox[0]
        let len = Int64(lenBox[0])
        if (ok == 0 || ptr.isNull() || len == 0) {
            if (!ptr.isNull()) {
                unsafe { qh_tls_free_crypto(ptr) }
            }
            return Array<Byte>(0, repeat: 0)
        }
        let out = Array<Byte>(len, repeat: 0)
        for (i in 0..len) {
            out[i] = unsafe { ptr.read(i) }
        }
        unsafe { qh_tls_free_crypto(ptr) }
        return out
    }

    public func TakeSecrets(): ArrayList<TlsSecret> {
        let out = ArrayList<TlsSecret>()
        if (handle.isNull()) {
            return out
        }
        let buf = Array<Byte>(64, repeat: 0)
        let levelBox = Array<UInt32>(1, repeat: 0)
        let dirBox = Array<UInt32>(1, repeat: 0)
        let lenBox = Array<UIntNative>(1, repeat: 0)
        while (true) {
            let hb = unsafe { acquireArrayRawData(buf) }
            let hl = unsafe { acquireArrayRawData(levelBox) }
            let hd = unsafe { acquireArrayRawData(dirBox) }
            let hn = unsafe { acquireArrayRawData(lenBox) }
            let ok = unsafe {
                qh_tls_take_secret(handle, hl.pointer, hd.pointer, hb.pointer, UIntNative(64), hn.pointer)
            }
            unsafe {
                releaseArrayRawData(hb)
                releaseArrayRawData(hl)
                releaseArrayRawData(hd)
                releaseArrayRawData(hn)
            }
            if (ok == 0) {
                break
            }
            let len = Int64(lenBox[0])
            let data = Array<Byte>(len, repeat: 0)
            for (i in 0..len) {
                data[i] = buf[i]
            }
            out.add(TlsSecret(levelBox[0], dirBox[0], data))
        }
        return out
    }

    public func TakePeerTransportParams(): Option<Array<Byte>> {
        if (handle.isNull()) {
            return None
        }
        let outBox = Array<CPointer<UInt8>>(1, { _ => CPointer<UInt8>() })
        let lenBox = Array<UIntNative>(1, repeat: 0)
        let h1 = unsafe { acquireArrayRawData(outBox) }
        let h2 = unsafe { acquireArrayRawData(lenBox) }
        let ok = unsafe { qh_tls_take_peer_params(handle, h1.pointer, h2.pointer) }
        unsafe {
            releaseArrayRawData(h1)
            releaseArrayRawData(h2)
        }
        let ptr = outBox[0]
        let len = Int64(lenBox[0])
        if (ok == 0 || ptr.isNull() || len == 0) {
            if (!ptr.isNull()) {
                unsafe { qh_tls_free_crypto(ptr) }
            }
            return None
        }
        let out = Array<Byte>(len, repeat: 0)
        for (i in 0..len) {
            out[i] = unsafe { ptr.read(i) }
        }
        unsafe { qh_tls_free_crypto(ptr) }
        return Some(out)
    }

    public func IsDone(): Bool {
        return !handle.isNull() && unsafe { qh_tls_is_done(handle) == 1 }
    }

    public func AlertCode(): Int32 {
        if (handle.isNull()) {
            return 0
        }
        return unsafe { qh_tls_alert_code(handle) }
    }

    public func LastError(): String {
        let p = unsafe { qh_tls_last_error() }
        if (p.isNull()) {
            return ""
        }
        return p.toString()
    }

    public func Close(): Unit {
        if (!handle.isNull()) {
            unsafe { qh_tls_free(handle) }
            handle = CPointer<Unit>()
        }
    }
}

public class QuicTlsClient <: QuicTlsSession {
    public init(serverName: String, alpn: String, verify: Bool) {
        super()
        let sn = unsafe { LibC.mallocCString(serverName) }
        let ap = unsafe { LibC.mallocCString(alpn) }
        let h = unsafe {
            qh_tls_new_client(sn, ap, if (verify) { 1 } else { 0 })
        }
        unsafe {
            free(sn)
            free(ap)
        }
        this.handle = h
    }
}

public class QuicTlsServer <: QuicTlsSession {
    public static func FromPem(certPem: String, keyPem: String, alpn: String,
        clientCaPem: String, requireClientCert: Bool): QuicTlsServer {
        let t = QuicTlsServer("", "", alpn, "", requireClientCert)
        t.InitPem(certPem, keyPem, alpn, clientCaPem, requireClientCert)
        return t
    }

    private func InitPem(certPem: String, keyPem: String, alpn: String,
        clientCaPem: String, requireClientCert: Bool): Unit {
        let cert = unsafe { LibC.mallocCString(certPem) }
        let key = unsafe { LibC.mallocCString(keyPem) }
        let ap = unsafe { LibC.mallocCString(alpn) }
        let ca = unsafe { LibC.mallocCString(clientCaPem) }
        let h = unsafe {
            qh_tls_new_server_pem(cert, key, ap, ca, if (requireClientCert) { 1 } else { 0 })
        }
        unsafe {
            free(cert)
            free(key)
            free(ap)
            free(ca)
        }
        this.handle = h
    }

    public init(certFile: String, keyFile: String, alpn: String, clientCaFile: String,
        requireClientCert: Bool) {
        super()
        let cert = unsafe { LibC.mallocCString(certFile) }
        let key = unsafe { LibC.mallocCString(keyFile) }
        let ap = unsafe { LibC.mallocCString(alpn) }
        let ca = unsafe { LibC.mallocCString(clientCaFile) }
        let h = unsafe {
            qh_tls_new_server(cert, key, ap, ca, if (requireClientCert) { 1 } else { 0 })
        }
        unsafe {
            free(cert)
            free(key)
            free(ap)
            free(ca)
        }
        this.handle = h
    }
}
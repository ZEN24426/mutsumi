package mutsumi_core.component.quic

// OpenSSL QUIC-TLS 外部栈桥（third_party/quictls/quic_tls_bridge.c）。
// TLS 1.3 由 OpenSSL 完成；QUIC 报文/帧/流由本包实现。

import std.collection.ArrayList
import mutsumi_base.common.pool.{RawSlab, TinySlabPool, SmallSlabPool, LargeSlabPool,
    SmallSlabSize, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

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

func quicPinned<R>(arr: Array<Byte>, body: (CPointer<UInt8>) -> R): R {
    let n = Int64(arr.size)
    if (n > LargeSlabSize) {
        throw Exception("quic tls: pinned buffer too large")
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
        if (handle.isNull() || length <= 0 || length > LargeSlabSize) {
            return None
        }
        let out = Array<Byte>(length, repeat: 0)
        let ctx = if (context.size > 0) { context } else { Array<Byte>(1, repeat: 0) }
        let smallOut = length <= SmallSlabSize
        let outSlab = if (smallOut) { SmallSlabPool.Borrow() } else { LargeSlabPool.Borrow() }
        try {
            let r = quicPinned(label, { lp =>
                quicPinned(ctx, { cp => unsafe {
                    qh_tls_export_keying_material(handle, lp, UIntNative(label.size),
                        cp, UIntNative(context.size), 1, outSlab.ptr, UIntNative(length))
                } })
            })
            if (r != 0) {
                return None
            }
            CopyRawToArray(outSlab.ptr, out, 0, length)
            return Some(out)
        } finally {
            if (smallOut) { SmallSlabPool.Release(outSlab) } else { LargeSlabPool.Release(outSlab) }
        }
    }

    public func TakeCrypto(): Array<Byte> {
        if (handle.isNull()) {
            return Array<Byte>(0, repeat: 0)
        }
        let slab = TinySlabPool.Borrow()
        var ptr = CPointer<UInt8>()
        var len: Int64 = 0
        var ok: Int32 = 0
        try {
            let pOut = CPointer<CPointer<UInt8>>(slab.ptr)
            let pLen = unsafe { CPointer<UIntNative>(slab.ptr + 8) }
            unsafe {
                pOut.write(CPointer<UInt8>())
                pLen.write(UIntNative(0))
            }
            ok = unsafe { qh_tls_take_crypto(handle, pOut, pLen) }
            ptr = unsafe { pOut.read() }
            len = Int64(unsafe { pLen.read() })
        } finally {
            TinySlabPool.Release(slab)
        }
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
        let slab = TinySlabPool.Borrow()
        try {
            let pLevel = unsafe { CPointer<UInt32>(slab.ptr + 64) }
            let pDir = unsafe { CPointer<UInt32>(slab.ptr + 68) }
            let pLen = unsafe { CPointer<UIntNative>(slab.ptr + 72) }
            while (true) {
                unsafe { pLen.write(UIntNative(0)) }
                let ok = unsafe {
                    qh_tls_take_secret(handle, pLevel, pDir, slab.ptr, UIntNative(64), pLen)
                }
                if (ok == 0) {
                    break
                }
                let len = Int64(unsafe { pLen.read() })
                let level = unsafe { pLevel.read() }
                let dir = unsafe { pDir.read() }
                let data = Array<Byte>(len, repeat: 0)
                if (len > 0) {
                    CopyRawToArray(slab.ptr, data, 0, len)
                }
                out.add(TlsSecret(level, dir, data))
            }
        } finally {
            TinySlabPool.Release(slab)
        }
        return out
    }

    public func TakePeerTransportParams(): Option<Array<Byte>> {
        if (handle.isNull()) {
            return None
        }
        let slab = TinySlabPool.Borrow()
        var ptr = CPointer<UInt8>()
        var len: Int64 = 0
        var ok: Int32 = 0
        try {
            let pOut = CPointer<CPointer<UInt8>>(slab.ptr)
            let pLen = unsafe { CPointer<UIntNative>(slab.ptr + 8) }
            unsafe {
                pOut.write(CPointer<UInt8>())
                pLen.write(UIntNative(0))
            }
            ok = unsafe { qh_tls_take_peer_params(handle, pOut, pLen) }
            ptr = unsafe { pOut.read() }
            len = Int64(unsafe { pLen.read() })
        } finally {
            TinySlabPool.Release(slab)
        }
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
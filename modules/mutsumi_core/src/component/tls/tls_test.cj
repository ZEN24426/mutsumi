package mutsumi_core.component.tls

import std.time.DateTime
import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.net.{NativeTcp, NativeTcpConn, NativeTcpListener, UDPAddr}
import mutsumi_base.common.netip
import mutsumi_base.common.pool.{LargeSlabPool, LargeSlabSize, RelaySlabPool, SmallSlabPool, TinySlabPool}

func tlsTestDeadline(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds() + 10000
}

func tlsTestCertPem(): String {
    let lines = [
        "-----BEGIN CERTIFICATE-----",
        "MIIC6DCCAdCgAwIBAgIUdem8n4VoviOikpKxTYWLubhtCMwwDQYJKoZIhvcNAQEL",
        "BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyNDA2NDUyOFoXDTM2MTIy",
        "MTA2NDUyOFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF",
        "AAOCAQ8AMIIBCgKCAQEAiKfX/ZmQY+DeJBZfZjB6Vkc3z6u06UwoD3avhbduW7Au",
        "lxC5DnyxuyPfGOfzbowDVPlmnYXAmEWlnAItlD3pIHiNOEK6IzmavbyaCfQVjrmQ",
        "c4ZYOZnY/DYTQfdrodq8NzukBT01DwiLx0UpxBgoBe6HRL/u1Ui1lgsTe797moVJ",
        "pzTinUALMPKyqDckm5y6G5BA4ue2Dlx/4cdUTXod6Eygqe2+7SM1I5NvjBxacvyk",
        "no+ASKwpW4GWgzMVxaOJUVvItL8bWZZuyAEuFiSQM/ihxGQFbIB9AY/l5PBrNoiw",
        "Pya6lWY/Ia1deVjKExTkbyy/9Rox9D971QPtQaaP/QIDAQABozIwMDAdBgNVHQ4E",
        "FgQUO141WK2N/P/VDHDHzjm8sLviOxMwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG",
        "9w0BAQsFAAOCAQEALNwOkPJvGSVaiopHePR7+D3jPEoiFr4IYokF+RMg9FmwyQEM",
        "4MkZn7/KRU34WQBG2g6kDU+fmctmve1QOHSGgMVvNgrNmdk/PNS6enehXXp1kqoY",
        "MrrRanJff5CozyQztVvFysRb1rv1I+1gZ9XYsBxDI8HoqR+XVFIwNSl6ua7aqikt",
        "Sk6YfkelvKqvjSeqA/Vs/l+oIy3oFjApBUYzgKD+tWxTqbE4ZO66l0ThaoXMDvHt",
        "5qQSI4e2Ck7ig2a984LLiAlcsspe1s0EBVP3+Qo/9o6Vilv1KynmNHfprozPWV1I",
        "k6/f696rFxXuVDJMiVJy8enBCJiDTLRoCZiJbA==",
        "-----END CERTIFICATE-----",
    ]
    var out = ""
    for (l in lines) {
        out += l + "\n"
    }
    return out
}

func tlsTestKeyPem(): String {
    let lines = [
        "-----BEGIN PRIVATE KEY-----",
        "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCIp9f9mZBj4N4k",
        "Fl9mMHpWRzfPq7TpTCgPdq+Ft25bsC6XELkOfLG7I98Y5/NujANU+WadhcCYRaWc",
        "Ai2UPekgeI04QrojOZq9vJoJ9BWOuZBzhlg5mdj8NhNB92uh2rw3O6QFPTUPCIvH",
        "RSnEGCgF7odEv+7VSLWWCxN7v3uahUmnNOKdQAsw8rKoNySbnLobkEDi57YOXH/h",
        "x1RNeh3oTKCp7b7tIzUjk2+MHFpy/KSej4BIrClbgZaDMxXFo4lRW8i0vxtZlm7I",
        "AS4WJJAz+KHEZAVsgH0Bj+Xk8Gs2iLA/JrqVZj8hrV15WMoTFORvLL/1GjH0P3vV",
        "A+1Bpo/9AgMBAAECggEACFjbkNjnMK6c1a6h06EHlqBhg0IX+hMbNFHvJ+IGhTu2",
        "UNG7mAFbrX8OrXEHlcZKyCSMFSLvxW1QT76d+vAq0/9WaEFtKLcn9vR09+wslUFL",
        "lpQ2FzNI8CORGruqm6I70meGcy/OqfUp7TlR3dw4NPU3ASb0cfCFGkiMFLLjcX1M",
        "CzbVO64Sc9tCqnwvnzwAx4si25YDt1qgtQuCeFrflMk5kNjeSFBhQirrvEbvOLSH",
        "WT5fSoAnrUsN3bYH1Tdr2EczuDm4/ZrxtGKeXKWztr0OrKmTB0ou5kxoB/eexoWL",
        "Sb8WKJLjKVeukawN0YCOYNT+ME84qBHdg8HVbyhxSQKBgQDAi01X5dxuNm/FK15L",
        "YhkQ1CmCHW7TSir09pNRBNatpubq/zugTYdxzdl3Gdh1Ocd8ZdT4hByHPqCFCvpP",
        "7KgLXh0D5SiZ8RtK63jawXep8yU58L2BXjsiejcl34aD+H7U7W7hyIBSwzmx3fjv",
        "Oxy48D8peN0vPSDDVh2B9xfTuQKBgQC1sU0asfn2pxW0KrTekdPaw1v0WmqOuOUX",
        "S6X2G58vPUeQ/Ie+dkEBy7GA0xYcs9KMCVvoYPovYhtlp4fUP1G5wK2yXv7oPcAI",
        "UKAA4Z0C3/4PmRksLiBK8R92DeNctJPMxe4P1JMaTuPNisgyRXSpta2ZN0HbZ4Fb",
        "95nJ4VRIZQKBgE7bfqTGPp5g6yvslCT5m1x6GDnzBgXBNZC4QCOJgMcEOUT7nZcM",
        "ybFBZpRR4IY6UMpRBoV1zh1R9/olQdlkCnsFY4rJ2vQZfF0VzZyCahkPvSpav7Jx",
        "PnTjaxy2zGfWaVOZnrUYIf5DeKixSZfpNN1FgAjjOGt1dKqr5U/qPDb5AoGAamod",
        "rrTuoffaTlt086aVXlttUABkyJKiGrLD0RD8er55XAGLv5GjIVob7Ee1e7oWZs5U",
        "dhXWckoTocYtV7J+Oz0OfpoE0iDYiAYwsFNzkmt+ccRJagbaAwqWUp5vu6xHpHeI",
        "ptzqC06JPak697aWTY+KzWH/wHEu4p5yBDtlEcECgYAViQXVZBJol40oMyAF02Xw",
        "8MXQefN2MGXqULbtCIepRTYK9K8h1ZaaznHXBlPSmqALxEk/BIKgkSK9G8pc7MFD",
        "uvcafanu1NGlF8ODLiKQlCaplmPpxQeZeRcH4g1owcsrlZPE7ScCxA/lQO5QM3Fj",
        "oX7GZeYS6uk7MN6a8o1dLQ==",
        "-----END PRIVATE KEY-----",
    ]
    var out = ""
    for (l in lines) {
        out += l + "\n"
    }
    return out
}

func tlsTestSlabServer(ln: NativeTcpListener, cert: String, key: String, expect: Int64): Bool {
    let accepted = ln.Accept()
    let conn = match (accepted) {
        case x: NativeTcpConn => x
        case _ => throw Exception("tls test: accept returned non-native conn")
    }
    conn.SetDeadline(tlsTestDeadline())
    let cfg = TLSConfig()
    cfg.CertificatePem = cert
    cfg.KeyPem = key
    cfg.DisableSessionTickets = true
    let (sOpt, serr) = Server(conn, cfg)
    if (serr.isSome()) {
        conn.Close()
        return false
    }
    let s = sOpt.getOrThrow()
    let slab = SmallSlabPool.Borrow()
    try {
        var total: Int64 = 0
        while (total < expect) {
            let (n, err) = s.ReadSlab(slab)
            if (err.isSome() || n <= 0) {
                return false
            }
            let werr = s.WriteSlab(slab, n)
            if (werr.isSome()) {
                return false
            }
            total += n
        }
        return total == expect
    } finally {
        s.Close()
        SmallSlabPool.Release(slab)
    }
}

func tlsTestSlabClient(port: UInt16, expect: Int64, seed: Int64): Bool {
    let (opt, derr) = NativeTcp.Dial(netip.MustParseAddr("127.0.0.1"), port, 5000, "", 0)
    if (derr.isSome()) {
        return false
    }
    let conn = opt.getOrThrow()
    conn.SetDeadline(tlsTestDeadline())
    let cfg = TLSConfig()
    cfg.InsecureSkipVerify = true
    cfg.ServerName = "localhost"
    let (cOpt, cerr) = Client(conn, cfg)
    if (cerr.isSome()) {
        conn.Close()
        return false
    }
    let c = cOpt.getOrThrow()
    let wslab = RelaySlabPool.Borrow()
    let rslab = SmallSlabPool.Borrow()
    try {
        var sent: Int64 = 0
        while (sent < expect) {
            let chunk = if (expect - sent < 8192) { expect - sent } else { 8192 }
            for (i in 0..chunk) {
                unsafe { (wslab.ptr + i).write(UInt8((seed * 29 + (sent + i) * 17 + 3) & 0xff)) }
            }
            let view = wslab.Slice(0, chunk)
            let werr = c.WriteSlab(view, chunk)
            if (werr.isSome()) {
                return false
            }
            sent += chunk
        }
        var got: Int64 = 0
        while (got < expect) {
            let (n, rerr) = c.ReadSlab(rslab)
            if (rerr.isSome() || n <= 0) {
                return false
            }
            for (j in 0..n) {
                let want = UInt8((seed * 29 + (got + j) * 17 + 3) & 0xff)
                let have = unsafe { (rslab.ptr + j).read() }
                if (have != want) {
                    return false
                }
            }
            got += n
        }
        return got == expect
    } finally {
        c.Close()
        RelaySlabPool.Release(wslab)
        SmallSlabPool.Release(rslab)
    }
}


func tlsTestRangeServer(ln: NativeTcpListener, cert: String, key: String): Bool {
    let accepted = ln.Accept()
    let conn = match (accepted) {
        case x: NativeTcpConn => x
        case _ => throw Exception("tls range test: accept returned non-native conn")
    }
    conn.SetDeadline(tlsTestDeadline())
    let cfg = TLSConfig()
    cfg.CertificatePem = cert
    cfg.KeyPem = key
    cfg.DisableSessionTickets = true
    let (sOpt, serr) = Server(conn, cfg)
    if (serr.isSome()) {
        conn.Close()
        return false
    }
    let s = sOpt.getOrThrow()
    s.Close()
    return true
}

func tlsTestRangeClient(port: UInt16): Bool {
    let (opt, derr) = NativeTcp.Dial(netip.MustParseAddr("127.0.0.1"), port, 5000, "", 0)
    if (derr.isSome()) {
        return false
    }
    let conn = opt.getOrThrow()
    conn.SetDeadline(tlsTestDeadline())
    let cfg = TLSConfig()
    cfg.InsecureSkipVerify = true
    cfg.ServerName = "localhost"
    cfg.DisableSessionTickets = true
    let (cOpt, cerr) = Client(conn, cfg)
    if (cerr.isSome()) {
        conn.Close()
        return false
    }
    let c = cOpt.getOrThrow()
    try {
        let buf = Array<Byte>(8, repeat: 0x5a)
        let cases: Array<(Int64, Int64)> = [(-1, 1), (0, -1), (9, 0), (1, 8), (0, 9)]
        for ((off, len) in cases) {
            let (rn, rerr) = c.Read(buf, off, len)
            if (rn != 0 || rerr.isNone()) {
                return false
            }
            let (wn, werr) = c.Write(buf, off, len)
            if (wn != 0 || werr.isNone()) {
                return false
            }
        }
        let (zn, zerr) = c.Read(buf, 0, 0)
        if (zn != 0 || zerr.isSome()) {
            return false
        }
        let (zwn, zwerr) = c.Write(buf, 0, 0)
        if (zwn != 0 || zwerr.isSome()) {
            return false
        }
        return true
    } finally {
        c.Close()
    }
}

@Test
class TlsBoundaryTests {
    @TestCase
    func negativeRangesAndOversizedPemRejected() {
        let big = String.fromUtf8(Array<Byte>(LargeSlabSize + 1, repeat: 65))
        let nullCtx = CPointer<Unit>()
        @Assert(loadCaPem(nullCtx, big).isSome())
        @Assert(useCertKey(nullCtx, big, "x").isSome())
        @Assert(useCertKey(nullCtx, "x", big).isSome())

        var threw = false
        try {
            let _ = pinned(Array<Byte>(LargeSlabSize + 1, repeat: 0), { _: CPointer<UInt8> => true })
        } catch (_) {
            threw = true
        }
        @Assert(threw)

        let tiny0 = TinySlabPool.Live()
        let small0 = SmallSlabPool.Live()
        let large0 = LargeSlabPool.Live()
        let relay0 = RelaySlabPool.Live()
        let (lnOpt, lerr) = NativeTcp.Listen(netip.MustParseAddr("127.0.0.1"), UInt16(0), true, "", 0, 32)
        @Assert(lerr.isNone())
        let ln = lnOpt.getOrThrow()
        var port: UInt16 = 0
        match (ln.Addr()) {
            case ua: UDPAddr => port = ua.Port
            case _ => ()
        }
        @Assert(port != 0)
        let portVal = port
        let cert = tlsTestCertPem()
        let key = tlsTestKeyPem()
        let server = spawn { tlsTestRangeServer(ln, cert, key) }
        let client = spawn { tlsTestRangeClient(portVal) }
        let srvOk = server.get()
        let cliOk = client.get()
        ln.Close()
        @Assert(srvOk)
        @Assert(cliOk)
        @Assert(TinySlabPool.Live() == tiny0)
        @Assert(SmallSlabPool.Live() == small0)
        @Assert(LargeSlabPool.Live() == large0)
        @Assert(RelaySlabPool.Live() == relay0)
    }
}

@Test
class TlsSlabConnTests {
    @TestCase
    func tlsSlabConnRoundTripAndPoolLeaksZero() {
        let expect: Int64 = 40000
        let tiny0 = TinySlabPool.Live()
        let small0 = SmallSlabPool.Live()
        let large0 = LargeSlabPool.Live()
        let relay0 = RelaySlabPool.Live()
        let (lnOpt, lerr) = NativeTcp.Listen(netip.MustParseAddr("127.0.0.1"), UInt16(0), true, "", 0, 32)
        @Assert(lerr.isNone())
        let ln = lnOpt.getOrThrow()
        var port: UInt16 = 0
        match (ln.Addr()) {
            case ua: UDPAddr => port = ua.Port
            case _ => ()
        }
        @Assert(port != 0)
        let portVal = port
        let cert = tlsTestCertPem()
        let key = tlsTestKeyPem()
        let server = spawn { tlsTestSlabServer(ln, cert, key, expect) }
        let client = spawn { tlsTestSlabClient(portVal, expect, 7) }
        let srvOk = server.get()
        let cliOk = client.get()
        ln.Close()
        @Assert(srvOk)
        @Assert(cliOk)
        @Assert(TinySlabPool.Live() == tiny0)
        @Assert(SmallSlabPool.Live() == small0)
        @Assert(LargeSlabPool.Live() == large0)
        @Assert(RelaySlabPool.Live() == relay0)
    }
}

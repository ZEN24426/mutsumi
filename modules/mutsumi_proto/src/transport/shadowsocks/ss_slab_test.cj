package mutsumi_proto.transport.shadowsocks

import std.time.DateTime
import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.net.{NativeTcp, NativeTcpConn, NativeTcpListener, UDPAddr}
import mutsumi_base.common.netip
import mutsumi_base.common.crypto.AEAD
import mutsumi_base.common.pool.{LargeSlabPool, LargeSlabSize, RelaySlabPool, SmallSlabPool, TinySlabPool}

func ssSlabDeadline(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds() + 10000
}

func ssSlabServer(ln: NativeTcpListener, aead: AeadCipher, expect: Int64): Bool {
    let accepted = ln.Accept()
    let conn = match (accepted) {
        case x: NativeTcpConn => x
        case _ => throw Exception("ss slab test: accept returned non-native conn")
    }
    conn.SetDeadline(ssSlabDeadline())
    let c = AeadConn(conn, aead)
    let slab = SmallSlabPool.Borrow()
    try {
        var total: Int64 = 0
        while (total < expect) {
            let (n, err) = c.ReadSlab(slab)
            if (err.isSome() || n <= 0) {
                return false
            }
            let werr = c.WriteSlab(slab, n)
            if (werr.isSome()) {
                return false
            }
            total += n
        }
        return total == expect
    } finally {
        c.Close()
        SmallSlabPool.Release(slab)
    }
}

func ssSlabClient(port: UInt16, aead: AeadCipher, expect: Int64, seed: Int64): Bool {
    let (opt, derr) = NativeTcp.Dial(netip.MustParseAddr("127.0.0.1"), port, 5000, "", 0)
    if (derr.isSome()) {
        return false
    }
    let conn = opt.getOrThrow()
    conn.SetDeadline(ssSlabDeadline())
    let c = AeadConn(conn, aead)
    let wslab = RelaySlabPool.Borrow()
    let rslab = SmallSlabPool.Borrow()
    try {
        var sent: Int64 = 0
        while (sent < expect) {
            let chunk = if (expect - sent < 8192) { expect - sent } else { 8192 }
            for (i in 0..chunk) {
                unsafe { (wslab.ptr + i).write(UInt8((seed * 23 + (sent + i) * 11 + 5) & 0xff)) }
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
                let want = UInt8((seed * 23 + (got + j) * 11 + 5) & 0xff)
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

@Test
class ShadowAeadSlabConnTests {
    @TestCase
    func aeadSlabConnRoundTripAndPoolLeaksZero() {
        let expect: Int64 = 40000
        let tiny0 = TinySlabPool.Live()
        let small0 = SmallSlabPool.Live()
        let large0 = LargeSlabPool.Live()
        let relay0 = RelaySlabPool.Live()
        let key = ssTestMakeKey(32, 77)
        let (aead, aerr) = NewAesGcmCipher(key)
        @Assert(aerr.isNone())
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
        let server = spawn { ssSlabServer(ln, aead, expect) }
        let client = spawn { ssSlabClient(portVal, aead, expect, 9) }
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

class SsFixedSaltCipher <: AeadCipher {
    private let size: Int64

    init(size: Int64) {
        this.size = size
    }

    public func KeySize(): Int64 {
        return 32
    }

    public func SaltSize(): Int64 {
        return this.size
    }

    public func Encrypter(salt: Array<Byte>): AEAD {
        throw Exception("unexpected Encrypter for bad salt ${salt.size}")
    }

    public func Decrypter(salt: Array<Byte>): AEAD {
        throw Exception("unexpected Decrypter for bad salt ${salt.size}")
    }
}

@Test
class ShadowAeadSaltBoundTests {
    @TestCase
    func invalidSaltSizeRejectedBeforeSlabCopy() {
        let (lnOpt, lerr) = NativeTcp.Listen(netip.MustParseAddr("127.0.0.1"), UInt16(0), true, "", 0, 32)
        @Assert(lerr.isNone())
        let ln = lnOpt.getOrThrow()
        var port: UInt16 = 0
        match (ln.Addr()) {
            case ua: UDPAddr => port = ua.Port
            case _ => ()
        }
        @Assert(port != 0)
        let serverFut = spawn {
            let accepted = ln.Accept()
            match (accepted) {
                case x: NativeTcpConn => x
                case _ => throw Exception("ss salt test: accept returned non-native conn")
            }
        }
        let (dialOpt, derr) = NativeTcp.Dial(netip.MustParseAddr("127.0.0.1"), port, 5000, "", 0)
        @Assert(derr.isNone())
        let clientConn = dialOpt.getOrThrow()
        let serverConn = serverFut.get()
        let slab = SmallSlabPool.Borrow()
        try {
            let sizes: Array<Int64> = [0, -1, LargeSlabSize + 1]
            for (size in sizes) {
                let c = AeadConn(clientConn, SsFixedSaltCipher(size))
                let (rn, rerr) = c.ReadSlab(slab)
                @Assert(rn == 0 && rerr.isSome())
                let werr = c.WriteSlab(slab, 1)
                @Assert(werr.isSome())
            }
        } finally {
            clientConn.Close()
            serverConn.Close()
            ln.Close()
            SmallSlabPool.Release(slab)
        }
    }
}

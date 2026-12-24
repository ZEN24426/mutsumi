package mutsumi_base.common.net

import std.collection.ArrayList
import std.time.DateTime
import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.netip
import mutsumi_base.common.pool.{LargeSlabPool, RelaySlabPool, SmallSlabPool, TinySlabPool}

func netTestDeadline(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds() + 10000
}

func netTestEchoServer(c: NativeTcpConn, expect: Int64): Bool {
    let slab = RelaySlabPool.Borrow()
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
        RelaySlabPool.Release(slab)
    }
}

func netTestEchoClient(port: UInt16, expect: Int64, seed: Int64): (Bool, Int32) {
    let (opt, derr) = NativeTcp.Dial(netip.MustParseAddr("127.0.0.1"), port, 5000, "", 0)
    if (derr.isSome()) {
        return (false, -1)
    }
    let c = opt.getOrThrow()
    let fd = c.Fd()
    let slab = RelaySlabPool.Borrow()
    try {
        c.SetDeadline(netTestDeadline())
        for (i in 0..expect) {
            unsafe { (slab.ptr + i).write(UInt8((seed * 31 + i * 13 + 7) & 0xff)) }
        }
        let werr = c.WriteSlab(slab, expect)
        if (werr.isSome()) {
            return (false, fd)
        }
        var got: Int64 = 0
        while (got < expect) {
            let (n, err) = c.ReadSlab(slab)
            if (err.isSome() || n <= 0) {
                return (false, fd)
            }
            for (j in 0..n) {
                let want = UInt8((seed * 31 + (got + j) * 13 + 7) & 0xff)
                let have = unsafe { (slab.ptr + j).read() }
                if (have != want) {
                    return (false, fd)
                }
            }
            got += n
        }
        return (got == expect, fd)
    } finally {
        c.Close()
        RelaySlabPool.Release(slab)
    }
}

@Test
class ShardedEpollReactorTests {
    @TestCase
    func concurrentRegisterUnregisterEchoOnBothShards() {
        let pairs: Int64 = 8
        let expect: Int64 = 4096
        let tiny0 = TinySlabPool.Live()
        let small0 = SmallSlabPool.Live()
        let large0 = LargeSlabPool.Live()
        let relay0 = RelaySlabPool.Live()
        let (lnOpt, lerr) = NativeTcp.Listen(netip.MustParseAddr("127.0.0.1"), UInt16(0), true, "", 0, 64)
        @Assert(lerr.isNone())
        let ln = lnOpt.getOrThrow()
        var port: UInt16 = 0
        match (ln.Addr()) {
            case ua: UDPAddr => port = ua.Port
            case _ => ()
        }
        @Assert(port != 0)
        let portVal = port
        let server = spawn {
            let fs = ArrayList<Future<Bool>>()
            for (_ in 0..pairs) {
                let accepted = ln.Accept()
                let nc = match (accepted) {
                    case x: NativeTcpConn => x
                    case _ => throw Exception("net test: accept returned non-native conn")
                }
                nc.SetDeadline(netTestDeadline())
                fs.add(spawn { netTestEchoServer(nc, expect) })
            }
            var ok = true
            for (f in fs) {
                if (!f.get()) {
                    ok = false
                }
            }
            ok
        }
        let clients = ArrayList<Future<(Bool, Int32)>>()
        for (i in 0..pairs) {
            let seed = Int64(i)
            clients.add(spawn { netTestEchoClient(portVal, expect, seed) })
        }
        var ok = true
        var sawEven = false
        var sawOdd = false
        for (f in clients) {
            let (cok, fd) = f.get()
            if (!cok) {
                ok = false
            }
            if (fd >= 0) {
                if (fd % 2 == 0) {
                    sawEven = true
                } else {
                    sawOdd = true
                }
            }
        }
        let srvOk = server.get()
        ln.Close()
        @Assert(ok)
        @Assert(srvOk)
        @Assert(sawEven && sawOdd)
        @Assert(TinySlabPool.Live() == tiny0)
        @Assert(SmallSlabPool.Live() == small0)
        @Assert(LargeSlabPool.Live() == large0)
        @Assert(RelaySlabPool.Live() == relay0)
    }
}

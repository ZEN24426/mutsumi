package mutsumi_core.component.tun

import std.unittest.*
import std.unittest.testmacro.*
import std.time.DateTime
import mutsumi_base.common.pool.{TinySlabPool, LargeSlabSize, CopyArrayToRaw, CopyRawToArray}

func tunTestPipe(): (Int32, Int32) {
    let buf = Array<Byte>(pollFdSize, repeat: 0)
    let slab = TinySlabPool.Borrow()
    try {
        let rc = unsafe { pipe(slab.ptr) }
        if (rc != 0) {
            throw Exception("pipe failed: ${rc}")
        }
        CopyRawToArray(slab.ptr, buf, 0, pollFdSize)
        return (readI32Le(buf, 0), readI32Le(buf, 4))
    } finally {
        TinySlabPool.Release(slab)
    }
}

@Test
class FdTunTests {
    @TestCase
    func readDataAndWakeExitWithinMilliseconds() {
        let (rfd, wfd) = tunTestPipe()
        let tun = FdTun(rfd, owns: false)
        let payload = Array<Byte>(3, repeat: 0xAB)
        let ps = TinySlabPool.Borrow()
        let wrote = try {
            CopyArrayToRaw(payload, 0, ps.ptr, 3)
            unsafe { write(wfd, ps.ptr, 3) }
        } finally {
            TinySlabPool.Release(ps)
        }
        @Assert(wrote == 3)
        let out = Array<Byte>(3, repeat: 0)
        let (n, rerr) = tun.Read(out, 0, 3)
        @Assert(rerr.isNone() && n == 3)
        @Assert(out[0] == 0xAB && out[1] == 0xAB && out[2] == 0xAB)

        let buf = Array<Byte>(1, repeat: 0)
        let fut = spawn {
            tun.Read(buf, 0, 1)
        }
        sleep(Duration.millisecond * 40)
        let t0 = DateTime.now().toUnixTimeStamp().toMilliseconds()
        tun.Close()
        let (rn, wakeErr) = fut.get()
        let elapsed = DateTime.now().toUnixTimeStamp().toMilliseconds() - t0
        @Assert(rn == 0 && wakeErr.isSome())
        @Assert(elapsed < 500)
        tun.Close()

        let one = Array<Byte>(1, repeat: 0x5A)
        let os = TinySlabPool.Borrow()
        let w2 = try {
            CopyArrayToRaw(one, 0, os.ptr, 1)
            unsafe { write(wfd, os.ptr, 1) }
        } finally {
            TinySlabPool.Release(os)
        }
        let got = Array<Byte>(1, repeat: 0)
        let gs = TinySlabPool.Borrow()
        let r2 = try {
            let n = unsafe { read(rfd, gs.ptr, 1) }
            if (n > 0) {
                CopyRawToArray(gs.ptr, got, 0, Int64(n))
            }
            n
        } finally {
            TinySlabPool.Release(gs)
        }
        @Assert(w2 == 1 && r2 == 1 && got[0] == 0x5A)
        let _ = unsafe { close(rfd) }
        let _ = unsafe { close(wfd) }
    }

    @TestCase
    func readAfterCloseReturnsEof() {
        let (rfd, wfd) = tunTestPipe()
        let tun = FdTun(rfd, owns: false)
        tun.Close()
        let out = Array<Byte>(4, repeat: 0)
        let (n, err) = tun.Read(out, 0, 4)
        @Assert(n == 0 && err.isSome())
        let _ = unsafe { close(rfd) }
        let _ = unsafe { close(wfd) }
    }
}

@Test
class FdTunSafetyTests {
    @TestCase
    func invalidRangesAndOwnedCloseAfterInFlightRead() {
        let (rfd, wfd) = tunTestPipe()
        let tun = FdTun(rfd, owns: true)
        let buf = Array<Byte>(4, repeat: 0)
        let cases: Array<(Int64, Int64)> = [(-1, 1), (0, -1), (5, 0), (1, 4), (0, 5)]
        for ((off, len) in cases) {
            let (rn, rerr) = tun.Read(buf, off, len)
            @Assert(rn == 0 && rerr.isSome())
            let (wn, werr) = tun.Write(buf, off, len)
            @Assert(wn == 0 && werr.isSome())
        }
        let huge = Array<Byte>(LargeSlabSize + 1, repeat: 0)
        let (hn, herr) = tun.Write(huge, 0, huge.size)
        @Assert(hn == 0 && herr.isSome())

        let waitBuf = Array<Byte>(1, repeat: 0)
        let fut = spawn { tun.Read(waitBuf, 0, 1) }
        sleep(Duration.millisecond * 40)
        tun.Close()
        let (rn, rerr) = fut.get()
        @Assert(rn == 0 && rerr.isSome())
        @Assert(tun.Fd() == -1)
        tun.Close()
        let _ = unsafe { close(wfd) }
    }
}

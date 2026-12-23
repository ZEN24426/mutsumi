package mutsumi_core.component.tun

import std.unittest.*
import std.unittest.testmacro.*
import std.time.DateTime

func tunTestPipe(): (Int32, Int32) {
    let buf = Array<Byte>(pollFdSize, repeat: 0)
    let h = unsafe { acquireArrayRawData(buf) }
    let rc = unsafe { pipe(h.pointer) }
    unsafe { releaseArrayRawData(h) }
    if (rc != 0) {
        throw Exception("pipe failed: ${rc}")
    }
    return (readI32Le(buf, 0), readI32Le(buf, 4))
}

@Test
class FdTunTests {
    @TestCase
    func readDataAndWakeExitWithinMilliseconds() {
        let (rfd, wfd) = tunTestPipe()
        let tun = FdTun(rfd, owns: false)
        let payload = Array<Byte>(3, repeat: 0xAB)
        let hp = unsafe { acquireArrayRawData(payload) }
        let wrote = unsafe { write(wfd, hp.pointer, 3) }
        unsafe { releaseArrayRawData(hp) }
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
        let h1 = unsafe { acquireArrayRawData(one) }
        let w2 = unsafe { write(wfd, h1.pointer, 1) }
        let got = Array<Byte>(1, repeat: 0)
        let hg = unsafe { acquireArrayRawData(got) }
        let r2 = unsafe { read(rfd, hg.pointer, 1) }
        unsafe {
            releaseArrayRawData(hg)
            releaseArrayRawData(h1)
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

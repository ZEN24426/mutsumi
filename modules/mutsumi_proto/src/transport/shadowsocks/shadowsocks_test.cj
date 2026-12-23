package mutsumi_proto.transport.shadowsocks

import std.time.DateTime
import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.net

func ssTestToHex(b: Array<Byte>): String {
    let digits = "0123456789abcdef".toArray()
    let out = Array<Byte>(b.size * 2, repeat: 0)
    for (i in 0..b.size) {
        let v = Int64(b[i])
        out[2 * i] = digits[(v >> 4) & 0x0f]
        out[2 * i + 1] = digits[v & 0x0f]
    }
    return String.fromUtf8(out)
}

func ssTestMakeKey(n: Int64, seed: Int64): Array<Byte> {
    let k = Array<Byte>(n, repeat: 0)
    for (i in 0..n) {
        k[i] = UInt8((seed + i * 7) & 0xff)
    }
    return k
}

func ssTestReadAll(r: net.Conn, want: Int64): Array<Byte> {
    let out = Array<Byte>(want, repeat: 0)
    var got: Int64 = 0
    while (got < want) {
        let (n, err) = r.Read(out, got, want - got)
        if (err.isSome()) {
            return Array<Byte>(0, repeat: 0)
        }
        if (n <= 0) {
            return Array<Byte>(0, repeat: 0)
        }
        got += n
    }
    return out
}

@Test
class ShadowsocksCipherTests {
    @TestCase
    func aeadFiveFamiliesTcpAndUdpRoundTrip() {
        let names = ["AEAD_AES_128_GCM", "AEAD_AES_192_GCM", "AEAD_AES_256_GCM",
            "AEAD_CHACHA20_POLY1305", "AEAD_XCHACHA20_POLY1305"]
        let sizes = [16, 24, 32, 32, 32]
        for (idx in 0..names.size) {
            let name = names[idx]
            let key = ssTestMakeKey(sizes[idx], Int64(idx + 1))
            let (cipher, perr) = PickCipher(name, key, "")
            @Assert(perr.isNone())
            let msg = Array<Byte>(321, repeat: 0)
            for (i in 0..msg.size) {
                msg[i] = UInt8((i * 3 + idx) & 0xff)
            }
            let (a, b) = net.Pipe()
            let w = cipher.StreamConn(a)
            let r = cipher.StreamConn(b)
            w.SetWriteDeadline(DateTime.now().toUnixTimeStamp().toMilliseconds() + 5000)
            r.SetReadDeadline(DateTime.now().toUnixTimeStamp().toMilliseconds() + 5000)
            let fut = spawn {
                let (n1, e1) = w.Write(msg, 0, 40)
                if (e1.isSome() || n1 != 40) {
                    return false
                }
                let (n2, e2) = w.Write(msg, 40, msg.size - 40)
                return e2.isNone() && n2 == msg.size - 40
            }
            let got = ssTestReadAll(r, msg.size)
            @Assert(fut.get())
            @Assert(got.size == msg.size)
            @Assert(ssTestToHex(got) == ssTestToHex(msg))

            let (pkt, perr2) = cipher.PackPacket(msg)
            @Assert(perr2.isNone() && pkt.size > msg.size)
            let (plain, uerr) = cipher.UnpackPacket(pkt)
            @Assert(uerr.isNone())
            @Assert(ssTestToHex(plain) == ssTestToHex(msg))
        }
    }

    @TestCase
    func aeadRejectsTamperedAndTruncatedPackets() {
        let names = ["AEAD_AES_128_GCM", "AEAD_AES_192_GCM", "AEAD_AES_256_GCM",
            "AEAD_CHACHA20_POLY1305", "AEAD_XCHACHA20_POLY1305"]
        let sizes = [16, 24, 32, 32, 32]
        for (idx in 0..names.size) {
            let key = ssTestMakeKey(sizes[idx], Int64(idx + 10))
            let (cipher, perr) = PickCipher(names[idx], key, "")
            @Assert(perr.isNone())
            let msg = ssTestMakeKey(120, Int64(idx + 20))
            let (pkt, perr2) = cipher.PackPacket(msg)
            @Assert(perr2.isNone())
            let (_, shortErr) = cipher.UnpackPacket(pkt[0..16])
            @Assert(shortErr.isSome())
            let empty = Array<Byte>(0, repeat: 0)
            let (_, zeroErr) = cipher.UnpackPacket(empty)
            @Assert(zeroErr.isSome())
            let tampered = pkt.clone()
            tampered[tampered.size - 1] = tampered[tampered.size - 1] ^ 1
            let (_, badErr) = cipher.UnpackPacket(tampered)
            @Assert(badErr.isSome())
        }
    }

    @TestCase
    func aeadTcpRejectsCorruptedRecord() {
        let key = ssTestMakeKey(32, 3)
        let (cipher, perr) = PickCipher("AEAD_AES_256_GCM", key, "")
        @Assert(perr.isNone())
        let (a, b) = net.Pipe()
        b.SetReadDeadline(DateTime.now().toUnixTimeStamp().toMilliseconds() + 5000)
        let r = cipher.StreamConn(b)
        let salt = Array<Byte>(32, repeat: 0x5a)
        let (n1, e1) = a.Write(salt, 0, salt.size)
        @Assert(e1.isNone() && n1 == salt.size)
        let corrupt = Array<Byte>(18, repeat: 0x11)
        let (n2, e2) = a.Write(corrupt, 0, corrupt.size)
        @Assert(e2.isNone() && n2 == corrupt.size)
        let buf = Array<Byte>(64, repeat: 0)
        let (_, rerr) = r.Read(buf, 0, buf.size)
        @Assert(rerr.isSome())
    }

    @TestCase
    func streamCiphersTcpAndUdpRoundTrip() {
        let names = ["AES-128-CTR", "AES-192-CTR", "AES-256-CTR", "AES-128-CFB",
            "AES-256-CFB", "RC4-MD5", "CHACHA20-IETF", "XCHACHA20"]
        let sizes = [16, 24, 32, 16, 32, 16, 32, 32]
        for (idx in 0..names.size) {
            let key = ssTestMakeKey(sizes[idx], Int64(idx + 30))
            let (cipher, perr) = PickCipher(names[idx], key, "")
            @Assert(perr.isNone())
            let msg = ssTestMakeKey(257, Int64(idx + 40))
            let (a, b) = net.Pipe()
            let w = cipher.StreamConn(a)
            let r = cipher.StreamConn(b)
            r.SetReadDeadline(DateTime.now().toUnixTimeStamp().toMilliseconds() + 5000)
            let fut = spawn {
                let (n, e) = w.Write(msg, 0, msg.size)
                return e.isNone() && n == msg.size
            }
            let got = ssTestReadAll(r, msg.size)
            @Assert(fut.get())
            @Assert(got.size == msg.size && ssTestToHex(got) == ssTestToHex(msg))
            let (pkt, perr2) = cipher.PackPacket(msg)
            @Assert(perr2.isNone())
            let (plain, uerr) = cipher.UnpackPacket(pkt)
            @Assert(uerr.isNone() && ssTestToHex(plain) == ssTestToHex(msg))
            let (_, shortErr) = cipher.UnpackPacket(pkt[0..4])
            @Assert(shortErr.isSome())
        }
    }

    @TestCase
    func pickCipherRejectsBadKeys() {
        let (_, e1) = PickCipher("AEAD_AES_128_GCM", Array<Byte>(15, repeat: 0), "")
        @Assert(e1.isSome())
        let (_, e2) = PickCipher("AEAD_CHACHA20_POLY1305", Array<Byte>(16, repeat: 0), "")
        @Assert(e2.isSome())
        let (_, e3) = PickCipher("NO_SUCH_CIPHER", Array<Byte>(32, repeat: 0), "")
        @Assert(e3.isSome())
        let (_, e4) = PickCipher("AES-128-CCM", Array<Byte>(16, repeat: 0), "")
        @Assert(e4.isSome())
    }
}

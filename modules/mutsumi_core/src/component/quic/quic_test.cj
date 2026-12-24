package mutsumi_core.component.quic

import std.collection.ArrayList
import std.net.{IPAddress, IPSocketAddress}
import std.time.DateTime
import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.crypto.AES
import mutsumi_base.common.net.{NativeUdp, UDPAddr}
import mutsumi_base.common.netip
import mutsumi_base.common.pool.{RawSlab, TinySlabPool, SmallSlabPool, LargeSlabPool, CopyArrayToRaw, CopyRawToArray}

func quicTestHexVal(c: Byte): Int64 {
    let v = Int64(c)
    if (v >= 48 && v <= 57) { return v - 48 }
    if (v >= 97 && v <= 102) { return v - 87 }
    if (v >= 65 && v <= 70) { return v - 55 }
    return -1
}

func quicTestFromHex(s: String): Array<Byte> {
    let chars = s.toArray()
    let out = Array<Byte>(chars.size / 2, repeat: 0)
    var i: Int64 = 0
    while (i < chars.size) {
        out[i / 2] = UInt8((quicTestHexVal(chars[i]) << 4) | quicTestHexVal(chars[i + 1]))
        i += 2
    }
    return out
}

func quicTestToHex(b: Array<Byte>): String {
    let digits = "0123456789abcdef".toArray()
    let out = Array<Byte>(b.size * 2, repeat: 0)
    for (i in 0..b.size) {
        let v = Int64(b[i])
        out[2 * i] = digits[(v >> 4) & 0x0f]
        out[2 * i + 1] = digits[v & 0x0f]
    }
    return String.fromUtf8(out)
}

func quicTestKey(n: Int64, seed: Int64): Array<Byte> {
    let k = Array<Byte>(n, repeat: 0)
    for (i in 0..n) {
        k[i] = UInt8((seed + i * 11) & 0xff)
    }
    return k
}

@Test
class QuicAesAndPacketTests {
    @TestCase
    func aesFips197VectorsAndNativeEquivalence() {
        let pt = quicTestFromHex("00112233445566778899aabbccddeeff")
        let cases = [
            ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a", 128),
            ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191", 192),
            ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089", 256)
        ]
        for ((keyHex, ctHex, bits) in cases) {
            let key = quicTestFromHex(keyHex)
            let block = AES(key)
            let ct = Array<Byte>(16, repeat: 0)
            block.encryptBlock(pt, ct)
            @Assert(quicTestToHex(ct) == ctHex)
            let back = Array<Byte>(16, repeat: 0)
            block.decryptBlock(ct, back)
            @Assert(quicTestToHex(back) == "00112233445566778899aabbccddeeff")

            let out = Array<Byte>(16, repeat: 0)
            let meta = TinySlabPool.Borrow()
            try {
                CopyArrayToRaw(key, 0, meta.ptr, Int64(key.size))
                CopyArrayToRaw(pt, 0, unsafe { meta.ptr + 32 }, 16)
                var z: Int64 = 0
                while (z < 256) {
                    unsafe { (meta.ptr + 64 + z).write(UInt8(0)) }
                    z += 1
                }
                let rc = unsafe { AES_set_encrypt_key(meta.ptr, Int32(bits), meta.ptr + 64) }
                unsafe { AES_encrypt(meta.ptr + 32, meta.ptr + 320, meta.ptr + 64) }
                CopyRawToArray(unsafe { meta.ptr + 320 }, out, 0, 16)
                @Assert(rc == 0)
                @Assert(quicTestToHex(out) == ctHex)
            } finally {
                TinySlabPool.Release(meta)
            }
        }
    }

    @TestCase
    func aesRejectsInvalidKeyLengths() {
        let bad = [0, 1, 15, 17, 23, 25, 31, 33]
        for (n in bad) {
            var threw = false
            try {
                let _ = AES(Array<Byte>(n, repeat: 0))
            } catch (_) {
                threw = true
            }
            @Assert(threw)
            var threwMask = false
            try {
                let _ = HeaderProtectionMask(Array<Byte>(n, repeat: 0), Array<Byte>(16, repeat: 0))
            } catch (_) {
                threwMask = true
            }
            @Assert(threwMask)
            var threwKeys = false
            try {
                let _ = PacketKeys(Array<Byte>(32, repeat: 0), Array<Byte>(12, repeat: 0),
                    Array<Byte>(n, repeat: 0))
            } catch (_) {
                threwKeys = true
            }
            @Assert(threwKeys)
        }
    }

    @TestCase
    func headerProtectionNativeMatchesPureAndFallback() {
        let hp16 = quicTestFromHex("000102030405060708090a0b0c0d0e0f")
        let key32 = quicTestKey(32, 5)
        let iv = Array<Byte>(12, repeat: 3)
        let dcid = Array<Byte>(8, repeat: 9)
        let frames = Array<Byte>(32, repeat: 0x42)
        let keys = PacketKeys(key32, iv, hp16)
        let pn: Int64 = 0x01020304
        let pkt = SealShortPacket(dcid, pn, frames, keys, false)
        @Assert(pkt.size == 1 + 8 + 4 + 32 + 16)
        let sample = Array<Byte>(16, repeat: 0)
        for (i in 0..16) {
            sample[i] = pkt[13 + i]
        }
        let pureMask = HeaderProtectionMask(hp16, sample)
        @Assert(pkt[0] == (UInt8(0x43) ^ (pureMask[0] & 0x1f)))
        let pnBytes = [UInt8(1), UInt8(2), UInt8(3), UInt8(4)]
        for (i in 0..4) {
            @Assert(pkt[9 + i] == (pnBytes[i] ^ pureMask[1 + i]))
        }
        let (opened, oerr) = OpenShortPacket(pkt, 8, keys, -1)
        @Assert(oerr.isNone())
        @Assert(opened.packetNumber == pn)
        @Assert(quicTestToHex(opened.frames) == quicTestToHex(frames))

        let bad = pkt.clone()
        bad[bad.size - 1] = bad[bad.size - 1] ^ 1
        let (_, berr) = OpenShortPacket(bad, 8, keys, -1)
        @Assert(berr.isSome())

        let hp24 = quicTestKey(24, 77)
        let keys24 = PacketKeys(key32, iv, hp24)
        let pkt24 = SealShortPacket(dcid, pn, frames, keys24, false)
        let s24 = Array<Byte>(16, repeat: 0)
        for (i in 0..16) {
            s24[i] = pkt24[13 + i]
        }
        let mask24 = HeaderProtectionMask(hp24, s24)
        @Assert(pkt24[0] == (UInt8(0x43) ^ (mask24[0] & 0x1f)))
        let (_, o24) = OpenShortPacket(pkt24, 8, keys24, -1)
        @Assert(o24.isNone())

        let hp32 = quicTestKey(32, 88)
        let keys32 = PacketKeys(key32, iv, hp32)
        let pkt32 = SealShortPacket(dcid, pn, frames, keys32, false)
        let s32 = Array<Byte>(16, repeat: 0)
        for (i in 0..16) {
            s32[i] = pkt32[13 + i]
        }
        let mask32 = HeaderProtectionMask(hp32, s32)
        @Assert(pkt32[0] == (UInt8(0x43) ^ (mask32[0] & 0x1f)))
        let (_, o32) = OpenShortPacket(pkt32, 8, keys32, -1)
        @Assert(o32.isNone())
    }

    @TestCase
    func longPacketRoundTripAndTamperReject() {
        let key = quicTestKey(32, 21)
        let iv = quicTestKey(12, 33)
        let hp = quicTestFromHex("000102030405060708090a0b0c0d0e0f")
        let keys = PacketKeys(key, iv, hp)
        let dcid = quicTestFromHex("0102030405060708")
        let scid = quicTestFromHex("1112131415161718")
        let token = quicTestFromHex("aabbccdd")
        let frames = EncodeEmptyFrame(FramePing)
        let pkt = SealLongPacket(0xc0, UInt32(1), dcid, scid, token, 7, frames, keys)
        @Assert(pkt.size > 20)
        let (lp, err) = OpenLongPacket(pkt, keys, -1)
        @Assert(err.isNone())
        @Assert(lp.packetNumber == 7)
        @Assert(quicTestToHex(lp.dcid) == "0102030405060708")
        @Assert(quicTestToHex(lp.scid) == "1112131415161718")
        @Assert(quicTestToHex(lp.token) == "aabbccdd")
        @Assert(quicTestToHex(lp.frames) == quicTestToHex(frames))
        let bad = pkt.clone()
        bad[bad.size - 1] = bad[bad.size - 1] ^ 1
        let (_, ebad) = OpenLongPacket(bad, keys, -1)
        @Assert(ebad.isSome())
        let (_, eshort) = OpenLongPacket(Array<Byte>(4, repeat: 0), keys, -1)
        @Assert(eshort.isSome())
    }
}

class QuicTestServerHandler <: QuicServerHandler {
    public func OnConnection(_: QuicServerConn): Unit {
    }
}

@Test
class QuicVarintFrameAndCongestionTests {
    @TestCase
    func varintBoundariesAndTruncation() {
        let vals: Array<UInt64> = [0, 1, 0x3f, 0x40, 0x3fff, 0x4000, 0x3fffffff,
            0x40000000, 0x7fffffff, 0x3fffffffffffffff]
        for (v in vals) {
            let enc = EncodeVarint(v)
            @Assert(Int64(enc.size) == VarintLen(v))
            let got = ReadVarint(enc, 0)
            @Assert(got.isSome())
            let (rv, next) = got.getOrThrow()
            @Assert(rv == v && next == Int64(enc.size))
            let out = [Int64(0), Int64(0)]
            @Assert(ReadVarintInto(enc, 0, out))
            @Assert(out[0] == Int64(v) && out[1] == Int64(enc.size))
            if (enc.size > 1) {
                @Assert(ReadVarint(enc[0..(enc.size - 1)], 0).isNone())
                @Assert(!ReadVarintInto(enc[0..(enc.size - 1)], 0, out))
            }
        }
        @Assert(quicTestToHex(EncodeVarint(0x3f)) == "3f")
        @Assert(quicTestToHex(EncodeVarint(0x40)) == "4040")
        @Assert(quicTestToHex(EncodeVarint(0x3fff)) == "7fff")
        @Assert(quicTestToHex(EncodeVarint(0x4000)) == "80004000")
        @Assert(ReadVarint(Array<Byte>(0, repeat: 0), 0).isNone())
    }

    @TestCase
    func framesEncodeDecodeAndMalformedReject() {
        let payload = quicTestFromHex("0102030405")
        let sf = EncodeStreamFrame(4, 16, payload, true, true)
        let (fs, ferr) = DecodeFrames(sf)
        @Assert(ferr.isNone() && fs.size == 1)
        let f = fs[0]
        @Assert(f.kind >= FrameStream && f.kind <= 0x0f && f.streamId == 4 && f.offset == 16 && f.fin)
        @Assert(quicTestToHex(f.data) == "0102030405")

        let sfNoLen = EncodeStreamFrame(8, 0, payload, false, false)
        let (fs2, errNoLen) = DecodeFrames(sfNoLen)
        @Assert(errNoLen.isNone() && fs2.size == 1 && !fs2[0].fin && fs2[0].streamId == 8)
        @Assert(quicTestToHex(fs2[0].data) == "0102030405")

        let ranges = ArrayList<AckRange>()
        ranges.add(AckRange(10, 20))
        ranges.add(AckRange(0, 5))
        let ack = EncodeAckFrame(ranges, 7, false)
        let (afs, aerr) = DecodeFrames(ack)
        @Assert(aerr.isNone() && afs.size == 1)
        @Assert(afs[0].kind == FrameAck && afs[0].ackDelay == 7)
        @Assert(afs[0].ackRanges.size == 2)
        @Assert(afs[0].ackRanges[0].start == 10 && afs[0].ackRanges[0].end == 20)
        @Assert(afs[0].ackRanges[1].start == 0 && afs[0].ackRanges[1].end == 5)

        let cf = EncodeCryptoFrame(3, payload)
        let (cfs, cerr) = DecodeFrames(cf)
        @Assert(cerr.isNone() && cfs.size == 1 && cfs[0].offset == 3)
        @Assert(quicTestToHex(cfs[0].data) == "0102030405")

        let dg1 = EncodeDatagramFrame(payload, true)
        let (d1, errDg1) = DecodeFrames(dg1)
        @Assert(errDg1.isNone() && d1.size == 1 && d1[0].kind == FrameDatagramLen)
        @Assert(quicTestToHex(d1[0].data) == "0102030405")
        let dg2 = EncodeDatagramFrame(payload, false)
        let (d2, errDg2) = DecodeFrames(dg2)
        @Assert(errDg2.isNone() && d2.size == 1 && d2[0].kind == FrameDatagram)
        @Assert(quicTestToHex(d2[0].data) == "0102030405")

        let cc = EncodeConnectionClose(UInt64(0x10), UInt64(0x08), "bye", false)
        let (c1, errClose1) = DecodeFrames(cc)
        @Assert(errClose1.isNone() && c1.size == 1 && c1[0].errorCode == 0x10 &&
            c1[0].frameType == 0x08 && c1[0].reason == "bye")
        let cca = EncodeConnectionClose(UInt64(0x100), UInt64(0), "app", true)
        let (c2, errClose2) = DecodeFrames(cca)
        @Assert(errClose2.isNone() && c2.size == 1 && c2[0].kind == FrameConnectionCloseApp &&
            c2[0].reason == "app")

        let msd = EncodeMaxStreamDataFrame(12, UInt64(4096))
        let (ms, errMsd) = DecodeFrames(msd)
        @Assert(errMsd.isNone() && ms.size == 1 && ms[0].streamId == 12 && ms[0].maxValue == 4096)
        let md = EncodeVarintFrame(FrameMaxData, UInt64(9999))
        let (mds, errMd) = DecodeFrames(md)
        @Assert(errMd.isNone() && mds.size == 1 && mds[0].maxValue == 9999)
        let ping = EncodeEmptyFrame(FramePing)
        let (ps, errPing) = DecodeFrames(ping)
        @Assert(errPing.isNone() && ps.size == 1 && ps[0].kind == FramePing)
        let pad = [UInt8(0), UInt8(0), UInt8(0)]
        let (pds, errPad) = DecodeFrames(pad)
        @Assert(errPad.isNone() && pds.size == 1 && pds[0].kind == FramePadding)

        let (_, badF08) = DecodeFrames(quicTestFromHex("08"))
        @Assert(badF08.isSome())
        let (_, badF02) = DecodeFrames(quicTestFromHex("02"))
        @Assert(badF02.isSome())
        let (_, badF06) = DecodeFrames(quicTestFromHex("06"))
        @Assert(badF06.isSome())
        let (_, badF31) = DecodeFrames(quicTestFromHex("31"))
        @Assert(badF31.isSome())
        let (_, badF0e) = DecodeFrames(quicTestFromHex("0e"))
        @Assert(badF0e.isSome())

        let pool = ArrayList<QuicFrame>()
        let out = ArrayList<QuicFrame>()
        @Assert(DecodeFramesPool(sf, pool, out).isNone())
        @Assert(out.size == 1)
        let firstObj = out[0]
        @Assert(DecodeFramesPool(ping, pool, out).isNone())
        @Assert(out.size == 1 && out[0].kind == FramePing)
        @Assert(out[0].data.size == 0 && out[0].streamId == 0)
        let _ = firstObj
    }

    @TestCase
    func rateAllowTokenBucketBoundaries() {
        let client = QuicClient(QuicClientOptions())
        @Assert(client.rateAllow(1_000_000))
        client.SetSendRateBps(800000)
        @Assert(client.rateAllow(16384))
        @Assert(!client.rateAllow(16384))
        @Assert(!client.rateAllow(1))
        @Assert(client.rateAllow(20000))
        @Assert(!client.rateAllow(1))
        client.SetSendRateBps(0)
        @Assert(client.rateAllow(1_000_000))
        client.SetSendRateBps(-1)
        @Assert(client.rateAllow(1_000_000))

        let opts = QuicServerOptions()
        let bind = IPSocketAddress(IPAddress.parse("127.0.0.1"), UInt16(0))
        let listener = QuicServerListener(bind, opts, QuicTestServerHandler())
        let remote = IPSocketAddress(IPAddress.parse("127.0.0.1"), UInt16(443))
        let cid = quicTestKey(8, 7)
        let srv = QuicServerConn(listener, opts, remote, cid.clone(), cid.clone(), cid.clone())
        @Assert(srv.rateAllow(1_000_000))
        srv.SetSendRateBps(800000)
        @Assert(srv.rateAllow(16384))
        @Assert(!srv.rateAllow(16384))
        @Assert(!srv.rateAllow(1))
        @Assert(srv.rateAllow(20000))
        @Assert(!srv.rateAllow(1))
        srv.SetSendRateBps(0)
        @Assert(srv.rateAllow(1_000_000))
    }

    @TestCase
    func congestionAndRateSettersBoundary() {
        let c = Congestion()
        c.ConfigureBrutal(0)
        @Assert(!c.brutal && c.pacingRateBps == 0)
        c.ConfigureBrutal(1000000)
        @Assert(c.brutal && c.pacingRateBps == 1000000)
        @Assert(c.cwnd >= 32 * 1200 && c.ssthresh == c.cwnd)
        @Assert(c.CanSend(0, 1200) && !c.CanSend(c.cwnd, 1))
        c.DisableBrutal()
        @Assert(!c.brutal && c.pacingRateBps == 0 && c.ssthresh == c.cwnd)

        let client = QuicClient(QuicClientOptions())
        client.SetSendRateBps(0)
        client.SetSendRateBps(-1)
        client.SetSendRateBps(65536)
        client.SetBrutalRate(0)
        client.SetBrutalRate(131072)
        @Assert(!client.IsClosed())
        client.Close()
        @Assert(client.IsClosed())
    }
}


@Test
class QuicOffheapUdpTests {
    @TestCase
    func posixUdpEpollRoundTripAndSlabZeroLive() {
        let tiny0 = TinySlabPool.Live()
        let small0 = SmallSlabPool.Live()
        let large0 = LargeSlabPool.Live()

        let (aOpt, aErr) = PosixUdp.Bind(IPSocketAddress(IPAddress.parse("127.0.0.1"), UInt16(0)))
        @Assert(aErr.isNone() && aOpt.isSome())
        let a = aOpt.getOrThrow()
        let (bOpt, bErr) = PosixUdp.Bind(IPSocketAddress(IPAddress.parse("127.0.0.1"), UInt16(0)))
        @Assert(bErr.isNone() && bOpt.isSome())
        let b = bOpt.getOrThrow()
        @Assert(a.Port() != 0 && b.Port() != 0)

        let target = IPSocketAddress(IPAddress.parse("127.0.0.1"), b.Port())
        let payload = quicTestFromHex("00112233445566778899aabbccddeeff")
        @Assert(a.SendTo(target, payload))
        let outBuf = payload.clone()
        let recvOpt = b.ReceiveFrom(outBuf, 2000)
        @Assert(recvOpt.isSome())
        let (from, n) = recvOpt.getOrThrow()
        @Assert(n == Int64(payload.size))
        @Assert(from.port == a.Port())
        @Assert(quicTestToHex(outBuf) == "00112233445566778899aabbccddeeff")

        let noneRecv = b.Receive(Array<Byte>(64, repeat: 0), 0)
        @Assert(noneRecv.isNone())

        a.Close()
        a.Close()
        b.Close()
        a.Close()

        @Assert(TinySlabPool.Live() == tiny0)
        @Assert(SmallSlabPool.Live() == small0)
        @Assert(LargeSlabPool.Live() == large0)
    }

    @TestCase
    func slabBorrowReleaseTryFinallyZeroLeak() {
        let tiny0 = TinySlabPool.Live()
        let small0 = SmallSlabPool.Live()
        let large0 = LargeSlabPool.Live()
        for (i in 0..64) {
            let t = TinySlabPool.Borrow()
            try {
                let s = SmallSlabPool.Borrow()
                try {
                    let l = LargeSlabPool.Borrow()
                    try {
                        unsafe { t.ptr.write(UInt8(i & 0xff)) }
                        unsafe { s.ptr.write(UInt8((i + 1) & 0xff)) }
                        unsafe { l.ptr.write(UInt8((i + 2) & 0xff)) }
                    } finally {
                        LargeSlabPool.Release(l)
                    }
                } finally {
                    SmallSlabPool.Release(s)
                }
            } finally {
                TinySlabPool.Release(t)
            }
        }
        @Assert(TinySlabPool.Live() == tiny0)
        @Assert(SmallSlabPool.Live() == small0)
        @Assert(LargeSlabPool.Live() == large0)
    }
}

@Test
class NativeUdpEpollTests {
    private func loopbackAddr(): netip.Addr {
        return netip.ParseAddr("127.0.0.1").getOrThrow()
    }

    @TestCase
    func nativeUdpPacketDeadlineConnectAndSlabZeroLive() {
        let tiny0 = TinySlabPool.Live()
        let small0 = SmallSlabPool.Live()
        let large0 = LargeSlabPool.Live()
        let ip = loopbackAddr()
        let (aOpt, aErr) = NativeUdp.Bind(ip, UInt16(0), false, 0)
        @Assert(aErr.isNone() && aOpt.isSome())
        let a = aOpt.getOrThrow()
        let (bOpt, bErr) = NativeUdp.Bind(ip, UInt16(0), true, 0)
        @Assert(bErr.isNone() && bOpt.isSome())
        let b = bOpt.getOrThrow()
        let bLocal = match (b.LocalAddr()) {
            case ua: UDPAddr => ua
            case _ => throw Exception("unexpected addr type")
        }
        @Assert(bLocal.Port != 0)

        let payload = quicTestFromHex("00112233445566778899aabbccddeeff")
        let (wn, werr) = a.WriteTo(payload, 0, Int64(payload.size), bLocal)
        @Assert(werr.isNone() && wn == Int64(payload.size))
        let buf = Array<Byte>(64, repeat: 0)
        let (rn, from, rerr) = b.ReadFrom(buf, 0, 64)
        @Assert(rerr.isNone() && rn == Int64(payload.size))
        @Assert(quicTestToHex(buf[0..rn]) == "00112233445566778899aabbccddeeff")
        let aLocal = match (a.LocalAddr()) {
            case x: UDPAddr => x
            case _ => throw Exception("unexpected addr type")
        }
        match (from) {
            case ua: UDPAddr => @Assert(ua.Port == aLocal.Port)
            case _ => @Assert(false)
        }

        b.SetReadDeadline(DateTime.now().toUnixTimeStamp().toMilliseconds() + 50)
        let (tn, _, terr) = b.ReadFrom(buf, 0, 64)
        @Assert(tn == 0 && terr.isSome())
        b.SetReadDeadline(0)

        let cerr = a.Connect(bLocal.IP, bLocal.Port)
        @Assert(cerr.isNone())
        let (cw, cwerr) = a.Write(payload, 0, Int64(payload.size))
        @Assert(cwerr.isNone() && cw == Int64(payload.size))
        let (crn, _, crerr) = b.ReadFrom(buf, 0, 64)
        @Assert(crerr.isNone() && crn == Int64(payload.size))

        a.Close()
        b.Close()
        a.Close()
        @Assert(TinySlabPool.Live() == tiny0)
        @Assert(SmallSlabPool.Live() == small0)
        @Assert(LargeSlabPool.Live() == large0)
    }
}

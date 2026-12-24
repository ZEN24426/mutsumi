package mutsumi_base.common.crypto

import std.collection.ArrayList
import std.unittest.*
import std.unittest.testmacro.*

import mutsumi_base.common.pool.LargeSlabSize

func testHexVal(c: Byte): Int64 {
    let v = Int64(c)
    if (v >= 48 && v <= 57) {
        return v - 48
    }
    if (v >= 97 && v <= 102) {
        return v - 87
    }
    if (v >= 65 && v <= 70) {
        return v - 55
    }
    return -1
}

func testFromHex(s: String): Array<Byte> {
    let chars = s.toArray()
    let out = Array<Byte>(chars.size / 2, repeat: 0)
    var i: Int64 = 0
    while (i < chars.size) {
        let hi = testHexVal(chars[i])
        let lo = testHexVal(chars[i + 1])
        out[i / 2] = UInt8((hi << 4) | lo)
        i += 2
    }
    return out
}

func testToHex(b: Array<Byte>): String {
    let digits = "0123456789abcdef".toArray()
    let out = Array<Byte>(b.size * 2, repeat: 0)
    for (i in 0..b.size) {
        let v = Int64(b[i])
        out[2 * i] = digits[(v >> 4) & 0x0f]
        out[2 * i + 1] = digits[v & 0x0f]
    }
    return String.fromUtf8(out)
}

func testAllZero(b: Array<Byte>): Bool {
    for (x in b) {
        if (x != 0) {
            return false
        }
    }
    return true
}

@Test
class CryptoRandAndEvpTests {
    @TestCase
    func cryptoRandBoundaries() {
        @Assert(cryptoRand(0).size == 0)
        var threw = false
        try {
            let _ = cryptoRand(-1)
        } catch (_) {
            threw = true
        }
        @Assert(threw)
        let b = cryptoRand(64)
        @Assert(b.size == 64)
        @Assert(!testAllZero(b))
    }

    @TestCase
    func cryptoRand16ThreadsUniqueNonEmpty() {
        let futs = ArrayList<Future<ArrayList<String>>>()
        for (_ in 0..16) {
            futs.add(spawn {
                let out = ArrayList<String>()
                for (_ in 0..128) {
                    let b = cryptoRand(32)
                    out.add(testToHex(b))
                }
                out
            })
        }
        let seen = ArrayList<String>()
        for (f in futs) {
            for (h in f.get()) {
                @Assert(h.size == 64)
                @Assert(h != "0000000000000000000000000000000000000000000000000000000000000000")
                seen.add(h)
            }
        }
        @Assert(seen.size == 2048)
        for (i in 0..seen.size) {
            for (j in (i + 1)..seen.size) {
                @Assert(seen[i] != seen[j])
            }
        }
    }

    @TestCase
    func evpAeadFamiliesRoundTripAndBadTag() {
        let keyLens = [16, 24, 32]
        for (kl in keyLens) {
            let key = Array<Byte>(kl, repeat: 0)
            for (i in 0..kl) {
                key[i] = UInt8(i + 1)
            }
            let engOpt = EvpAead.tryNew(EvpAeadFamily.AesGcm, key)
            @Assert(engOpt.isSome())
            let eng = engOpt.getOrThrow()
            @Assert(eng.NonceSize() == 12)
            @Assert(eng.Overhead() == 16)
            let nonce = testFromHex("000102030405060708090a0b")
            let pt = testFromHex("00112233445566778899aabbccddeeff01020304")
            let aad = testFromHex("aabbccddeeff")
            let ct = Array<Byte>(pt.size + 16, repeat: 0)
            let wn = eng.SealInto(nonce, pt, 0, pt.size, aad, 0, aad.size, ct, 0)
            @Assert(wn == pt.size + 16)
            let out = Array<Byte>(pt.size, repeat: 0)
            let rn = eng.OpenInto(nonce, ct, 0, ct.size, aad, 0, aad.size, out, 0)
            @Assert(rn.isSome())
            @Assert(rn.getOrThrow() == pt.size)
            @Assert(testToHex(out) == testToHex(pt))
            ct[ct.size - 1] = ct[ct.size - 1] ^ 1
            let bad = eng.OpenInto(nonce, ct, 0, ct.size, aad, 0, aad.size, out, 0)
            @Assert(bad.isNone())
        }
        let ckey = Array<Byte>(32, repeat: 7)
        let copt = EvpAead.tryNew(EvpAeadFamily.ChaChaPoly, ckey)
        @Assert(copt.isSome())
        let ceng = copt.getOrThrow()
        let nonce = testFromHex("101112131415161718191a1b")
        let pt = testFromHex("deadbeefcafebabe0011223344556677")
        let ct = Array<Byte>(pt.size + 16, repeat: 0)
        @Assert(ceng.SealInto(nonce, pt, 0, pt.size, Array<Byte>(0, repeat: 0), 0, 0, ct, 0) == pt.size + 16)
        let out = Array<Byte>(pt.size, repeat: 0)
        let open = ceng.OpenInto(nonce, ct, 0, ct.size, Array<Byte>(0, repeat: 0), 0, 0, out, 0)
        @Assert(open.isSome() && open.getOrThrow() == pt.size)
        @Assert(testToHex(out) == testToHex(pt))
        ct[0] = ct[0] ^ 1
        @Assert(ceng.OpenInto(nonce, ct, 0, ct.size, Array<Byte>(0, repeat: 0), 0, 0, out, 0).isNone())
    }

    @TestCase
    func evpAeadRejectsInvalidKeysAndNonce() {
        let bad = [0, 1, 15, 17, 23, 25, 31, 33, 64]
        for (n in bad) {
            @Assert(EvpAead.tryNew(EvpAeadFamily.AesGcm, Array<Byte>(n, repeat: 0)).isNone())
            @Assert(EvpAead.tryNew(EvpAeadFamily.ChaChaPoly, Array<Byte>(n, repeat: 0)).isNone())
        }
        let eng = EvpAead.tryNew(EvpAeadFamily.AesGcm, Array<Byte>(16, repeat: 0)).getOrThrow()
        let shortNonce = Array<Byte>(11, repeat: 0)
        let pt = Array<Byte>(4, repeat: 0)
        let ct = Array<Byte>(20, repeat: 0)
        var threw = false
        try {
            let _ = eng.SealInto(shortNonce, pt, 0, pt.size, Array<Byte>(0, repeat: 0), 0, 0, ct, 0)
        } catch (_) {
            threw = true
        }
        @Assert(threw)
        @Assert(eng.OpenInto(Array<Byte>(12, repeat: 0), Array<Byte>(15, repeat: 0), 0, 15,
            Array<Byte>(0, repeat: 0), 0, 0, Array<Byte>(0, repeat: 0), 0).isNone())
    }

    @TestCase
    func xchachaAndChachaRoundTripAndBadTag() {
        let key = testFromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        let nonce24 = testFromHex("000102030405060708090a0b0c0d0e0f1011121314151617")
        let pt = testFromHex("00112233445566778899aabbccddeeff")
        let aad = testFromHex("01020304")
        let x = XChaCha20Poly1305(key)
        @Assert(x.NonceSize() == 24 && x.Overhead() == 16)
        let ct = x.Seal(nonce24, pt, aad)
        @Assert(ct.size == pt.size + 16)
        let (opened, oerr) = x.Open(nonce24, ct, aad)
        @Assert(oerr.isNone() && testToHex(opened) == testToHex(pt))
        let badCt = ct.clone()
        badCt[badCt.size - 1] = badCt[badCt.size - 1] ^ 1
        let (_, berr) = x.Open(nonce24, badCt, aad)
        @Assert(berr.isSome())

        let nonce12 = testFromHex("000102030405060708090a0b")
        let c = ChaCha20Poly1305(key)
        let cct = c.Seal(nonce12, pt, aad)
        let (copened, cerr) = c.Open(nonce12, cct, aad)
        @Assert(cerr.isNone() && testToHex(copened) == testToHex(pt))
        let cbad = cct.clone()
        cbad[0] = cbad[0] ^ 1
        let (_, cberr) = c.Open(nonce12, cbad, aad)
        @Assert(cberr.isSome())

        var threwKey = false
        try {
            let _ = XChaCha20Poly1305(Array<Byte>(16, repeat: 0))
        } catch (_) {
            threwKey = true
        }
        @Assert(threwKey)
        var threwNonce = false
        try {
            let _ = x.Seal(Array<Byte>(12, repeat: 0), pt, aad)
        } catch (_) {
            threwNonce = true
        }
        @Assert(threwNonce)
    }

    @TestCase
    func evpGcmInternalValidatesKeyNonceAndRanges() {
        let key = Array<Byte>(16, repeat: 7)
        let key32 = Array<Byte>(32, repeat: 9)
        let nonce = Array<Byte>(12, repeat: 1)
        let empty = Array<Byte>(0, repeat: 0)
        let pt = testFromHex("001122334455")

        let badKeys = [0, 1, 15, 17, 23, 24, 33, 64]
        for (n in badKeys) {
            var threw = false
            try {
                let _ = evpGCMSeal(Array<Byte>(n, repeat: 0), nonce, pt, empty)
            } catch (_) {
                threw = true
            }
            @Assert(threw)
        }
        for (n in [0, 1, 11, 13, 16]) {
            var threw = false
            try {
                let _ = evpGCMSeal(key, Array<Byte>(n, repeat: 0), pt, empty)
            } catch (_) {
                threw = true
            }
            @Assert(threw)
        }

        let ct = evpGCMSeal(key, nonce, pt, empty)
        @Assert(ct.size == pt.size + 16)
        let (plain, oerr) = evpGCMOpen(key, nonce, ct, empty)
        @Assert(oerr.isNone() && testToHex(plain) == testToHex(pt))
        let (_, errKey) = evpGCMOpen(Array<Byte>(15, repeat: 0), nonce, ct, empty)
        @Assert(errKey.isSome())
        let (_, errNonce) = evpGCMOpen(key, Array<Byte>(11, repeat: 0), ct, empty)
        @Assert(errNonce.isSome())

        // SealInto：输入/输出范围越界与超大 payload 均在触碰 EVP 前拒绝。
        let out = Array<Byte>(pt.size + 16, repeat: 0)
        let badRanges: Array<(Int64, Int64, Int64)> = [(-1, 1, 0), (0, -1, 0),
            (pt.size + 1, 0, 0), (pt.size, 1, 0), (0, pt.size, -1),
            (0, pt.size, out.size), (0, pt.size, out.size - 1)]
        for ((ptOff, ptLen, outOff) in badRanges) {
            var threw = false
            try {
                evpGCMSealInto(key, nonce, pt, ptOff, ptLen, empty, out, outOff)
            } catch (_) {
                threw = true
            }
            @Assert(threw)
        }
        let huge = Array<Byte>(LargeSlabSize, repeat: 0)
        let hugeOut = Array<Byte>(LargeSlabSize + 16, repeat: 0)
        var threwHuge = false
        try {
            evpGCMSealInto(key, nonce, huge, 0, huge.size, empty, hugeOut, 0)
        } catch (_) {
            threwHuge = true
        }
        @Assert(threwHuge)
        var threwAad = false
        try {
            let _ = evpGCMSeal(key, nonce, pt, Array<Byte>(LargeSlabSize + 1, repeat: 0))
        } catch (_) {
            threwAad = true
        }
        @Assert(threwAad)

        // 合法 SealInto 往返。
        let out2 = Array<Byte>(pt.size + 16, repeat: 0)
        evpGCMSealInto(key32, nonce, pt, 0, pt.size, empty, out2, 0)
        let (plain2, oerr2) = evpGCMOpen(key32, nonce, out2, empty)
        @Assert(oerr2.isNone() && testToHex(plain2) == testToHex(pt))
    }

    @TestCase
    func evpCtxPoolConcurrentRoundTrip() {
        let futs = ArrayList<Future<Bool>>()
        for (t in 0..16) {
            futs.add(spawn {
                let key = Array<Byte>(32, repeat: 0)
                for (i in 0..32) {
                    key[i] = UInt8((t * 13 + i) & 0xff)
                }
                let eng = EvpAead.tryNew(EvpAeadFamily.AesGcm, key).getOrThrow()
                let otherEng = EvpAead.tryNew(EvpAeadFamily.AesGcm,
                    Array<Byte>(32, repeat: UInt8(t + 1))).getOrThrow()
                var ok = true
                for (i in 0..96) {
                    let nonce = Array<Byte>(12, repeat: 0)
                    nonce[0] = UInt8(t)
                    nonce[1] = UInt8(i & 0xff)
                    nonce[2] = UInt8((i >> 8) & 0xff)
                    let pt = Array<Byte>(200, repeat: 0)
                    for (j in 0..46) {
                        pt[j] = UInt8((t + i + j) & 0xff)
                    }
                    let ct = Array<Byte>(pt.size + 16, repeat: 0)
                    let sn = eng.SealInto(nonce, pt, 0, pt.size,
                        Array<Byte>(0, repeat: 0), 0, 0, ct, 0)
                    if (sn != pt.size + 16) {
                        ok = false
                        break
                    }
                    let out = Array<Byte>(pt.size, repeat: 0)
                    let rn = eng.OpenInto(nonce, ct, 0, ct.size,
                        Array<Byte>(0, repeat: 0), 0, 0, out, 0)
                    if (rn.isNone() || rn.getOrThrow() != pt.size || testToHex(out) != testToHex(pt)) {
                        ok = false
                        break
                    }
                    if (otherEng.OpenInto(nonce, ct, 0, ct.size,
                        Array<Byte>(0, repeat: 0), 0, 0, out, 0).isSome()) {
                        ok = false
                        break
                    }
                }
                ok
            })
        }
        for (f in futs) {
            @Assert(f.get())
        }
    }
}

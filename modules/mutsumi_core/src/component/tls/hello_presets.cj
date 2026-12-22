package mutsumi_core.component.tls

// uTLS 客户端 Hello 指纹表（批 150-C）。
//
// **本文件由 /home/zen/cjtmp/reality150/gen_cj.py 自动生成，请勿手工编辑。**
// 数据来源：metacubex/utls v1.9.0-alpha.1（mihomo 实际 vendored 的版本）经
// chdump/chpsk 两个 Go 工具导出的 golden ClientHello（ch_golden.txt / ch_psk.txt）。
// 生成纪律见 tracking/HANDOVER.md 三十六：指纹常量一律机器提取，不手抄；
// 随机量（random / session_id / key_share 公钥 / GREASE / ECH 填充 / PSK binder）
// 属于运行期数据，不进表，见 HelloInput。
//
// 表内容 = 每个 ClientHelloID 的静态骨架：legacy_version、cipher_suites 顺序、
// compression、扩展清单与顺序、每个扩展的固定字节、GREASE 槽位、padding 槽位、
// 假 ECH 的 kdf/aead 头。shuffles=true 的 Chrome 系预设在上游构造 spec 时会用
// crypto/rand 打乱可扩展位置（见 hello_spec.cj 的 shuffleChromeExts）。

import std.collection.ArrayList

import mutsumi_base.common.utils.HexDecode

public func extRaw(t: Int64, hexStr: String): ChExtSpec {
    ChExtSpec(t, KIND_RAW, HexDecode(hexStr),
              Array<Int64>(0, repeat: 0), Array<Int64>(0, repeat: 0))
}

public func extSni(t: Int64): ChExtSpec {
    ChExtSpec(t, KIND_SNI, Array<Byte>(0, repeat: 0),
              Array<Int64>(0, repeat: 0), Array<Int64>(0, repeat: 0))
}

public func extCurves(t: Int64, ids: Array<Int64>): ChExtSpec {
    ChExtSpec(t, KIND_CURVES, Array<Byte>(0, repeat: 0),
              ids, Array<Int64>(0, repeat: 0))
}

public func extVersions(t: Int64, ids: Array<Int64>): ChExtSpec {
    ChExtSpec(t, KIND_VERSIONS, Array<Byte>(0, repeat: 0),
              ids, Array<Int64>(0, repeat: 0))
}

public func extKeyShare(t: Int64, groups: Array<Int64>, lens: Array<Int64>): ChExtSpec {
    ChExtSpec(t, KIND_KEYSHARE, Array<Byte>(0, repeat: 0), groups, lens)
}

public func extPadding(t: Int64): ChExtSpec {
    ChExtSpec(t, KIND_PADDING, Array<Byte>(0, repeat: 0),
              Array<Int64>(0, repeat: 0), Array<Int64>(0, repeat: 0))
}

public func extEch(t: Int64, kdf: Int64, aead: Int64): ChExtSpec {
    ChExtSpec(t, KIND_ECH,
              [UInt8((kdf >> 8) & 0xff), UInt8(kdf & 0xff),
               UInt8((aead >> 8) & 0xff), UInt8(aead & 0xff)],
              Array<Int64>(0, repeat: 0), Array<Int64>(0, repeat: 0))
}

public func extPsk(t: Int64): ChExtSpec {
    ChExtSpec(t, KIND_PSK, Array<Byte>(0, repeat: 0),
              Array<Int64>(0, repeat: 0), Array<Int64>(0, repeat: 0))
}



func preset360(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extSni(0x0000))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [0x0017, 0x0018, 0x0019]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x3374, ""))
    exts.add(extRaw(0x0010, "002006737064792f3206737064792f3308737064792f332e3108687474702f312e31"))
    exts.add(extRaw(0x754f, ""))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "001004010501020104030503020304020202"))
    return HelloPreset(
        "360",
        0x0303,
        [0xc00a, 0xc014, 0x0039, 0x006b, 0x0035, 0x003d, 0xc007, 0xc009, 0xc023, 0xc011, 0xc013, 0xc027, 0x0033, 0x0067, 0x0032, 0x0005, 0x0004, 0x002f, 0x003c, 0x000a],
        [0x00],
        exts.toArray(),
        false)
}


func presetAndroid(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "0012040308040401050308050501080606010201"))
    return HelloPreset(
        "android",
        0x0303,
        [0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        false)
}


func presetChrome(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extRaw(0x0017, ""))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x11ec, 0x001d], [1, 1216, 32]))
    exts.add(extRaw(0x0012, ""))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extEch(0xfe0d, 1, 1))
    exts.add(extSni(0x0000))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x11ec, 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x44cd, "0003026832"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    return HelloPreset(
        "chrome",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        true)
}


func presetChrome112_psk_shuffle(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x0017, ""))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0012, ""))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x4469, "0003026832"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPsk(0x0029))
    return HelloPreset(
        "chrome112_psk_shuffle",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        true)
}


func presetChrome120(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extEch(0xfe0d, 1, 1))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x4469, "0003026832"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    return HelloPreset(
        "chrome120",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        true)
}


func presetChrome_padding_psk_shuffle(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extRaw(0x0012, ""))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x4469, "0003026832"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0017, ""))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPadding(0x0015))
    exts.add(extPsk(0x0029))
    return HelloPreset(
        "chrome_padding_psk_shuffle",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        true)
}


func presetChrome_pq(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x6399, 0x001d], [1, 1216, 32]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0x0023, ""))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extRaw(0x0012, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x6399, 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x4469, "0003026832"))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    return HelloPreset(
        "chrome_pq",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        true)
}


func presetChrome_pq_psk(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x4469, "0003026832"))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x6399, 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x6399, 0x001d], [1, 1216, 32]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extRaw(0x0017, ""))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPsk(0x0029))
    return HelloPreset(
        "chrome_pq_psk",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        true)
}


func presetChrome_psk(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extRaw(0x4469, "0003026832"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPsk(0x0029))
    return HelloPreset(
        "chrome_psk",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        false)
}


func presetChrome_psk_shuffle(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0x4469, "0003026832"))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0012, ""))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPadding(0x0015))
    return HelloPreset(
        "chrome_psk_shuffle",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        true)
}


func presetEdge(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303, 0x0302, 0x0301]))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPadding(0x0015))
    return HelloPreset(
        "edge",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        false)
}


func presetFirefox(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x0022, "00080403050306030203"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extKeyShare(0x0033, [0x11ec, 0x001d, 0x0017], [1216, 32, 65]))
    exts.add(extVersions(0x002b, [0x0304, 0x0303]))
    exts.add(extRaw(0x000d, "001604030503060308040805080604010501060102030201"))
    exts.add(extRaw(0x001c, "4001"))
    exts.add(extRaw(0x001b, "06000100020003"))
    exts.add(extEch(0xfe0d, 1, 1))
    return HelloPreset(
        "firefox",
        0x0303,
        [0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        false)
}


func presetFirefox120(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x0022, "00080403050306030203"))
    exts.add(extKeyShare(0x0033, [0x001d, 0x0017], [32, 65]))
    exts.add(extVersions(0x002b, [0x0304, 0x0303]))
    exts.add(extRaw(0x000d, "001604030503060308040805080604010501060102030201"))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extRaw(0x001c, "4001"))
    exts.add(extEch(0xfe0d, 1, 3))
    return HelloPreset(
        "firefox120",
        0x0303,
        [0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        false)
}


func presetIos(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018, 0x0019]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "001604030804040105030203080508050501080606010201"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303, 0x0302, 0x0301]))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPadding(0x0015))
    return HelloPreset(
        "ios",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a],
        [0x00],
        exts.toArray(),
        false)
}


func presetQq(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0023, ""))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "001004030804040105030805050108060601"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303, 0x0302, 0x0301]))
    exts.add(extRaw(0x001b, "020002"))
    exts.add(extRaw(0x4469, "0003026832"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPadding(0x0015))
    return HelloPreset(
        "qq",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
        [0x00],
        exts.toArray(),
        false)
}


func presetRandomized(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(0x0023, ""))
    exts.add(extVersions(0x002b, [0x0304, 0x0303]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extCurves(0x000a, [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extSni(0x0000))
    exts.add(extKeyShare(0x0033, [0x11ec, 0x001d, 0x0017], [1216, 32, 65]))
    exts.add(extRaw(0x0012, ""))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0x000d, "001602030201060106030806080404010503050104030805"))
    return HelloPreset(
        "randomized",
        0x0303,
        [0x1301, 0x1303, 0x1302, 0xc023, 0xc030, 0xc02f, 0xcca8, 0x009d, 0xcca9, 0xc02c, 0xc02b, 0x003c, 0xc00a, 0x0035, 0xc012, 0x002f, 0xc014],
        [0x00],
        exts.toArray(),
        false)
}


func presetSafari(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x11ec, 0x001d, 0x0017, 0x0018, 0x0019]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "00140403080404010503080508050501080606010201"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x11ec, 0x001d], [1, 1216, 32]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303]))
    exts.add(extRaw(0x001b, "020001"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    return HelloPreset(
        "safari",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a],
        [0x00],
        exts.toArray(),
        false)
}


func presetSafari16(): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    exts.add(extRaw(greaseSlot(GREASE_EXT1), ""))
    exts.add(extSni(0x0000))
    exts.add(extRaw(0x0017, ""))
    exts.add(extRaw(0xff01, "00"))
    exts.add(extCurves(0x000a, [greaseSlot(GREASE_GROUP), 0x001d, 0x0017, 0x0018, 0x0019]))
    exts.add(extRaw(0x000b, "0100"))
    exts.add(extRaw(0x0010, "000c02683208687474702f312e31"))
    exts.add(extRaw(0x0005, "0100000000"))
    exts.add(extRaw(0x000d, "001604030804040105030203080508050501080606010201"))
    exts.add(extRaw(0x0012, ""))
    exts.add(extKeyShare(0x0033, [greaseSlot(GREASE_GROUP), 0x001d], [1, 32]))
    exts.add(extRaw(0x002d, "0101"))
    exts.add(extVersions(0x002b, [greaseSlot(GREASE_VERSION), 0x0304, 0x0303, 0x0302, 0x0301]))
    exts.add(extRaw(0x001b, "020001"))
    exts.add(extRaw(greaseSlot(GREASE_EXT2), "00"))
    exts.add(extPadding(0x0015))
    return HelloPreset(
        "safari16",
        0x0303,
        [greaseSlot(GREASE_CIPHER), 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a],
        [0x00],
        exts.toArray(),
        false)
}


/// mihomo client-fingerprint 名称 -> 预设（对照 component/tls/utls.go fingerprints）。

public func helloPresetByName(name: String): Option<HelloPreset> {
    match (name) {
        case "360" => Some(preset360())
        case "android" => Some(presetAndroid())
        case "chrome" => Some(presetChrome())
        case "chrome112_psk_shuffle" => Some(presetChrome112_psk_shuffle())
        case "chrome120" => Some(presetChrome120())
        case "chrome_padding_psk_shuffle" => Some(presetChrome_padding_psk_shuffle())
        case "chrome_pq" => Some(presetChrome_pq())
        case "chrome_pq_psk" => Some(presetChrome_pq_psk())
        case "chrome_psk" => Some(presetChrome_psk())
        case "chrome_psk_shuffle" => Some(presetChrome_psk_shuffle())
        case "edge" => Some(presetEdge())
        case "firefox" => Some(presetFirefox())
        case "firefox120" => Some(presetFirefox120())
        case "ios" => Some(presetIos())
        case "qq" => Some(presetQq())
        case "randomized" => Some(presetRandomized())
        case "safari" => Some(presetSafari())
        case "safari16" => Some(presetSafari16())
        case _ => None
    }
}

/// 全部预设（顺序稳定，供测试遍历）。

public func allHelloPresets(): Array<HelloPreset> {
    [
        preset360(),
        presetAndroid(),
        presetChrome(),
        presetChrome112_psk_shuffle(),
        presetChrome120(),
        presetChrome_padding_psk_shuffle(),
        presetChrome_pq(),
        presetChrome_pq_psk(),
        presetChrome_psk(),
        presetChrome_psk_shuffle(),
        presetEdge(),
        presetFirefox(),
        presetFirefox120(),
        presetIos(),
        presetQq(),
        presetRandomized(),
        presetSafari(),
        presetSafari16(),
    ]
}

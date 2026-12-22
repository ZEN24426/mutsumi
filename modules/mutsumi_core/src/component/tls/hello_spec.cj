package mutsumi_core.component.tls

// ClientHello 指纹层（批 150-C，对照 metacubex/utls v1.9.0-alpha.1）。
//
// 对照上游：
//   - u_parrots.go：UTLSIdToSpec 的各 Hello* 预设（扩展清单与顺序）、ApplyPreset
//     里的 GREASE/随机量注入。
//   - u_tls_extensions.go：GetBoringGREASEValue、BoringPaddingStyle。
//   - u_ech.go：GREASEEncryptedClientHelloExtension（0xfe0d 假 ECH 布局）。
//   - u_pre_shared_key.go：readPskIntoBytes（占位 binder 布局）。
//   - component/tls/reality.go：BuildRemovedX25519MLKEM768HandshakeState。
//
// 分工：本文件只提供"模板 + 槽位"的写入/解析器；预设表本身是**数据**，由
// hello_presets.cj 从 Go golden 机器提取（gen_cj.py），不手抄。运行期随机量
// （random、session_id、key_share 公钥、GREASE、ECH 填充、PSK binder）全部由
// HelloInput 注入，因此 golden 可被逐字节复现、测试可断言。

import std.collection.ArrayList

import mutsumi_base.common.crypto.cryptoRand

// ---- GREASE 槽位 ----
//
// 模板里的负数 -(slot+1) 表示"此处取 input.grease[slot]"。槽位编号与上游
// u_tls_extensions.go 的 ssl_grease_* 枚举一致：一次连接内同一槽位的所有出现
// 都是同一个值（supported_groups[0] 与 key_share[0] 因此必然相同）。

public const GREASE_CIPHER: Int64 = 0
public const GREASE_GROUP: Int64 = 1
public const GREASE_EXT1: Int64 = 2
public const GREASE_EXT2: Int64 = 3
public const GREASE_VERSION: Int64 = 4
public const GREASE_LAST: Int64 = 5

public func greaseSlot(slot: Int64): Int64 {
    return -(slot + 1)
}

func isGreaseSlot(v: Int64): Bool {
    return v < 0
}

func resolveGrease(v: Int64, pool: Array<Int64>): Int64 {
    if (v < 0) {
        let i = -(v + 1)
        if (i < pool.size) {
            return pool[i]
        }
        return 0x0a0a
    }
    return v
}

/// 0x?a?a 形态判定（对照 uTLS isGREASEUint16：高低字节相等且低四位为 a）。
public func isGreaseValue(v: Int64): Bool {
    return ((v >> 8) & 0xff) == (v & 0xff) && (v & 0xf) == 0xa
}

/// 单个随机 GREASE 值（对照 GetBoringGREASEValue 的取值式）。
public func randomGreaseValue(): Int64 {
    let b = cryptoRand(1)
    let v = (Int64(b[0]) & 0xf0) | 0x0a
    return (v << 8) | v
}

/// 一次连接的 GREASE 槽位取值表（对照 ApplyPreset 生成 greaseSeed 的部分）。
public func randomGreasePool(): Array<Int64> {
    let seeds = cryptoRand(2 * GREASE_LAST)
    let pool = Array<Int64>(GREASE_LAST, repeat: 0x0a0a)
    for (i in 0..GREASE_LAST) {
        let seed = (Int64(seeds[2 * i]) << 8) | Int64(seeds[2 * i + 1])
        let v = (seed & 0xf0) | 0x0a
        pool[i] = (v << 8) | v
    }
    // 上游刻意避免两个 GREASE 扩展同值：greaseSeed[EXT2] ^= 0x1010
    if (pool[GREASE_EXT1] == pool[GREASE_EXT2]) {
        let t = pool[GREASE_EXT2] ^ 0x1010
        let v = (t & 0xf0) | 0x0a
        pool[GREASE_EXT2] = (v << 8) | v
    }
    return pool
}

// ---- 模板 ----

/// 扩展槽位种类；KIND_RAW 之外都需要运行期数据填充。用 Int64 常量而非枚举：
/// 仓颉的无载荷枚举不参与 == 比较，而这里的核心操作就是等值判定。
public const KIND_RAW: Int64 = 0      // 固定字节，原样写出（含 GREASE 空/单零体）
public const KIND_SNI: Int64 = 1      // server_name (0x0000)
public const KIND_CURVES: Int64 = 2   // supported_groups (0x000a)，a=组列表
public const KIND_VERSIONS: Int64 = 3 // supported_versions (0x002b)，a=版本列表
public const KIND_KEYSHARE: Int64 = 4 // key_share (0x0033)，a=组、b=对应数据长度
public const KIND_PADDING: Int64 = 5  // padding (0x0015)，长度按 BoringSSL 规则算
public const KIND_ECH: Int64 = 6      // 假 ECH (0xfe0d)，data 存 kdf/aead 头
public const KIND_PSK: Int64 = 7      // pre_shared_key (0x0029)，必须最后

public class ChExtSpec {
    public let extType: Int64
    public let kind: Int64
    public let data: Array<Byte>
    public let a: Array<Int64>
    public let b: Array<Int64>

    public init(t: Int64, k: Int64, d: Array<Byte>,
                la: Array<Int64>, lb: Array<Int64>) {
        extType = t
        kind = k
        data = d
        a = la
        b = lb
    }
}

public class HelloPreset {
    public let name: String
    public let legacyVersion: Int64
    // 记录层版本可以与消息体的 legacy_version 不同：uTLS 的 Chrome 系两处都是
    // 0x0303，而 Go 原生 crypto/tls 记录层写 0x0301、消息体写 0x0303（批 154-K）。
    // 缺省跟随 legacyVersion，只有原生预设显式给出。
    public let recordVersion: Int64
    public let suites: Array<Int64>
    public let comps: Array<Int64>
    public let exts: Array<ChExtSpec>
    // 上游 Chrome 系在构造 spec 时会用 crypto/rand 打乱可扩展位置
    public let shuffles: Bool

    public init(n: String, lv: Int64, cs: Array<Int64>, cp: Array<Int64>,
                es: Array<ChExtSpec>, sh: Bool, rv!: Int64 = -1) {
        name = n
        legacyVersion = lv
        recordVersion = if (rv < 0) { lv } else { rv }
        suites = cs
        comps = cp
        exts = es
        shuffles = sh
    }
}

/// 复制预设并改写 shuffling 开关（golden 对拍需要按模板原序构造）。
public func withShuffles(p: HelloPreset, v: Bool): HelloPreset {
    return HelloPreset(p.name, p.legacyVersion, p.suites, p.comps, p.exts, v,
                       rv: p.recordVersion)
}

/// 运行期输入：所有非确定字段在此注入。
public class HelloInput {
    public var serverName = ""
    public var random: Array<Byte> = Array<Byte>(32, repeat: 0)
    public var sessionId: Array<Byte> = Array<Byte>(32, repeat: 0)
    public var grease: Array<Int64> = Array<Int64>(0, repeat: 0)
    // keyGroups[i] 对应 keyShares[i]（真实曲线的公钥）
    public var keyGroups: Array<Int64> = Array<Int64>(0, repeat: 0)
    public var keyShares: Array<Option<Array<Byte>>> = Array<Option<Array<Byte>>>(0, repeat: None)
    public var echConfigId: Int64 = 0
    public var echEnc: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var echPayload: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var pskIdentities: Array<Array<Byte>> = Array<Array<Byte>>(0, repeat: [])
    public var pskAges: Array<Int64> = Array<Int64>(0, repeat: 0)
    public var pskBinderLens: Array<Int64> = Array<Int64>(0, repeat: 0)
    // 空 = 用预设自带值
    public var comps: Array<Int64> = Array<Int64>(0, repeat: 0)

    public init() {}

    public func keyData(group: Int64): Array<Byte> {
        for (i in 0..keyGroups.size) {
            if (keyGroups[i] == group) {
                match (keyShares[i]) {
                    case Some(v) => return v
                    case None => return Array<Byte>(0, repeat: 0)
                }
            }
        }
        return Array<Byte>(0, repeat: 0)
    }

    func compsBytes(def: Array<Int64>): Array<Byte> {
        let src = if (comps.size > 0) { comps } else { def }
        return Array<Byte>(src.size, { i => UInt8(src[i] & 0xff) })
    }
}

// ---- 字节写入 ----

class Buf {
    let v: ArrayList<Byte>

    init() {
        v = ArrayList<Byte>()
    }

    func u8(x: Int64): Unit {
        v.add(UInt8(x & 0xff))
    }

    func u16(x: Int64): Unit {
        u8((x >> 8) & 0xff)
        u8(x & 0xff)
    }

    func u24(x: Int64): Unit {
        u8((x >> 16) & 0xff)
        u8((x >> 8) & 0xff)
        u8(x & 0xff)
    }

    func u32(x: Int64): Unit {
        u16((x >> 16) & 0xffff)
        u16(x & 0xffff)
    }

    func raw(b: Array<Byte>): Unit {
        for (e in b) {
            v.add(e)
        }
    }

    func rawAll(b: ArrayList<Byte>): Unit {
        for (e in b) {
            v.add(e)
        }
    }

    /// 2 字节长度前缀 + 内容（TLS opaque16）
    func opaque16(b: Array<Byte>): Unit {
        u16(b.size)
        raw(b)
    }

    func len(): Int64 {
        v.size
    }

    func bytes(): Array<Byte> {
        v.toArray()
    }
}

func zeroBytes(n: Int64): Array<Byte> {
    return Array<Byte>(n, repeat: 0)
}

func zeroBuf(n: Int64): Buf {
    let b = Buf()
    b.raw(zeroBytes(n))
    return b
}

func takeBytes(b: Array<Byte>, n: Int64): Array<Byte> {
    let out = Array<Byte>(n, repeat: 0)
    for (i in 0..n) {
        if (i < b.size) {
            out[i] = b[i]
        }
    }
    return out
}

// ---- 各扩展写出 ----

func writeSni(body: Buf, name: String): Unit {
    let host = name.toArray()
    let list = Buf()
    list.u8(0) // name_type = host_name
    list.opaque16(host)
    body.u16(list.len())
    body.rawAll(list.v)
}

func writeCurves(body: Buf, ids: Array<Int64>, pool: Array<Int64>): Unit {
    let list = Buf()
    for (e in ids) {
        list.u16(resolveGrease(e, pool))
    }
    body.u16(list.len())
    body.rawAll(list.v)
}

func writeVersions(body: Buf, ids: Array<Int64>, pool: Array<Int64>): Unit {
    body.u8(ids.size * 2)
    for (e in ids) {
        body.u16(resolveGrease(e, pool))
    }
}

func writeKeyShare(body: Buf, groups: Array<Int64>, lens: Array<Int64>,
                   pool: Array<Int64>, input: HelloInput): Unit {
    let list = Buf()
    for (i in 0..groups.size) {
        let g = groups[i]
        let dl = lens[i]
        list.u16(resolveGrease(g, pool))
        list.u16(dl)
        if (isGreaseSlot(g)) {
            // 上游 GREASE key_share 项：group=GREASE、data 全零（长度取模板值）
            list.raw(zeroBytes(dl))
        } else {
            list.raw(takeBytes(input.keyData(g), dl))
        }
    }
    body.u16(list.len())
    body.rawAll(list.v)
}

// 假 ECH（GREASE ECH，0xfe0d）数据体，对照 u_ech.go：
//   00(outer) | kdf u16 | aead u16 | config_id u8 | enc opaque16 | payload opaque16
// 模板 data 只存 kdf/aead 头，其余三项运行期注入。
func writeGreaseEch(body: Buf, data: Array<Byte>, input: HelloInput): Unit {
    let kdf = (Int64(data[0]) << 8) | Int64(data[1])
    let aead = (Int64(data[2]) << 8) | Int64(data[3])
    body.u8(0) // OuterClientHello
    body.u16(kdf)
    body.u16(aead)
    body.u8(input.echConfigId & 0xff)
    body.opaque16(input.echEnc)
    body.opaque16(input.echPayload)
}

// 对照 u_pre_shared_key.go readPskIntoBytes：identities 表 + binders 表，
// binder 先占位（全零），握手前由 PatchBuiltHello 重写真实 binder。
func writePsk(body: Buf, input: HelloInput): Unit {
    let idList = Buf()
    for (i in 0..input.pskIdentities.size) {
        idList.opaque16(input.pskIdentities[i])
        idList.u32(if (i < input.pskAges.size) { input.pskAges[i] } else { 0 })
    }
    body.u16(idList.len())
    body.rawAll(idList.v)
    let binderTotal = Buf()
    for (i in 0..input.pskBinderLens.size) {
        binderTotal.u8(input.pskBinderLens[i])
        binderTotal.raw(zeroBytes(input.pskBinderLens[i]))
    }
    body.u16(binderTotal.len())
    body.rawAll(binderTotal.v)
}

/// BoringSSL 风格 padding 数据长度（对照 BoringPaddingStyle）。
/// unpadded = 尚未写入 padding 数据体时的 ClientHello 长度；返回 -1 表示不补。
/// 补齐后整条 ClientHello 恰为 0x200 字节。
public func boringPaddingLen(unpadded: Int64): Int64 {
    if (unpadded <= 0xff || unpadded >= 0x200) {
        return -1
    }
    var pad = 0x200 - unpadded
    if (pad >= 5) {
        pad = pad - 4
    } else {
        pad = 1
    }
    return pad
}

func extHeader(out: Buf, t: Int64, data: Buf): Unit {
    out.u16(t)
    out.u16(data.len())
    out.rawAll(data.v)
}

func writeExt(out: Buf, e: ChExtSpec, pool: Array<Int64>, input: HelloInput): Unit {
    let body = Buf()
    if (e.kind == KIND_SNI) {
        writeSni(body, input.serverName)
    } else if (e.kind == KIND_CURVES) {
        writeCurves(body, e.a, pool)
    } else if (e.kind == KIND_VERSIONS) {
        writeVersions(body, e.a, pool)
    } else if (e.kind == KIND_KEYSHARE) {
        writeKeyShare(body, e.a, e.b, pool, input)
    } else if (e.kind == KIND_ECH) {
        writeGreaseEch(body, e.data, input)
    } else if (e.kind == KIND_PSK) {
        writePsk(body, input)
    } else if (e.kind != KIND_PADDING) {
        body.raw(e.data)
    }
    extHeader(out, resolveGrease(e.extType, pool), body)
}

/// 构造 ClientHello 握手消息（0x01 + 3 字节长度 + 体），与 uTLS 的 hello.Raw 对齐。
public func buildHelloBody(p: HelloPreset, input: HelloInput): Array<Byte> {
    let exts = if (p.shuffles) { shuffleChromeExts(p.exts, input.grease) } else { p.exts }
    // 两遍构造：第一遍不含 padding，用其长度决定 padding（上游同法）。
    let first = Buf()
    writeHelloInto(first, p, input, exts, -1)
    var padLen: Int64 = -1
    for (e in exts) {
        if (e.kind == KIND_PADDING) {
            padLen = boringPaddingLen(first.len())
        }
    }
    if (padLen < 0) {
        return first.bytes()
    }
    let out = Buf()
    writeHelloInto(out, p, input, exts, padLen)
    return out.bytes()
}

func writeHelloInto(out: Buf, p: HelloPreset, input: HelloInput,
                    exts: Array<ChExtSpec>, padLen: Int64): Unit {
    // TLS 是长度前缀嵌套结构：先写扩展区，再回填各层长度域。
    let extsBuf = Buf()
    for (e in exts) {
        if (e.kind == KIND_PADDING) {
            if (padLen >= 0) {
                extHeader(extsBuf, 0x0015, zeroBuf(padLen))
            }
            continue
        }
        writeExt(extsBuf, e, input.grease, input)
    }

    let body = Buf()
    body.u16(p.legacyVersion)
    body.raw(takeBytes(input.random, 32))
    body.u8(input.sessionId.size)
    body.raw(input.sessionId)
    let suitesBuf = Buf()
    for (e in p.suites) {
        suitesBuf.u16(resolveGrease(e, input.grease))
    }
    body.u16(suitesBuf.len())
    body.rawAll(suitesBuf.v)
    let compBytes = input.compsBytes(p.comps)
    body.u8(compBytes.size)
    body.raw(compBytes)
    body.u16(extsBuf.len())
    body.rawAll(extsBuf.v)

    out.u8(1) // handshake_type = client_hello
    out.u24(body.len())
    out.rawAll(body.v)
}

/// 打乱扩展顺序（对照 ShuffleChromeTLSExtensions）：GREASE、padding、
/// pre_shared_key 三类位置固定，其余整体洗牌。上游用 crypto/rand 逐连接取
/// 随机数，所以扩展顺序本身就是"同一客户端每次不同"的指纹特性，本实现默认
/// 同样走系统随机源。只有调用方注入了 GREASE 槽位（pool 非空）时才由注入值
/// 导出确定的顺序——回归测试要"同一组注入值产出同一份 ClientHello"，
/// 而 transcript 直接吃这份字节。
public func shuffleChromeExts(exts: Array<ChExtSpec>, pool: Array<Int64>): Array<ChExtSpec> {
    let movable = ArrayList<Int64>()
    for (i in 0..exts.size) {
        let e = exts[i]
        if (e.kind == KIND_PADDING || e.kind == KIND_PSK) {
            continue
        }
        if (isGreaseSlot(e.extType)) {
            continue
        }
        movable.add(i)
    }
    if (movable.size < 2) {
        return exts
    }
    // 连接间顺序不同本身即指纹特性，故用系统随机源；注入 pool 则改为确定导出
    let idx = movable.toArray()
    let order = Array<Int64>(idx.size, { i => i })
    let r = if (pool.size > 0) {
        Array<Byte>(idx.size * 2, { i =>
            let q = pool[(i * 7 + 3) % pool.size]
            let mix = (q << 16) | (q >> 8) | (i * 4099)
            UInt8((mix >> ((i % 3) * 5)) & 0xff)
        })
    } else {
        cryptoRand(idx.size * 2)
    }
    var i = idx.size - 1
    while (i >= 1) {
        let j = ((Int64(r[2 * i]) << 8) | Int64(r[2 * i + 1])) % (i + 1)
        let t = order[i]
        order[i] = order[j]
        order[j] = t
        i = i - 1
    }
    let out = Array<ChExtSpec>(exts.size, repeat: exts[0])
    for (k in 0..exts.size) {
        out[k] = exts[k]
    }
    for (k in 0..idx.size) {
        out[idx[k]] = exts[idx[order[k]]]
    }
    return out
}

// ---- ML-KEM 组剥离 ----

// X25519MLKEM768 = 4588 = 0x11ec（本版本 uTLS 用于 Chrome_Auto/Firefox_Auto/
// Safari_Auto/Randomized）；0x6399 是旧草案码点 X25519Kyber768Draft00（chrome_pq
// 系），上游剥离**不**动它（golden 实测）。
public const GROUP_X25519MLKEM768: Int64 = 0x11ec
public const GROUP_X25519KYBER768_DRAFT00: Int64 = 0x6399

/// 去掉 supported_groups 与 key_share 中的 0x11ec，其余原样（对照 reality.go 的
/// BuildRemovedX25519MLKEM768HandshakeState）。padding 在下次构造时重算，故剥离
/// 后仍符合 BoringSSL 长度风格。
public func removeMlkemGroup(p: HelloPreset): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    for (e in p.exts) {
        if (e.kind == KIND_CURVES) {
            let cs = ArrayList<Int64>()
            for (g in e.a) {
                if (g != GROUP_X25519MLKEM768) {
                    cs.add(g)
                }
            }
            exts.add(ChExtSpec(e.extType, e.kind, e.data, cs.toArray(), e.b))
        } else if (e.kind == KIND_KEYSHARE) {
            let gs = ArrayList<Int64>()
            let ls = ArrayList<Int64>()
            for (i in 0..e.a.size) {
                if (e.a[i] != GROUP_X25519MLKEM768) {
                    gs.add(e.a[i])
                    ls.add(e.b[i])
                }
            }
            exts.add(ChExtSpec(e.extType, e.kind, e.data, gs.toArray(), ls.toArray()))
        } else {
            exts.add(e)
        }
    }
    return HelloPreset(p.name, p.legacyVersion, p.suites, p.comps, exts.toArray(),
                       p.shuffles, rv: p.recordVersion)
}

/// HRR 重播：key_share 只留服务端点名的那一组（对照 Go handshake_client_tls13.go 的
/// `hello.keyShares = shares[:1]` —— 混合组的 1216B 条目在前，独立的 32B X25519 条目丢弃）。
/// GREASE 槽位一并丢弃：第二份 CH 不再重放模板里的 GREASE 项。
public func restrictKeyShare(p: HelloPreset, group: Int64): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    for (e in p.exts) {
        if (e.kind == KIND_KEYSHARE) {
            let gs = ArrayList<Int64>()
            let ls = ArrayList<Int64>()
            for (i in 0..e.a.size) {
                if (e.a[i] == group) {
                    gs.add(e.a[i])
                    ls.add(e.b[i])
                }
            }
            exts.add(ChExtSpec(e.extType, e.kind, e.data, gs.toArray(), ls.toArray()))
        } else {
            exts.add(e)
        }
    }
    return HelloPreset(p.name, p.legacyVersion, p.suites, p.comps, exts.toArray(),
                       p.shuffles, rv: p.recordVersion)
}

/// ALPN 扩展体（对照 crypto/tls 的 ALPNExtension.marshal）：
/// 2 字节 protocol_name_list 总长 + 每项「1 字节长度 + 名字」。
/// 空项与超 255 字节的项在 Go 里由 Config.SetNextProtos 直接判错
/// （"tls: invalid next protos"），这里同样跳过而不出畸形 CH。
public func alpnExtBody(protos: Array<String>): Array<Byte> {
    let list = Buf()
    for (p in protos) {
        let b = p.toArray()
        if (b.size > 0 && b.size <= 255) {
            list.u8(b.size)
            list.raw(b)
        }
    }
    let out = Buf()
    out.u16(list.len())
    out.rawAll(list.v)
    out.bytes()
}

/// 用户显式给了 alpn 时改写预设里的 application_layer_protocol_negotiation 槽位。
/// 上游对应 tls.Config.NextProtos + BuildWebsocketHandshakeState：模板槽位存在就整块
/// 替换，不存在（HelloAndroid 没有 ALPN 扩展，见 t_reality150c 的 Go 金标准）就追加。
public func withAlpn(p: HelloPreset, protos: Array<String>): HelloPreset {
    if (protos.size == 0) {
        return p
    }
    let body = alpnExtBody(protos)
    let empty = Array<Int64>(0, repeat: 0)
    let alpn = ChExtSpec(EXT_ALPN, KIND_RAW, body, empty, empty)
    let exts = ArrayList<ChExtSpec>()
    var replaced = false
    var injected = false
    for (e in p.exts) {
        // 上游 BuildWebsocketHandshakeState 在模板没有 ALPN 时把它追加到末尾；
        // 而 pre_shared_key 必须是最后一个扩展（utls ApplyPreset 校验），故插到它前面。
        if (!replaced && !injected && e.kind == KIND_PSK) {
            exts.add(alpn)
            injected = true
        }
        if (e.extType == EXT_ALPN) {
            exts.add(ChExtSpec(e.extType, KIND_RAW, body, e.a, e.b))
            replaced = true
        } else {
            exts.add(e)
        }
    }
    if (!replaced && !injected) {
        exts.add(alpn)
    }
    return HelloPreset(p.name, p.legacyVersion, p.suites, p.comps, exts.toArray(),
                       p.shuffles, rv: p.recordVersion)
}

/// 摘掉 ALPN 扩展。只有 Go 原生那条分支需要：crypto/tls 的 CH 里 ALPN **完全**来自
/// config.NextProtos，列表为空就整条扩展不写（uTLS 相反，模板值覆盖 config，见
/// metacubex/utls u_tls_extensions.go:614-617）。
public func withoutAlpn(p: HelloPreset): HelloPreset {
    let exts = ArrayList<ChExtSpec>()
    for (e in p.exts) {
        if (e.extType != EXT_ALPN) {
            exts.add(e)
        }
    }
    return HelloPreset(p.name, p.legacyVersion, p.suites, p.comps, exts.toArray(),
                       p.shuffles, rv: p.recordVersion)
}

/// 预设是否带 0x11ec（决定 REALITY 握手是否需要剥离）。
public func presetHasMlkem(p: HelloPreset): Bool {
    for (e in p.exts) {
        if (e.kind == KIND_CURVES) {
            for (g in e.a) {
                if (g == GROUP_X25519MLKEM768) {
                    return true
                }
            }
        }
    }
    return false
}

/// key_share 里是否留有真能算出 ECDH 的组：X25519，或（开启 ML-KEM 时）
/// 0x11ec 自带的那份 X25519 分量。对照 utls State13.KeyShareKeys 的
/// Ecdhe / MlkemEcdhe 两个字段。
public func presetHasRealKeyShare(p: HelloPreset, withMlkem: Bool): Bool {
    for (e in p.exts) {
        if (e.kind == KIND_KEYSHARE) {
            for (g in e.a) {
                if (g == GROUP_X25519 || (withMlkem && g == GROUP_X25519MLKEM768)) {
                    return true
                }
            }
        }
    }
    return false
}

// ---- 记录层封装 ----

/// 握手消息 -> TLS 明文记录（content_type=22）。对照 uTLS：ClientHello 记录层
/// 版本取 legacy_version（Chrome 系为 0x0303）。
public func wrapHandshakeRecord(body: Array<Byte>, legacyVersion: Int64): Array<Byte> {
    let out = Buf()
    out.u8(22)
    out.u16(legacyVersion)
    out.u16(body.size)
    out.raw(body)
    return out.bytes()
}

// ---- ClientHello 解析（批 150-E 服务端与测试均需要）----

public class ParsedExt {
    public let extType: Int64
    public let data: Array<Byte>

    public init(t: Int64, d: Array<Byte>) {
        extType = t
        data = d
    }

    public func u16At(i: Int64): Int64 {
        if (i + 1 >= data.size) {
            return -1
        }
        return (Int64(data[i]) << 8) | Int64(data[i + 1])
    }
}

public class ParsedHello {
    public var legacyVersion: Int64 = 0x0303
    public var random: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var sessionId: Array<Byte> = Array<Byte>(0, repeat: 0)
    public let suites = ArrayList<Int64>()
    public let comps = ArrayList<Int64>()
    public let exts = ArrayList<ParsedExt>()
    // 握手消息在原始 buffer 中的区间（REALITY 需就地改写 random / session_id）
    public var bodyStart: Int64 = 0
    public var bodyEnd: Int64 = 0

    public init() {}

    public func ext(t: Int64): Option<ParsedExt> {
        for (e in exts) {
            if (e.extType == t) {
                return Some(e)
            }
        }
        return None
    }

    public func sni(): String {
        match (ext(0x0000)) {
            case None => return ""
            case Some(e) =>
                let d = e.data
                if (d.size < 5) {
                    return ""
                }
                let n = (Int64(d[3]) << 8) | Int64(d[4])
                if (5 + n > d.size) {
                    return ""
                }
                return String.fromUtf8(Array<Byte>(n, { i => d[5 + i] }))
        }
    }

    public func supportsVersion(v: Int64): Bool {
        match (ext(0x002b)) {
            case None => return false
            case Some(e) =>
                let cnt = Int64(e.data[0]) / 2
                for (i in 0..cnt) {
                    if (e.u16At(1 + 2 * i) == v) {
                        return true
                    }
                }
                return false
        }
    }

    /// ClientHello.random 在 buffer 中的偏移：握手头(4) + legacy_version(2) 之后。
    public func randomOffset(): Int64 {
        bodyStart + 4 + 2
    }
}

/// 解析 ClientHello（允许带记录层前缀，允许尾部有多余数据）。
public func parseHello(buf: Array<Byte>): Option<ParsedHello> {
    var p = skipRecordHeader(buf, 0)
    if (p + 4 > buf.size || buf[p] != 1) {
        return None
    }
    let hsLen = (Int64(buf[p + 1]) << 16) | (Int64(buf[p + 2]) << 8) | Int64(buf[p + 3])
    let bodyStart = p
    let end = p + 4 + hsLen
    if (hsLen < 34 || end > buf.size) {
        return None
    }
    p = p + 4
    let h = ParsedHello()
    h.bodyStart = bodyStart
    h.bodyEnd = end
    h.legacyVersion = (Int64(buf[p]) << 8) | Int64(buf[p + 1])
    p = p + 2
    let rndAt = p
    h.random = Array<Byte>(32, { i => buf[rndAt + i] })
    p = p + 32
    let sid = Int64(buf[p])
    p = p + 1
    if (p + sid > end) {
        return None
    }
    let sidAt = p
    h.sessionId = Array<Byte>(sid, { i => buf[sidAt + i] })
    p = p + sid
    let csLen = (Int64(buf[p]) << 8) | Int64(buf[p + 1])
    p = p + 2
    if (p + csLen > end) {
        return None
    }
    var q = p
    while (q + 1 < p + csLen) {
        h.suites.add((Int64(buf[q]) << 8) | Int64(buf[q + 1]))
        q = q + 2
    }
    p = p + csLen
    let compLen = Int64(buf[p])
    p = p + 1
    if (p + compLen > end) {
        return None
    }
    for (i in 0..compLen) {
        h.comps.add(Int64(buf[p + i]))
    }
    p = p + compLen
    let extTotal = (Int64(buf[p]) << 8) | Int64(buf[p + 1])
    p = p + 2
    let extEnd = p + extTotal
    if (extEnd > end) {
        return None
    }
    while (p + 4 <= extEnd) {
        let t = (Int64(buf[p]) << 8) | Int64(buf[p + 1])
        let l = (Int64(buf[p + 2]) << 8) | Int64(buf[p + 3])
        p = p + 4
        if (p + l > extEnd) {
            return None
        }
        let extAt = p
        h.exts.add(ParsedExt(t, Array<Byte>(l, { i => buf[extAt + i] })))
        p = p + l
    }
    if (p != extEnd) {
        return None
    }
    return Some(h)
}

/// 若 buffer 以 TLS 记录头开始则跳到握手体，否则视为裸握手消息。
func skipRecordHeader(buf: Array<Byte>, at: Int64): Int64 {
    if (at + 5 <= buf.size && buf[at] == 22) {
        return at + 5
    }
    return at
}

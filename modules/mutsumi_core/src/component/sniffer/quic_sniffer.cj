package mutsumi_core.component.sniffer

// 对照 mihomo component/sniffer/quic_sniffer.go（修改自 v2ray quic sniff）。
// QUIC Initial 包嗅探：长头解析 → 版本结构（draft29/v1/v2）→ HKDF 初始密钥
// （tls13 标签族）→ AES-ECB 头保护去除 + AES-GCM 载荷解密 → Initial 帧校验
// （PADDING/PING/ACK/CRYPTO/CONNECTION_CLOSE）→ CRYPTO 流位图重组 ClientHello。
// 同步原语：Go sync.RWMutex + done channel → MultiConditionMonitor（mon +
// doneCid），close 前置持锁检查防丢通知；close 保留 initialKeys/result/structure
// （stale key epoch 测试依赖）。Go 帧分发 switch 以 if-else 链实现（Cangjie
// match 裸标识符是绑定模式）。验证测试跨包（verify），供测试直查的成员均 public。

import std.collection.ArrayList
import std.sync.{ConditionID, MultiConditionMonitor}

import mutsumi_base.common.crypto.{AES, GCM, hkdfExpand, hkdfExtract, SHA256}
import mutsumi_base.common.netip
import mutsumi_base.common.utils.NewUInt16RangesFromList
import mutsumi_contract.constant
import mutsumi_contract.constant.sniffer

// 全部包收齐前的等待上限（对照 quicWaitConn）。
let quicWaitConn: Duration = Duration.second * 3

// maxCryptoStreamOffset：CRYPTO 流偏移与保留载荷的共同上界（64 KiB，
// 对照 TCP 嗅探预算；覆盖位图另占 8 KiB）。这是资源策略而非协议限制。
let maxCryptoStreamOffset: Int64 = 64 * 1024

// RFC 9000 §19：Initial 允许的帧类型。
let framePadding: Byte = 0x0
let framePing: Byte = 0x1
let frameAck: Byte = 0x2
let frameAckWithECN: Byte = 0x3
let frameCrypto: Byte = 0x6
let frameConnectionClose: Byte = 0x1c

// QUICError：Go errors（errNotQUIC/errNotQUICInitial/errQUICDecryptionFailed/
// io.ErrUnexpectedEOF/io.ErrShortBuffer/errNotClientHello）的枚举化。
// 不带 Equatable——判别一律走 match 模式（Cangjie 惯例，见 t_rules.cj）。
public enum QUICError {
    NotQUIC | NotQUICInitial | DecryptionFailed | ShortBuffer | UnexpectedEOF | NotClientHello
}

// QuicStructure：QUIC v2 重排了长头包类型位，Initial/Retry 取值随版本存储。
public class QuicStructure {
    public let ver: UInt32
    public let typeInitial: Byte
    public let typeRetry: Byte
    public let initialSalt: Array<Byte>
    public let labelPrefix: String

    public init(ver: UInt32, typeInitial: Byte, typeRetry: Byte, initialSalt: Array<Byte>, labelPrefix: String) {
        this.ver = ver
        this.typeInitial = typeInitial
        this.typeRetry = typeRetry
        this.initialSalt = initialSalt
        this.labelPrefix = labelPrefix
    }
}

public let quicDraft29: QuicStructure = QuicStructure(
    0xff00001d, 0x00, 0x03,
    [0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99],
    "quic"
)
public let quicV1: QuicStructure = QuicStructure( // RFC 9001 §5.2
    0x1, 0x00, 0x03,
    [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a],
    "quic"
)
public let quicV2: QuicStructure = QuicStructure( // RFC 9369 §3.2 – 3.3
    0x6b3343cf, 0x01, 0x00,
    [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9],
    "quicv2"
)

public let listQUICVersions: Array<QuicStructure> = [quicDraft29, quicV1, quicV2]

// QuicLabels：单个 Initial 密钥 epoch 的头保护/载荷/IV 三件套。
public class QuicLabels {
    public let hp: Array<Byte>
    public let key: Array<Byte>
    public let iv: Array<Byte>

    public init(hp: Array<Byte>, key: Array<Byte>, iv: Array<Byte>) {
        this.hp = hp
        this.key = key
        this.iv = iv
    }
}

// QuicInitialKey：一个 Initial 密钥 epoch（Retry 换 DCID 不重置包号空间）。
public class QuicInitialKey {
    public let destConnID: Array<Byte>
    public let labels: QuicLabels
    public var largestPacketNumber: Int64

    public init(destConnID: Array<Byte>, labels: QuicLabels, largestPacketNumber: Int64) {
        this.destConnID = destConnID
        this.labels = labels
        this.largestPacketNumber = largestPacketNumber
    }
}

public func NewQUICInitialKey(destConnID: Array<Byte>, s: QuicStructure): QuicInitialKey {
    // Go bytes.Clone：Array 传参即引用，需显式拷贝防御外部修改。
    let cloned = Array<Byte>(destConnID.size, repeat: 0)
    for (i in 0..destConnID.size) {
        cloned[i] = destConnID[i]
    }
    return QuicInitialKey(cloned, ExpandLabels(destConnID, s), -1)
}

public func ExpandLabels(destConnID: Array<Byte>, s: QuicStructure): QuicLabels {
    // Go hkdf.Extract(SHA256, destConnID, s.initialSalt)：
    // x/crypto 的 Extract(secret, salt) 参数序 vs 我方 (salt, ikm)。
    let initialSecret = hkdfExtract(SHA256(), s.initialSalt, destConnID)
    let secret = hkdfExpandLabel(initialSecret, "client in", 32)
    let lp = s.labelPrefix
    return QuicLabels(
        hkdfExpandLabel(secret, lp + " hp", 16),
        hkdfExpandLabel(secret, lp + " key", 16),
        hkdfExpandLabel(secret, lp + " iv", 12)
    )
}

// hkdfExpandLabel：RFC 8448 HKDF-Expand-Label（tls13 前缀，空 context）。
public func hkdfExpandLabel(secret: Array<Byte>, label: String, length: Int64): Array<Byte> {
    let b = ArrayList<Byte>()
    b.add(UInt8(length >> 8)) // 2B length 大端
    b.add(UInt8(length))
    b.add(UInt8(6 + label.size))
    for (c in "tls13 ".toArray()) {
        b.add(c)
    }
    for (c in label.toArray()) {
        b.add(c)
    }
    b.add(0) // context
    return hkdfExpand(SHA256(), secret, b.toArray(), length)
}

// DecodeQUICPacketNumber：按 RFC 9000 附录 A.3 的窗口从截断表示重建包号。
public func DecodeQUICPacketNumber(length: Int64, largest: Int64, truncated: Int64): Int64 {
    let expected = largest + 1
    let window = Int64(1) << (length * 8)
    let halfWindow = window / 2
    let mask = window - 1
    // Cangjie 无 ~：按位取反为 mask ^ -1；用 Int64.Max 会在 PN>32767 时高位错。
    let candidate = (expected & (mask ^ Int64(-1))) | truncated
    // Cangjie 移位优先级低于加减，1<<62-window 必须显式括号。
    if (candidate <= expected - halfWindow && candidate < (Int64(1) << 62) - window) {
        return candidate + window
    }
    if (candidate > expected + halfWindow && candidate >= window) {
        return candidate - window
    }
    return candidate
}

// QuicReader：UDP 数据报/解密载荷上的游标读取器（Go buf.As + quicvarint 的合体）。
// EOF 一律以 Option 呈现，不抛异常。
class QuicReader {
    let buf: Array<Byte>
    var pos: Int64

    init(buf: Array<Byte>, start: Int64) {
        this.buf = buf
        this.pos = start
    }

    func remaining(): Int64 {
        return buf.size - pos
    }

    func readByte(): Option<Byte> {
        if (pos >= buf.size) {
            return None
        }
        let b = buf[pos]
        pos += 1
        return Some(b)
    }

    func readBytes(n: Int64): Option<Array<Byte>> {
        if (n < 0 || pos + n > buf.size) {
            return None
        }
        let out = buf[pos..pos + n]
        pos += n
        return Some(out)
    }

    // readUVarint：对照 quic-go quicvarint.Read——前 2 bit 定长（1/2/4/8B）。
    func readUVarint(): Option<UInt64> {
        let firstOpt = readByte()
        if (firstOpt.isNone()) {
            return None
        }
        let first = firstOpt.getOrThrow()
        let length = Int64(1) << Int64(first >> 6)
        if (length > remaining() + 1) {
            return None
        }
        var value = UInt64(first & 0x3f)
        var i: Int64 = 1
        while (i < length) {
            value = (value << 8) | UInt64(buf[pos + i - 1])
            i += 1
        }
        pos += length - 1
        return Some(value)
    }
}

// DecryptQUICInitialPacket：去除头保护并按给定密钥集解密单个 Initial 包
// （Go 包级 decryptQUICInitialPacket；绝对偏移 start 替代 Go 的切片重切）。
public func DecryptQUICInitialPacket(b: Array<Byte>, start: Int64, hdrLen: Int64, packetEnd: Int64, labels: QuicLabels, largestPacketNumber: Int64): (Array<Byte>, Int64, Option<QUICError>) {
    // 安全前提：packetEnd ≤ b.size 由调用方保证；先验头保护采样区越界。
    if (start + hdrLen + 4 + 16 > packetEnd) {
        return (Array<Byte>(0, repeat: 0), -1, Some(QUICError.NotQUIC))
    }

    // 头保护掩码：AES-ECB(labels.hp) 加密样本 16 字节。
    let hpBlock = AES(labels.hp)
    let mask = Array<Byte>(16, repeat: 0)
    hpBlock.encryptBlock(b[start + hdrLen + 4..start + hdrLen + 20], mask)

    // 长头低 4 bit 受保护；恢复真实包号长度。
    let firstByte = b[start] ^ (mask[0] & 0x0f)
    let packetNumberLength = Int64(firstByte & 0x3) + 1 // 最大 4（64 位序号）
    let extHdrLen = hdrLen + packetNumberLength

    // 拷贝扩展头避免改动原始数据（Go cache.Extend + copy）。
    // Cangjie Array 切片是视图（本批实测：写切片即写原数组），必须显式逐字节拷贝。
    let extHdr = Array<Byte>(extHdrLen, repeat: 0)
    for (i in 0..extHdrLen) {
        extHdr[i] = b[start + i]
    }
    extHdr[0] = firstByte
    for (i in 0..packetNumberLength) {
        extHdr[hdrLen + i] ^= mask[1 + i]
    }

    if (start + extHdrLen > packetEnd) {
        return (Array<Byte>(0, repeat: 0), -1, Some(QUICError.NotQUIC))
    }

    var truncatedPacketNumber: Int64 = 0
    for (i in 0..packetNumberLength) {
        truncatedPacketNumber = (truncatedPacketNumber << 8) | Int64(extHdr[hdrLen + i])
    }
    let decodedPacketNumber = DecodeQUICPacketNumber(packetNumberLength, largestPacketNumber, truncatedPacketNumber)

    let data = b[start + extHdrLen..packetEnd]

    // IV = labels.iv XOR 大端包号低 8 字节（只解密一次，无需异或回去）。
    let iv = Array<Byte>(labels.iv.size, repeat: 0)
    for (i in 0..labels.iv.size) {
        iv[i] = labels.iv[i]
    }
    for (i in 0..8) {
        iv[iv.size - 1 - i] ^= UInt8((UInt64(decodedPacketNumber) >> UInt64(8 * i)) & 0xff)
    }

    let gcm = GCM(AES(labels.key))
    let (decrypted, err) = gcm.Open(iv, data, extHdr)
    if (err.isSome()) {
        return (Array<Byte>(0, repeat: 0), -1, Some(QUICError.DecryptionFailed))
    }
    return (decrypted, decodedPacketNumber, None)
}

// NoopPacketSender：裸构造（对照 Go &quicPacketSender{} 的 nil 内嵌）的占位，
// 子测试仅触达 addCryptoData/tryAssemble/readQUICData 路径，不会走到委托。
class NoopPacketSender <: constant.PacketSender {
    public func Send(packet: constant.PacketAdapter): Unit {
    }

    public func Process(conn: constant.PacketConn, wb: constant.WriteBackProxy): Unit {
    }

    public func Close(): Unit {
    }

    public func DoSniff(metadata: constant.Metadata): Unit {
    }

    public func AddMapping(originMetadata: constant.Metadata, metadata: constant.Metadata): Unit {
    }

    public func RestoreReadFrom(addr: netip.Addr): netip.Addr {
        return addr
    }
}

public class QUICSniffer <: sniffer.Sniffer & sniffer.MultiPacketSniffer {
    private let base: BaseSniffer

    public init(snifferConfig: SnifferConfig) {
        var ports = snifferConfig.Ports
        if (ports.isEmpty()) {
            ports = NewUInt16RangesFromList(["443"])
        }
        this.base = BaseSniffer(ports, constant.NetWork.UDP)
    }

    public func Protocol(): String {
        return "quic"
    }

    public func SupportNetwork(): constant.NetWork {
        return constant.NetWork.UDP
    }

    public func SupportPort(port: UInt16): Bool {
        return this.base.SupportPort(port)
    }

    public func SniffData(b: Array<Byte>): sniffer.SniffResult {
        // Go 返回 ErrorUnsupportedSniffer：QUIC 走 WrapperSender 多包路径，
        // SniffData 不可达，映射 Fail。
        return sniffer.SniffResult.Fail
    }

    public func WrapperSender(packetSender: constant.PacketSender, replaceDomain: sniffer.ReplaceDomain): constant.PacketSender {
        return QuicPacketSender(packetSender, replaceDomain)
    }
}

// QuicPacketSender：包发送器包装——Send 逐包嗅探收集 CRYPTO 片段，
// DoSniff 等待结果并回填域名；共享态全部由 mon 守护。
public class QuicPacketSender <: constant.PacketSender {
    public var structure: Option<QuicStructure> = None
    public var initialKeys: ArrayList<QuicInitialKey> = ArrayList<QuicInitialKey>()
    public var buffer: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var receivedCryptoData: Bitmap = Bitmap()
    public var contiguousCryptoEnd: UInt64 = 0
    public var result: String = ""
    public var closed: Bool = false

    private let sender: constant.PacketSender
    private let replaceDomain: sniffer.ReplaceDomain
    private let mon = MultiConditionMonitor()
    private let doneCid: ConditionID

    // 裸构造（对照 Go &quicPacketSender{}，供子测试直查内部状态）。
    public init() {
        this.sender = NoopPacketSender()
        this.replaceDomain = { _, _ => }
        this.mon.lock()
        this.doneCid = this.mon.newCondition()
        this.mon.unlock()
    }

    public init(packetSender: constant.PacketSender, replaceDomain: sniffer.ReplaceDomain) {
        this.sender = packetSender
        this.replaceDomain = replaceDomain
        this.mon.lock()
        this.doneCid = this.mon.newCondition()
        this.mon.unlock()
    }

    // Send：非阻塞转发；closed 检查与嗅探失败即 close（对照 Go Send/defer 模式，
    // finally 对应 defer q.PacketSender.Send）。
    public func Send(current: constant.PacketAdapter): Unit {
        try {
            this.mon.lock()
            let c = this.closed
            this.mon.unlock()
            if (!c) {
                if (ReadQUICData(current.Data()).isSome()) {
                    closeInternal()
                }
            }
        } finally {
            this.sender.Send(current)
        }
    }

    // DoSniff：等待全部片段收齐（≤ quicWaitConn）后回填域名，再委托下层。
    public func DoSniff(metadata: constant.Metadata): Unit {
        var r = ""
        this.mon.lock()
        try {
            // Go select <-done / <-time.After：closed 前置检查防丢通知。
            if (!this.closed) {
                let ok = this.mon.wait(this.doneCid, timeout: quicWaitConn)
                if (!ok) {
                    closeLocked()
                }
            }
            r = this.result
        } finally {
            this.mon.unlock()
        }
        if (r != "") {
            this.replaceDomain(metadata, r)
        }
        this.sender.DoSniff(metadata)
    }

    public func Close(): Unit {
        this.sender.Close()
        closeInternal()
    }

    // closeInternal/closeLocked：幂等；保留 initialKeys/result/structure
    // （stale key epoch 依赖），仅清 buffer/bitmap/contiguousCryptoEnd。
    private func closeLocked(): Unit {
        if (!this.closed) {
            this.closed = true
            this.mon.notifyAll(this.doneCid)
            this.buffer = Array<Byte>(0, repeat: 0)
            this.receivedCryptoData = Bitmap()
            this.contiguousCryptoEnd = 0
        }
    }

    private func closeInternal(): Unit {
        this.mon.lock()
        try {
            closeLocked()
        } finally {
            this.mon.unlock()
        }
    }

    public func Process(conn: constant.PacketConn, wb: constant.WriteBackProxy): Unit {
        this.sender.Process(conn, wb)
    }

    public func AddMapping(originMetadata: constant.Metadata, metadata: constant.Metadata): Unit {
        this.sender.AddMapping(originMetadata, metadata)
    }

    public func RestoreReadFrom(addr: netip.Addr): netip.Addr {
        return this.sender.RestoreReadFrom(addr)
    }

    // ReadQUICData：一个 UDP 数据报可含多个合并 QUIC 包，逐包边界推进
    // （对照 Go readQUICData）。
    public func ReadQUICData(b: Array<Byte>): Option<QUICError> {
        var offset: Int64 = 0
        var firstPacket = true
        while (offset < b.size) {
            let (advance, err) = readQUICPacket(b, offset, !firstPacket)
            if (err.isSome()) {
                return err
            }
            if (advance <= 0 || advance > b.size - offset) {
                return Some(QUICError.NotQUIC)
            }
            offset += advance
            firstPacket = false
        }

        let (domain, err) = TryAssemble()
        if (err.isSome()) {
            return err
        }
        if (domain != "") {
            this.mon.lock()
            this.result = domain
            this.mon.unlock()
            closeInternal()
        }
        return None
    }

    // readQUICPacket：处理单个包并返回其在数据报内的长度。
    // 长头显式携带长度；短头包仅允许出现在长头包之后并吃掉剩余部分。
    private func readQUICPacket(b: Array<Byte>, start: Int64, coalesced: Bool): (Int64, Option<QUICError>) {
        let r = QuicReader(b, start)

        let typeByteOpt = r.readByte()
        if (typeByteOpt.isNone()) {
            return (0, Some(QUICError.NotQUIC))
        }
        let typeByte = typeByteOpt.getOrThrow()

        if ((typeByte & 0x80) == 0) {
            if (coalesced) {
                return (b.size - start, None)
            }
            return (0, Some(QUICError.NotQUICInitial))
        }
        if ((typeByte & 0x40) == 0) {
            return (0, Some(QUICError.NotQUICInitial))
        }

        let vbOpt = r.readBytes(4)
        if (vbOpt.isNone()) {
            return (0, Some(QUICError.NotQUIC))
        }
        let sOpt = GetQUICStructure(vbOpt.getOrThrow())
        if (sOpt.isNone()) {
            return (0, Some(QUICError.NotQUIC))
        }
        let s = sOpt.getOrThrow()

        let connIDLenOpt = r.readByte()
        if (connIDLenOpt.isNone() || connIDLenOpt.getOrThrow() == 0) {
            return (0, Some(QUICError.NotQUIC))
        }
        let destConnIDOpt = r.readBytes(Int64(connIDLenOpt.getOrThrow()))
        if (destConnIDOpt.isNone()) {
            return (0, Some(QUICError.NotQUIC))
        }
        let destConnID = destConnIDOpt.getOrThrow()

        let scidLenOpt = r.readByte()
        if (scidLenOpt.isNone()) {
            return (0, Some(QUICError.NotQUIC))
        }
        let scidLen = Int64(scidLenOpt.getOrThrow())
        if (r.readBytes(scidLen).isNone()) {
            return (0, Some(QUICError.NotQUIC))
        }

        let packetType = (typeByte & 0x30) >> 4
        if (packetType == s.typeRetry) {
            // Retry 无长度字段，吃掉数据报剩余部分。
            return (b.size - start, None)
        }

        if (packetType == s.typeInitial) {
            let tokenLenOpt = r.readUVarint()
            if (tokenLenOpt.isNone() || tokenLenOpt.getOrThrow() > UInt64(r.remaining())) {
                return (0, Some(QUICError.NotQUIC))
            }
            if (r.readBytes(Int64(tokenLenOpt.getOrThrow())).isNone()) {
                return (0, Some(QUICError.NotQUIC))
            }
        }

        let packetLenOpt = r.readUVarint()
        if (packetLenOpt.isNone()) {
            return (0, Some(QUICError.NotQUIC))
        }
        let packetLen = packetLenOpt.getOrThrow()

        let hdrLen = r.pos - start
        if (packetLen > UInt64(b.size - start - hdrLen)) {
            return (0, Some(QUICError.NotQUIC))
        }
        let packetEnd = start + hdrLen + Int64(packetLen)
        if (packetType != s.typeInitial) {
            // 合并的 0-RTT / Handshake 包按声明边界跳过。
            return (hdrLen + Int64(packetLen), None)
        }

        let (decrypted, err) = DecryptQUICInitialPacketEpoch(b, start, hdrLen, packetEnd, destConnID, s)
        if (err.isSome()) {
            match (err.getOrThrow()) {
                case QUICError.DecryptionFailed =>
                    // 认证失败可能源于损坏或重建窗口外的迟到包：
                    // 忽略该 Initial，继续嗅探后续包。
                    return (hdrLen + Int64(packetLen), None)
                case _ =>
                    return (0, err)
            }
        }

        let framesErr = ReadQUICFrames(decrypted)
        if (framesErr.isSome()) {
            return (0, framesErr)
        }
        return (hdrLen + Int64(packetLen), None)
    }

    // DecryptQUICInitialPacketEpoch（Go 方法版 decryptQUICInitialPacket，
    // 换名避免与包级静态版同名遮蔽）：尝试连接保留的 Initial 密钥 epoch。
    // Retry 更换 Initial 密钥但不重置包号；逐密钥解码状态让 Retry 前的迟到包
    // 也能通过认证，而后续头 DCID 变化继续沿用同一保留密钥。
    public func DecryptQUICInitialPacketEpoch(b: Array<Byte>, start: Int64, hdrLen: Int64, packetEnd: Int64, destConnID: Array<Byte>, s: QuicStructure): (Array<Byte>, Option<QUICError>) {
        this.mon.lock()
        try {
            if (this.initialKeys.size == 0) {
                this.initialKeys.add(NewQUICInitialKey(destConnID, s))
            }

            var decryptErr: Option<QUICError> = None
            var hasCurrentDestConnID = false
            var largestPacketNumber: Int64 = -1
            for (i in 0..this.initialKeys.size) {
                let key = this.initialKeys[i]
                if (bytesEqual(destConnID, key.destConnID)) {
                    hasCurrentDestConnID = true
                }
                if (key.largestPacketNumber > largestPacketNumber) {
                    largestPacketNumber = key.largestPacketNumber
                }
                let (decrypted, packetNumber, err) = DecryptQUICInitialPacket(b, start, hdrLen, packetEnd, key.labels, key.largestPacketNumber)
                if (err.isNone()) {
                    if (packetNumber > key.largestPacketNumber) {
                        key.largestPacketNumber = packetNumber
                    }
                    return (decrypted, None)
                }
                decryptErr = err
            }
            if (hasCurrentDestConnID) {
                // 密钥本就派生自当前 DCID：上面已尝试过更晚的 epoch
                // （其密钥可能比头 DCID 变化存活更久），直接返回失败。
                return (Array<Byte>(0, repeat: 0), decryptErr)
            }

            // Retry 更换派生 Initial 密钥的 DCID 但不重置包号空间，
            // 新 epoch 继承最大已认证包号。仅在认证成功后加入，
            // 防止损坏包替换可用密钥。QUIC 至多接受一次 Retry，
            // 两个 epoch 足够覆盖一条连接。
            let candidate = NewQUICInitialKey(destConnID, s)
            candidate.largestPacketNumber = largestPacketNumber
            let (decrypted, packetNumber, err) = DecryptQUICInitialPacket(b, start, hdrLen, packetEnd, candidate.labels, largestPacketNumber)
            if (err.isSome()) {
                return (Array<Byte>(0, repeat: 0), err)
            }
            candidate.largestPacketNumber = packetNumber
            if (this.initialKeys.size == 1) {
                this.initialKeys.add(candidate)
            } else {
                this.initialKeys[1] = candidate
            }
            return (decrypted, None)
        } finally {
            this.mon.unlock()
        }
    }

    // ReadQUICFrames：校验 Initial 允许的帧并保留 CRYPTO 数据供 ClientHello 重组。
    // 帧分发不用 match（裸标识符是绑定模式），以 if-else 链比较常量。
    public func ReadQUICFrames(data: Array<Byte>): Option<QUICError> {
        let r = QuicReader(data, 0)
        while (r.remaining() > 0) {
            this.mon.lock()
            let c = this.closed
            this.mon.unlock()
            if (c) {
                // close() 已调用，直接返回。
                return None
            }

            // 连续 PADDING 吸收。
            var frameType: Byte = framePadding
            while (frameType == framePadding && r.remaining() > 0) {
                frameType = r.readByte().getOrThrow()
            }

            if (frameType == framePadding) {
                continue // 缓冲被 PADDING 耗尽
            }
            if (frameType == framePing) {
                continue
            }
            if (frameType == frameAck || frameType == frameAckWithECN) {
                if (r.readUVarint().isNone()) { // Largest Acknowledged
                    return Some(QUICError.UnexpectedEOF)
                }
                if (r.readUVarint().isNone()) { // ACK Delay
                    return Some(QUICError.UnexpectedEOF)
                }
                let ackRangeCountOpt = r.readUVarint() // ACK Range Count
                if (ackRangeCountOpt.isNone()) {
                    return Some(QUICError.UnexpectedEOF)
                }
                let ackRangeCount = ackRangeCountOpt.getOrThrow()
                if (r.readUVarint().isNone()) { // First ACK Range
                    return Some(QUICError.UnexpectedEOF)
                }
                var i: UInt64 = 0
                while (i < ackRangeCount) {
                    if (r.readUVarint().isNone()) { // ACK Range -> Gap
                        return Some(QUICError.UnexpectedEOF)
                    }
                    if (r.readUVarint().isNone()) { // ACK Range -> Length
                        return Some(QUICError.UnexpectedEOF)
                    }
                    i += 1
                }
                if (frameType == frameAckWithECN) {
                    if (r.readUVarint().isNone()) { // ECT0 Count
                        return Some(QUICError.UnexpectedEOF)
                    }
                    if (r.readUVarint().isNone()) { // ECT1 Count
                        return Some(QUICError.UnexpectedEOF)
                    }
                    if (r.readUVarint().isNone()) { // ECT-CE Count
                        return Some(QUICError.UnexpectedEOF)
                    }
                }
                continue
            }
            if (frameType == frameCrypto) {
                let offsetOpt = r.readUVarint() // Offset
                if (offsetOpt.isNone()) {
                    return Some(QUICError.UnexpectedEOF)
                }
                let lengthOpt = r.readUVarint() // Length
                if (lengthOpt.isNone()) {
                    return Some(QUICError.UnexpectedEOF)
                }
                let length = lengthOpt.getOrThrow()
                if (length > UInt64(r.remaining())) {
                    return Some(QUICError.UnexpectedEOF)
                }
                let cryptoDataOpt = r.readBytes(Int64(length)) // Crypto Data
                if (cryptoDataOpt.isNone()) {
                    return Some(QUICError.UnexpectedEOF)
                }
                let err = AddCryptoData(offsetOpt.getOrThrow(), cryptoDataOpt.getOrThrow())
                if (err.isSome()) {
                    return err
                }
                continue
            }
            if (frameType == frameConnectionClose) {
                if (r.readUVarint().isNone()) { // Error Code
                    return Some(QUICError.UnexpectedEOF)
                }
                if (r.readUVarint().isNone()) { // Frame Type
                    return Some(QUICError.UnexpectedEOF)
                }
                let lengthOpt = r.readUVarint() // Reason Phrase Length
                if (lengthOpt.isNone()) {
                    return Some(QUICError.UnexpectedEOF)
                }
                let length = lengthOpt.getOrThrow()
                if (length > UInt64(r.remaining())) {
                    return Some(QUICError.UnexpectedEOF)
                }
                if (r.readBytes(Int64(length)).isNone()) { // Reason Phrase
                    return Some(QUICError.UnexpectedEOF)
                }
                continue
            }
            // Initial 只允许上述帧类型（RFC 9000 §17.2.2）。
            return Some(QUICError.NotQUICInitial)
        }
        return None
    }

    // AddCryptoData：存入有界 CRYPTO 片段，按需增长缓冲并跨乱序/重叠/
    // 重传帧跟踪精确字节覆盖。
    public func AddCryptoData(offset: UInt64, data: Array<Byte>): Option<QUICError> {
        if (data.size == 0) {
            return None
        }
        let length = UInt64(data.size)
        if (offset > UInt64(maxCryptoStreamOffset) || length > UInt64(maxCryptoStreamOffset) - offset) {
            return Some(QUICError.ShortBuffer)
        }
        let end = offset + length

        this.mon.lock()
        try {
            if (this.closed) {
                return None
            }

            // Go cap/len 双轨：Array 无容量概念，end 超出现长即扩到 end。
            if (end > UInt64(this.buffer.size)) {
                let newBuffer = Array<Byte>(Int64(end), repeat: 0)
                for (i in 0..this.buffer.size) {
                    newBuffer[i] = this.buffer[i]
                }
                this.buffer = newBuffer
            }
            for (i in 0..data.size) {
                this.buffer[Int64(offset) + i] = data[i]
            }

            this.receivedCryptoData.setRange(Int64(offset), Int64(end))

            // 连续前缀只前进：位图跳过已装配前缀不再重扫。
            if (offset <= this.contiguousCryptoEnd && end > this.contiguousCryptoEnd) {
                this.contiguousCryptoEnd = UInt64(this.receivedCryptoData.firstUnset(Int64(this.contiguousCryptoEnd), Int64(this.buffer.size)))
            }
            return None
        } finally {
            this.mon.unlock()
        }
    }

    // TryAssemble：连续前缀就绪后尽早提取 SNI（对照 Go tryAssemble）。
    public func TryAssemble(): (String, Option<QUICError>) {
        this.mon.lock()
        try {
            if (this.closed) {
                return ("", None)
            }
            if (this.contiguousCryptoEnd == 0) {
                return ("", None)
            }

            if (this.contiguousCryptoEnd >= UInt64(tlsHandshakeHeaderLen)) {
                // Go clientHelloSize：data[0]!=ClientHello → errNotClientHello；
                // len<4 分支因前置条件不可达。我方 clientHelloSize 不含
                // data[0] 检查，此处显式补齐。
                if (this.buffer[0] != tlsHandshakeTypeClientHello) {
                    return ("", Some(QUICError.NotClientHello))
                }
                let helloSize = clientHelloSize(this.buffer[0..tlsHandshakeHeaderLen])
                if (helloSize > maxCryptoStreamOffset) {
                    return ("", Some(QUICError.ShortBuffer))
                }
            }

            let prefix = this.buffer[0..Int64(this.contiguousCryptoEnd)]
            match (ReadClientHello(prefix)) {
                case sniffer.SniffResult.Host(domain) =>
                    return (domain, None)
                case sniffer.SniffResult.NeedMore(n) =>
                    if (n > maxCryptoStreamOffset) {
                        return ("", Some(QUICError.ShortBuffer))
                    }
                    return ("", None)
                case sniffer.SniffResult.Fail =>
                    // Go 非 need 错误即 errNotClientHello。
                    return ("", Some(QUICError.NotClientHello))
            }
        } finally {
            this.mon.unlock()
        }
    }

    // GetQUICStructure：锁定首个匹配版本结构（连接内不变）。
    public func GetQUICStructure(vb: Array<Byte>): Option<QuicStructure> {
        this.mon.lock()
        try {
            if (this.structure.isSome()) {
                return this.structure
            }
            let n = (UInt32(vb[0]) << 24) | (UInt32(vb[1]) << 16) | (UInt32(vb[2]) << 8) | UInt32(vb[3])
            for (v in listQUICVersions) {
                if (v.ver == n) {
                    this.structure = Some(v)
                    return this.structure
                }
            }
            return None
        } finally {
            this.mon.unlock()
        }
    }
}

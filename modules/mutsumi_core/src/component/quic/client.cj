package mutsumi_core.component.quic

// 纯仓颉 QUIC 客户端（握手最小闭环）：
// - UDP + Initial/Handshake 包保护（AES-128-GCM）
// - OpenSSL QUIC-TLS 完成 TLS 1.3，CRYPTO 帧双向搬运
// - ACK 生成、包号空间、乱序 CRYPTO 重组
// 流/1-RTT 数据面与 H3 在后续文件中使用本连接。

import std.collection.{ArrayList, HashMap}
import std.net.{IPAddress, IPSocketAddress}
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.crypto.{blake2b, cryptoRand}

func allocRecvSlots(): ArrayList<Array<Byte>> {
    let slots = ArrayList<Array<Byte>>()
    var i: Int64 = 0
    while (i < 512) {
        slots.add(Array<Byte>(4096, repeat: 0))
        i += 1
    }
    return slots
}

// 与 TransportParams 中通告的初始窗口一致（QUIC 流量控制上限）。
let AppStreamWindow: Int64 = 4 * 1024 * 1024
let AppConnWindow: Int64 = 8 * 1024 * 1024
// 一轮 Poll 最多收 512 个数据报（与旧的 drain 上限同），但处理时每 32 个放一次状态锁，
// 免得整轮解密/发送压在一个临界区里（实测旧形态平均持锁 11.8ms、峰值 457ms）。
let PollQuicDrain: Int64 = 512
let PollQuicChunk: Int64 = 32
// 一个 QUIC 包内的帧明文字节预算（加头 + AEAD tag 后约 1240B，不超 1280 的链路 MTU 下限），
// 以及 WriteStream 单帧的切分粒度。旧形态没有这两个上限：整块用户数据编码成一个帧、
// 所有待发帧再拼成一个包，拼出来的"包"实测到 16KB~200KB。
let QuicMaxPacketBytes: Int64 = 1200
let QuicMaxFrameBytes: Int64 = 1024
// PTO（RFC 9002 §6.2）：单次探测最多重发 2 个包，退避指数封顶 8（×256）。
let MaxPtoProbes: Int64 = 2
let MaxPtoBackoff: Int64 = 8
// 客户端上行待发帧内存上限：超限让 WriteStream 让出锁等 ACK 释放，避免整份上传堆进队列。
let MaxClientQueuedBytes: Int64 = 8 * 1024 * 1024

public class QuicClientOptions {
    public var serverName: String = ""
    public var alpn: String = "h3"
    public var verify: Bool = true
    public var handshakeTimeoutMs: Int64 = 10000
    public var idleTimeoutMs: UInt64 = 30000
    public var obfsPassword: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var obfsType: String = "salamander"
    public var geckoMinPacket: Int64 = 512
    public var geckoMaxPacket: Int64 = 1200
    public var brutalRateBps: Int64 = 0

    public init() {
    }
}

public class QuicStreamState {
    public var seenAny: Bool = false
    public var data: ByteQueue = ByteQueue()
    public var recvOffset: Int64 = 0
    public var fin: Bool = false
    public var finOffset: Int64 = -1
    public var closed: Bool = false
    public var sendOffset: Int64 = 0
    public var consumed: Int64 = 0
    public var maxSent: Int64 = 0
    public var pending: HashMap<Int64, Array<Byte>> = HashMap<Int64, Array<Byte>>()
}

public class QuicClient {
    private let options: QuicClientOptions
    private var sock: Option<PosixUdp> = None
    private var serverAddr: IPSocketAddress = IPSocketAddress(IPAddress.parse("127.0.0.1"), UInt16(443))
    private var tls: Option<QuicTlsClient> = None
    private var dcid: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var scid: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var initialKeys: Option<PacketKeys> = None
    private var serverInitialKeys: Option<PacketKeys> = None
    private var hsRead: Option<PacketKeys> = None
    private var hsWrite: Option<PacketKeys> = None
    private var appRead: Option<PacketKeys> = None
    private var appWrite: Option<PacketKeys> = None
    private var appReadSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var appWriteSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    // RFC 9001 §6.1：key update 只更新 AEAD 密钥，header protection key 保持不变。
    private var appReadHp: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var appWriteHp: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var readKeyPhase: Bool = false
    private var recvDcidLen: Int64 = 0
    private var writeKeyPhase: Bool = false
    // level: 0=Initial, 1=Handshake, 2=Application
    private let spaces: Array<PacketNumberSpace> = [PacketNumberSpace(), PacketNumberSpace(), PacketNumberSpace()]
    private let cryptoRecv: Array<ArrayList<Byte>> = [ArrayList<Byte>(), ArrayList<Byte>(), ArrayList<Byte>()]
    private let cryptoRecvOffset: Array<Int64> = [0, 0, 0]
    private let cryptoSendOffset: Array<Int64> = [0, 0, 0]
    private let cryptoPending: Array<HashMap<Int64, Array<Byte>>> = [
        HashMap<Int64, Array<Byte>>(), HashMap<Int64, Array<Byte>>(), HashMap<Int64, Array<Byte>>()
    ]
    private var handshakeDone: Bool = false
    private var closed: Bool = false
    private var lastError: String = ""
    private var transportParams: Array<Byte> = Array<Byte>(0, repeat: 0)
    private let streams: HashMap<Int64, QuicStreamState> = HashMap<Int64, QuicStreamState>()
    private var nextBidiStream: Int64 = 0
    private var nextUniStream: Int64 = 2
    private var connConsumed: Int64 = 0
    private var connMaxSent: Int64 = 0
    private let lock: Mutex = Mutex()
    // 两层锁：recvMux 只串行「收」（含 recvBuf / Salamander / gecko 的每连接状态），
    // lock 只保护「解密 / 发送 / 连接状态」。收侧的 receiveFrom 会阻塞到 receiveTimeout，
    // 把它留在 lock 里，出站线程的 WriteStream/ReadStream 就得排队等它。
    private let recvMux: Mutex = Mutex()
    // 事件唤醒（取代 2ms 轮询）：流有新数据/FIN 时叫醒 hy2 上层的读等待。
    private let recvWake: Wakeup = Wakeup()
    // 发送队列腾空时叫醒被背压挡住的写线程。
    private let sendWake: Wakeup = Wakeup()
    private var pendingFrameBytes: Int64 = 0
    private var lastRecvMs: Int64 = 0
    private var ackPending2: Bool = false
    private var lastAckSentMs: Int64 = 0
    // PTO（RFC 9002 §6.2）：计时基准取 sent 里最老未确认 ack-eliciting 包的发送时刻，
    // 不依赖 largestAcked，所以「一个 ACK 都没回来」也能起算；ptoCount 是连续探测次数（退避指数），
    // 收到任何 ACK 即归零。
    private var ptoCount: Int64 = 0
    // 应用层上行发送限速（Hysteria2 客户端带宽配置）；0 表示不限速。
    private var sendRateBps: Int64 = 0
    private var rateTokens: Float64 = 0.0
    private var rateLastMs: Int64 = 0
    private var rateBlocked: Bool = false
    // 对端（服务端）通告的 max_datagram_frame_size；0＝对端没带这个参数。
    private var peerDatagramMax: Int64 = 0
    private let newUni: ArrayList<Int64> = ArrayList<Int64>()
    // 复用接收缓冲池：一轮最多 512 个数据报，按槽位收包后整批处理完再复用，
    // 避免每个 UDP 数据报复制出一份新数组（8 流下行实测这是最大的分配源）。
    private let recvSlots: ArrayList<Array<Byte>> = allocRecvSlots()
    private let recvBatch: ArrayList<Array<Byte>> = ArrayList<Array<Byte>>()
    private let recvLens: ArrayList<Int64> = ArrayList<Int64>()
    // 复用短包解密明文缓冲：handlePacket 内必须把帧数据拷入自有队列后才能复用。
    private let decPlain: Array<Byte> = Array<Byte>(65535, repeat: 0)
    private let shortScratch: ShortPacket = ShortPacket()
    private let framePool: ArrayList<QuicFrame> = ArrayList<QuicFrame>()
    private let framesOut: ArrayList<QuicFrame> = ArrayList<QuicFrame>()
    private let fastIds: Array<Int64> = Array<Int64>(8, repeat: 0)
    private let fastOffs: Array<Int64> = Array<Int64>(8, repeat: 0)
    private let fastDataOffs: Array<Int64> = Array<Int64>(8, repeat: 0)
    private let fastLens: Array<Int64> = Array<Int64>(8, repeat: 0)
    private let fastFins: Array<Bool> = Array<Bool>(8, repeat: false)
    private let varintTmp: Array<Int64> = Array<Int64>(2, repeat: 0)
    // 复用短包封装输出缓冲：SendTo 同步完成后可立刻复用。
    private let sendBuf: Array<Byte> = Array<Byte>(1500, repeat: 0)

    public init(options: QuicClientOptions) {
        this.options = options
    }

    public func LastError(): String {
        return lastError
    }

    public func IsHandshakeDone(): Bool {
        return handshakeDone
    }

    public func IsClosed(): Bool {
        lock.lock()
        try {
            if (closed) {
                return true
            }
            // 服务端 10s keepalive + 30s idle；15s 无任何数据报即视为失效，触发适配层重连。
            if (lastRecvMs > 0 && DateTime.now().toUnixTimeStamp().toMilliseconds() - lastRecvMs > 15000) {
                closed = true
                return true
            }
            return false
        } finally {
            lock.unlock()
        }
    }

    public func DcidLen(): Int64 {
        return dcid.size
    }

    @OverflowWrapping
    public func Dial(server: IPSocketAddress): Option<Exception> {
        serverAddr = server
        var random = Array<Byte>(16, repeat: 0)
        for (i in 0..16) {
            random[i] = UInt8((DateTime.now().toUnixTimeStamp().toMilliseconds() + i * 37) & 0xff)
        }
        // 随机化：OpenSSL RAND_bytes 未直接暴露，用时间+地址混合初值后 SHA256 扩展。
        let seed = ArrayList<Byte>()
        let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
        var x: UInt64 = UInt64(now) ^ UInt64(server.port)
        var i: Int64 = 0
        while (i < 32) {
            x = x * 6364136223846793005 + 1442695040888963407
            seed.add(UInt8((x >> 33) & 0xff))
            i += 1
        }
        var firstDcid: Array<Byte>
        try {
            scid = cryptoRand(8)
            firstDcid = cryptoRand(8)
        } catch (_: Exception) {
            scid = blake2b(seed.toArray(), 8)
            firstDcid = blake2b(seed.toArray(), 8)
        }
        recvDcidLen = scid.size
        dcid = firstDcid
        initialKeys = Some(InitialClientKeys(firstDcid))
        serverInitialKeys = Some(InitialServerKeys(firstDcid))
        if (options.brutalRateBps > 0) {
            congestion.ConfigureBrutal(options.brutalRateBps)
            setSendRateLocked(options.brutalRateBps)
        }
        let tlsClient = QuicTlsClient(options.serverName, options.alpn, options.verify)
        if (!tlsClient.Valid()) {
            lastError = "tls bridge init failed"
            return Some(Exception(lastError))
        }
        tls = Some(tlsClient)
        let params = TransportParams()
        params.maxIdleTimeoutMs = options.idleTimeoutMs
        params.initialMaxData = UInt64(AppConnWindow)
        params.initialMaxStreamDataBidiLocal = UInt64(AppStreamWindow)
        params.initialMaxStreamDataBidiRemote = UInt64(AppStreamWindow)
        params.initialMaxStreamDataUni = UInt64(AppStreamWindow)
        params.initialSourceConnectionId = scid
        transportParams = params.Encode()
        if (!tlsClient.SetTransportParams(transportParams)) {
            lastError = "transport params rejected"
            return Some(Exception(lastError))
        }
        let bindHost = if (server.address.toString().contains(":")) { "::" } else { "0.0.0.0" }
        let (sOpt, sErr) = PosixUdp.Bind(IPSocketAddress(IPAddress.parse(bindHost), UInt16(0)))
        if (sOpt.isNone()) {
            let e = sErr.getOrThrow()
            lastError = "udp socket: ${e.message}"
            return Some(e)
        }
        sock = sOpt
        if (tlsClient.Handshake() < 0) {
            lastError = "tls handshake: ${tlsClient.LastError()}"
            return Some(Exception(lastError))
        }
        let ch = tlsClient.TakeCrypto()
        if (ch.size > 0) {
            cryptoSendOffset[0] = 0
            sendCrypto(0, ch)
        }
        sendPending(0, true)
        let deadline = now + options.handshakeTimeoutMs
        while (!handshakeDone && DateTime.now().toUnixTimeStamp().toMilliseconds() < deadline && !closed) {
            // 逐包推进（limit=1）：服务端 Initial 里解出的握手密钥必须马上 pumpTls 装上，
            // 同一批的后续 Handshake 包才解得开。攒批握手会永久停在第一轮 flight（实测）。
            drive(1, true, 50)
        }
        if (!handshakeDone) {
            lastError = if (lastError != "") { lastError } else { "handshake timeout" }
            return Some(Exception(lastError))
        }
        return None
    }

    public func SetBrutalRate(rateBps: Int64): Unit {
        lock.lock()
        try {
            if (rateBps > 0) {
                congestion.ConfigureBrutal(rateBps)
            } else {
                congestion.DisableBrutal()
            }
            setSendRateLocked(rateBps)
        } finally {
            lock.unlock()
        }
    }

    public func SetSendRateBps(bps: Int64): Unit {
        lock.lock()
        try {
            setSendRateLocked(bps)
        } finally {
            lock.unlock()
        }
    }

    // 调用方须持有 lock。
    private func setSendRateLocked(bps: Int64): Unit {
        if (bps != sendRateBps) {
            sendRateBps = bps
            rateTokens = 0.0
            rateLastMs = 0
        }
    }

    // 调用方须持有 lock（sendPending 路径）。与服务端 QuicServerConn.rateAllow 同口径。
    private func rateAllow(n: Int64): Bool {
        if (sendRateBps <= 0) {
            return true
        }
        let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
        var burst = Float64(sendRateBps) / 50.0
        if (burst < 16384.0) {
            burst = 16384.0
        }
        if (rateLastMs == 0) {
            rateLastMs = now
            rateTokens = burst
        } else if (now > rateLastMs) {
            rateTokens += Float64(sendRateBps) * Float64(now - rateLastMs) / 1000.0
            if (rateTokens > burst) {
                rateTokens = burst
            }
            rateLastMs = now
        }
        let need = Float64(n)
        if (rateTokens >= need) {
            rateTokens -= need
            return true
        }
        if (need > burst) {
            // 单帧超过桶容量时放行并记欠账，避免永久阻塞。
            rateTokens -= need
            return true
        }
        return false
    }

    public func SetServer(addr: IPSocketAddress): Unit {
        serverAddr = addr
    }

    public func Close(): Unit {
        lock.lock()
        try {
            closed = true
            if (let Some(s) <- sock) {
                s.Close()
                sock = None
            }
            if (let Some(t) <- tls) {
                t.Close()
                tls = None
            }
        } finally {
            lock.unlock()
        }
        // 关闭后让阻塞在读侧的线程立刻退出，而不是各自睡满 2ms。
        recvWake.signal()
        sendWake.signal()
    }


    private var saltCounter: UInt64 = 0
    private var geckoMsgId: UInt8 = 0
    private let geckoAssembler: GeckoAssembler = GeckoAssembler()
    private let congestion: Congestion = Congestion()

    @OverflowWrapping
    func sendUdpRange(data: Array<Byte>, len: Int64): Unit {
        if (options.obfsPassword.size == 0) {
            if (let Some(s) <- sock) {
                if (!s.SendToRange(serverAddr, data, len)) {
                    lastError = "udp send failed"
                }
            }
            return
        }
        sendUdp(data[0..len])
    }

    func sendUdp(packet: Array<Byte>): Unit {
        if (options.obfsPassword.size == 0) {
            if (let Some(s) <- sock) {
                if (!s.SendTo(serverAddr, packet)) {
                    lastError = "udp send failed"
                }
            }
            return
        }
        var wires = ArrayList<Array<Byte>>()
        saltCounter += 1
        let seed = ArrayList<Byte>()
        let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
        var x = UInt64(now) ^ (saltCounter * 6364136223846793005)
        var i: Int64 = 0
        while (i < 64) {
            x = x * 2862933555777941757 + 3037000493
            seed.add(UInt8((x >> 29) & 0xff))
            i += 1
        }
        if (options.obfsType == "gecko" && packet.size > 0 && (packet[0] & 0x80) != 0) {
            geckoMsgId += 1
            let fragments = GeckoFragment(packet, geckoMsgId, options.geckoMinPacket,
                options.geckoMaxPacket, 8, seed.toArray())
            var fi: Int64 = 0
            for (frag in fragments) {
                let saltInput = ArrayList<Byte>()
                for (b in seed.toArray()) {
                    saltInput.add(b)
                }
                saltInput.add(UInt8(fi & 0xff))
                let salt = blake2b(saltInput.toArray(), 8)
                wires.add(SalamanderSeal(options.obfsPassword, frag, salt))
                fi += 1
            }
        } else {
            let salt = blake2b(seed.toArray(), 8)
            wires.add(SalamanderSeal(options.obfsPassword, packet, salt))
        }
        if (let Some(s) <- sock) {
            for (wire in wires) {
                if (!s.SendTo(serverAddr, wire)) {
                    lastError = "udp send failed"
                    break
                }
            }
        }
    }

    // RFC 5705 / TLS 1.3 exporter（TUIC v5 token 用）。
    public func AcceptUniStream(): Option<Int64> {
        lock.lock()
        try {
            if (newUni.size > 0) {
                return Some(newUni.remove(at: 0))
            }
            return None
        } finally {
            lock.unlock()
        }
    }

    public func ExportKeyingMaterial(label: Array<Byte>, context: Array<Byte>,
        length: Int64): Option<Array<Byte>> {
        // tls 由收包线程在锁内改写，快照后在锁外做导出（叶锁不嵌套）。
        lock.lock()
        let t = this.tls
        lock.unlock()
        match (t) {
            case Some(x) => return x.ExportKeyingMaterial(label, context, length)
            case None => return None
        }
    }

    // SendDatagram / TakeDatagrams 与 spawn 出去的 Poll 线程（hysteria2/tuic 客户端）
    // 共享 pendingFrames/inboundDatagrams，必须与其余公开入口一样持锁：
    // 一边 add 一边 iterate+clear 会让 size 与 backing buffer 脱节（IndexOutOfBounds/段错误）。
    // Go 侧对应 quic-go datagram_queue.go 的 sendMx/rcvMx。
    // 只取 0x20（max_datagram_frame_size）：客户端其余对端传输参数本实现不消费。
    private func parsePeerDatagramMax(pp: Array<Byte>): Unit {
        var pos: Int64 = 0
        while (pos < pp.size) {
            let idOpt = ReadVarint(pp, pos)
            if (idOpt.isNone()) { break }
            let (pid, p1) = idOpt.getOrThrow()
            let lenOpt = ReadVarint(pp, p1)
            if (lenOpt.isNone()) { break }
            let (plen, p2) = lenOpt.getOrThrow()
            let end = p2 + Int64(plen)
            if (end > pp.size) { break }
            if (pid == 0x20) {
                if (let Some((v, _)) <- ReadVarint(pp, p2)) {
                    peerDatagramMax = Int64(v)
                }
                return
            }
            pos = end
        }
    }

    // 对端通告的 max_datagram_frame_size；0＝对端没带这个参数。
    public func PeerMaxDatagramFrameSize(): Int64 {
        lock.lock()
        try {
            return peerDatagramMax
        } finally {
            lock.unlock()
        }
    }

    public func SendDatagram(payload: Array<Byte>): Bool {
        lock.lock()
        try {
            if (closed || appWrite.isNone()) {
                return false
            }
            enqueueFrame(2, EncodeDatagramFrame(payload, true))
            sendPending(2, false)
            return true
        } finally {
            lock.unlock()
        }
    }

    public func TakeDatagrams(): ArrayList<Array<Byte>> {
        lock.lock()
        try {
            let out = ArrayList<Array<Byte>>()
            for (d in inboundDatagrams) {
                out.add(d)
            }
            inboundDatagrams.clear()
            return out
        } finally {
            lock.unlock()
        }
    }

    // Cangjie 的 arr[a..b] 是别名视图而非复制（实测改 a[0] 后 s[0] 同步变）。
    // 收包侧所有数据报共用 recvBuf，所以入 batch 前必须逐字节复制，否则后一次
    // receiveFrom 会覆写前面已收的数据报。
    private func copyBytes(v: Array<Byte>): Array<Byte> {
        let out = Array<Byte>(Int64(v.size), repeat: 0)
        out[0..Int64(v.size)] = v[0..Int64(v.size)]
        return out
    }

    // 收包阶段：UDP 收取 + obfs 解封 + gecko 重组，把完整 QUIC 数据报塞进 batch。
    // 调用方必须已持 recvMux（recvBuf / Salamander / geckoAssembler 都由这份锁保护），
    // 但不得持状态锁——这段会阻塞到 receiveTimeout。
    // 返回收到的 UDP 数据报个数（含解封失败、gecko 未组齐的包）：旧 Poll 的 drained 就是这个口径，
    // 且 lastRecvMs 也要由「收到包」而非「组出完整数据报」驱动，否则 gecko 分片期会被误判空闲。
    private func receiveLocked(batch: ArrayList<Array<Byte>>, lens: ArrayList<Int64>,
        limit: Int64, firstTimeoutMs: Int64): Int64 {
        var recv: Int64 = 0
        let so = peekSock()
        if (let Some(s) <- so) {
            var slotIdx: Int64 = 0
            var waitMs = firstTimeoutMs
            while (Int64(batch.size) < limit) {
                let slot = recvSlots[slotIdx]
                slotIdx += 1
                if (let Some(n) <- s.Receive(slot, waitMs)) {
                    if (n <= 0) {
                        return recv
                    }
                    waitMs = 0
                    recv += 1
                    if (options.obfsPassword.size > 0) {
                        let raw = slot[0..n]
                        if (let Some(opened) <- SalamanderOpen(options.obfsPassword, raw)) {
                            if (options.obfsType == "gecko" && opened.size > 0 && (opened[0] & 0x80) != 0) {
                                let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
                                if (let Some(full) <- geckoAssembler.Accept(opened, now)) {
                                    batch.add(full)
                                    lens.add(Int64(full.size))
                                }
                            } else {
                                batch.add(opened)
                                lens.add(Int64(opened.size))
                            }
                        }
                        continue
                    }
                    if (options.obfsType == "gecko" && n > 0 && (slot[0] & 0x80) != 0) {
                        let raw = slot[0..n]
                        let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
                        if (let Some(full) <- geckoAssembler.Accept(raw, now)) {
                            batch.add(full)
                            lens.add(Int64(full.size))
                        }
                        continue
                    }
                    batch.add(slot)
                    lens.add(n)
                } else {
                    return recv
                }
            }
        }
        return recv
    }

    // 解析一个 UDP 数据报内可能合并的多个 QUIC 包。
    private func processDatagram(data: Array<Byte>, payloadSize: Int64): Unit {
        var pos: Int64 = 0
        while (pos < payloadSize && !closed) {
            let first = data[pos]
            if ((first & 0x80) == 0) {
                if (let Some(k) <- appRead) {
                    if (OpenShortPacketAtIntoOut(data, pos, payloadSize, recvDcidLen, k,
                        spaces[2].largestReceived, decPlain, shortScratch)) {
                        if (handleShortFast(decPlain, shortScratch.plainLen, shortScratch.packetNumber)) {
                            return
                        }
                        handlePacket(2, decPlain[0..shortScratch.plainLen], shortScratch.packetNumber)
                        return
                    }
                    let lengths = [recvDcidLen, 0, 4, 8, 12, 16, 20]
                    var decodedPn: Option<Int64> = None
                    var decodedFrames: Array<Byte> = Array<Byte>(0, repeat: 0)
                    var usedLen = recvDcidLen
                    for (lenTry in lengths) {
                        let (pp, ee) = OpenShortPacketAtInto(data, pos, payloadSize, lenTry, k,
                            spaces[2].largestReceived, decPlain)
                        if (ee.isNone()) {
                            decodedPn = Some(pp.packetNumber)
                            decodedFrames = pp.frames
                            usedLen = lenTry
                            break
                        }
                        if (appReadSecret.size > 0) {
                            let nextReadSecret = ExpandLabel(appReadSecret, "quic ku", 32)
                            let nextRead = phaseKeys(nextReadSecret, appReadHp)
                            let (p2, e2) = OpenShortPacketAtInto(data, pos, payloadSize, lenTry, nextRead,
                                spaces[2].largestReceived, decPlain)
                            if (e2.isNone()) {
                                appReadSecret = nextReadSecret
                                appRead = Some(nextRead)
                                readKeyPhase = !readKeyPhase
                                if (appWriteSecret.size > 0) {
                                    appWriteSecret = ExpandLabel(appWriteSecret, "quic ku", 32)
                                    appWrite = Some(phaseKeys(appWriteSecret, appWriteHp))
                                    writeKeyPhase = !writeKeyPhase
                                }
                                decodedPn = Some(p2.packetNumber)
                                decodedFrames = p2.frames
                                usedLen = lenTry
                                break
                            }
                        }
                    }
                    if (decodedPn.isSome()) {
                        recvDcidLen = usedLen
                        let rpn = decodedPn.getOrThrow()
                        handlePacket(2, decodedFrames, rpn)
                        return
                    }
                    let (p1, e1) = OpenShortPacketAtInto(data, pos, payloadSize, recvDcidLen, k,
                        spaces[2].largestReceived, decPlain)
                    lastError = e1.getOrThrow().message
                    return
                }
                return
            }
            if (payloadSize - pos < 7) {
                return
            }
            let version = (UInt32(data[pos + 1]) << 24) | (UInt32(data[pos + 2]) << 16) |
                (UInt32(data[pos + 3]) << 8) | UInt32(data[pos + 4])
            let typeBits = (first >> 4) & 0x03
            var p = pos + 5
            let dcidLen = Int64(data[p]); p += 1
            if (p + dcidLen > payloadSize) { return }
            let packetDcid = data[p..p + dcidLen]; p += dcidLen
            let scidLen = Int64(data[p]); p += 1
            if (p + scidLen > payloadSize) { return }
            let packetScid = data[p..p + scidLen]; p += scidLen
            if (version == 0) {
                lastError = "version negotiation not supported"
                return
            }
            if (typeBits == 3) {
                // Retry：token 到包尾前 16B 完整性标签；记录并重发 Initial。
                if (payloadSize - p < 16) { return }
                let token = data[p..payloadSize - 16]
                if (packetScid.size > 0) {
                    dcid = CopyBytes(packetScid)
                }
                // 重新派生 Initial 密钥并使用 Retry token。
                initialKeys = Some(InitialClientKeys(dcid))
                serverInitialKeys = Some(InitialServerKeys(dcid))
                sendInitialWithToken(token)
                return
            }
            if (typeBits == 0) {
                let tokenLenOpt = ReadVarint(data, p)
                if (tokenLenOpt.isNone()) { return }
                let (tokenLen, p1) = tokenLenOpt.getOrThrow()
                p = p1 + Int64(tokenLen)
            }
            let lenOpt = ReadVarint(data, p)
            if (lenOpt.isNone()) { return }
            let (payloadLen, p2) = lenOpt.getOrThrow()
            p = p2
            let end = p + Int64(payloadLen)
            if (end > payloadSize) { return }
            if (typeBits == 2) {
                if (let Some(k) <- hsRead) {
                    let (hp, err) = OpenLongPacket(data[pos..end], k, spaces[1].largestReceived)
                    if (err.isSome()) {
                        lastError = err.getOrThrow().message
                        return
                    }
                    // 服务端 SCID（可能为空）成为后续 DCID
                    dcid = hp.scid
                    handlePacket(1, hp.frames, hp.packetNumber)
                }
            } else if (typeBits == 0) {
                if (let Some(k) <- serverInitialKeys) {
                    let (hp, err) = OpenLongPacket(data[pos..end], k, spaces[0].largestReceived)
                    if (err.isSome()) {
                        lastError = err.getOrThrow().message
                        return
                    }
                    dcid = hp.scid
                    handlePacket(0, hp.frames, hp.packetNumber)
                }
            }
            pos = end
        }
    }

    private func onStreamFrameData(streamId: Int64, offset: Int64, fin: Bool, data: Array<Byte>): Unit {
        onStreamFrameDataRange(streamId, offset, fin, data, 0, Int64(data.size))
    }

    private func onStreamFrameDataRange(streamId: Int64, offset: Int64, fin: Bool,
        src: Array<Byte>, srcOff: Int64, srcLen: Int64): Unit {
                let st = streamState(streamId)
                if (!st.seenAny) {
                    st.seenAny = true
                    // 服务端发起的单向流（TUIC quic-relay 的 UDP 回包）
                    if ((streamId & 0x3) == 3) {
                        lock.lock()
                        try { newUni.add(streamId) } finally { lock.unlock() }
                    }
                }
                if (st.closed) {
                    return
                }
                var start: Int64 = 0
                if (offset < st.recvOffset) {
                    start = st.recvOffset - offset
                }
                if (start < srcLen) {
                    let abs = offset + start
                    let avail = srcLen - start
                    let from = srcOff + start
                    if (abs > st.recvOffset) {
                        if (let Some(exist) <- st.pending.get(abs)) {
                            if (avail > exist.size) {
                                st.pending.add(abs, CopyBytesRange(src, from, avail))
                            }
                        } else {
                            st.pending.add(abs, CopyBytesRange(src, from, avail))
                        }
                    } else {
                        st.data.AddRange(src, from, avail)
                        st.recvOffset = abs + avail
                        var advanced = true
                        while (advanced) {
                            advanced = false
                            if (let Some(next) <- st.pending.remove(st.recvOffset)) {
                                st.data.Add(next)
                                st.recvOffset += next.size
                                advanced = true
                            } else {
                                var bestKey: Int64 = -1
                                var bestEnd: Int64 = -1
                                for ((k, v) in st.pending) {
                                    if (k < st.recvOffset && k + v.size > st.recvOffset && k + v.size > bestEnd) {
                                        bestKey = k
                                        bestEnd = k + v.size
                                    }
                                }
                                if (bestKey >= 0) {
                                    if (let Some(v) <- st.pending.remove(bestKey)) {
                                        let useOff = st.recvOffset - bestKey
                                        st.data.AddRange(v, useOff, Int64(v.size) - useOff)
                                        st.recvOffset = bestEnd
                                        advanced = true
                                    }
                                }
                            }
                        }
                        if (st.finOffset >= 0 && st.recvOffset >= st.finOffset) {
                            st.fin = true
                        }
                    }
                }
                if (fin) {
                    let fo = offset + srcLen
                    if (fo > st.finOffset) {
                        st.finOffset = fo
                    }
                    if (st.recvOffset >= st.finOffset) {
                        st.fin = true
                    }
                }
    }

    // 解密缓冲区上的纯 STREAM 快速路径：不切 payload 数组、不分配帧对象。
    // 非纯 STREAM 包返回 false，交给 handlePacket 走通用解帧。
    private func handleShortFast(plain: Array<Byte>, len: Int64, pn: Int64): Bool {
        if (spaces[2].Contains(pn)) {
            return true
        }
        if (len <= 0) {
            return false
        }
        let fc = TryParseStreamFrames(plain, len, fastIds, fastOffs, fastDataOffs, fastLens, fastFins, varintTmp)
        if (fc < 0) {
            return false
        }
        var fi: Int64 = 0
        while (fi < fc) {
            onStreamFrameDataRange(fastIds[fi], fastOffs[fi], fastFins[fi], plain,
                fastDataOffs[fi], fastLens[fi])
            fi += 1
        }
        spaces[2].MarkReceived(pn)
        spaces[2].ackElicitingPending = true
        ackPending2 = true
        if (pendingFrames[2].size > 0) {
            sendPending(2, false)
        }
        recvWake.signal()
        return true
    }

    private func handlePacket(level: Int64, payload: Array<Byte>, pn: Int64): Unit {
        if (spaces[level].Contains(pn)) {
            return
        }
        if (level == 2 && payload.size > 0) {
            let fc = TryParseStreamFrames(payload, Int64(payload.size), fastIds, fastOffs,
                fastDataOffs, fastLens, fastFins, varintTmp)
            if (fc >= 0) {
                var fi: Int64 = 0
                while (fi < fc) {
                    onStreamFrameDataRange(fastIds[fi], fastOffs[fi], fastFins[fi], payload,
                        fastDataOffs[fi], fastLens[fi])
                    fi += 1
                }
                spaces[2].MarkReceived(pn)
                spaces[2].ackElicitingPending = true
                ackPending2 = true
                if (pendingFrames[2].size > 0) {
                    sendPending(2, false)
                }
                recvWake.signal()
                return
            }
        }
        let frames = framesOut
        let err = DecodeFramesPool(payload, framePool, frames)
        if (err.isSome() && frames.size == 0) {
            // 无法解析的数据包不能确认；等待对端重传，避免 ACK 后出现不可恢复缺口。
            if (pn > spaces[level].largestReceived) {
                spaces[level].largestReceived = pn
            }
            return
        }
        var ackEliciting = false
        var wakeNeeded = false
        try {
        for (f in frames) {
            if (f.kind == FramePadding || f.kind == FrameAck || f.kind == FrameAckEcn) {
                if (f.kind == FrameAck || f.kind == FrameAckEcn) {
                    let now = NowUs()
                    let (acked, rtt, _) = spaces[level].AckInFlight(f.ackRanges, now)
                    if (acked > 0) {
                        congestion.OnAck(acked, rtt)
                    }
                    // 收到任何 ACK 都说明对端还在：PTO 退避归零。
                    ptoCount = 0
                }
                continue
            }
            ackEliciting = true
            if (f.kind == FrameCrypto) {
                feedCrypto(level, f.offset, CopyBytes(f.data))
            } else if (f.kind == FrameConnectionClose || f.kind == FrameConnectionCloseApp) {
                lastError = "connection closed by peer: ${f.reason}"
                closed = true
                recvWake.signal()
                return
            } else if (f.kind == FrameHandshakeDone) {
                handshakeDone = true
            } else if (f.kind == FrameNewConnectionId) {
                // 保持握手期服务端 SCID 作为 DCID；服务端必须接受原 CID。
                // 不切换可避免对端/解析异常导致 DCID 被改写成无效值。
            } else if (f.kind >= FrameStream && f.kind <= 0x0f) {
                onStreamFrameData(f.streamId, f.offset, f.fin, f.data)
                wakeNeeded = true
            } else if (f.kind == FrameDatagram || f.kind == FrameDatagramLen) {
                inboundDatagrams.add(CopyBytes(f.data))
                wakeNeeded = true
            } else if (f.kind == FrameStreamDataBlocked) {
                // 窗口更新可能丢包；对端报阻塞时按当前消费量补发更高的上限。
                let st = streamState(f.streamId)
                let limit = st.consumed + AppStreamWindow
                if (limit > st.maxSent) {
                    st.maxSent = limit
                    enqueueFrame(2, EncodeMaxStreamDataFrame(f.streamId, UInt64(limit)))
                }
            } else if (f.kind == FrameDataBlocked) {
                let limit = connConsumed + AppConnWindow
                if (limit > connMaxSent) {
                    connMaxSent = limit
                    enqueueFrame(2, EncodeVarintFrame(FrameMaxData, UInt64(limit)))
                }
            }
        }
        } catch (_: Exception) {
            // 处理异常时不确认该 PN，等对端重传。
            return
        }
        spaces[level].MarkReceived(pn)
        spaces[level].ackElicitingPending = true
        if (level < 2) {
            // 仅对 ack-eliciting（如 CRYPTO）握手包回 ACK，避免 ACK 乒乓。
            if (ackEliciting) { sendPending(level, false) }
        } else {
            if (ackEliciting) {
                ackPending2 = true
            }
            if (pendingFrames[2].size > 0) {
                // 控制帧（MAX_DATA/MAX_STREAM_DATA 等）需要尽快发出。
                sendPending(2, false)
            }
        }
        // 只在本包真带来流数据 / 新数据报 / 关闭时叫醒读侧；纯 ACK 包不唤醒，
        // 否则上传方向上读侧会被持续的 ACK 事件拖着空转。
        if (wakeNeeded || ackEliciting) {
            recvWake.signal()
        }
    }

    // 乱序 CRYPTO：只追加连续部分；重复/重叠字节丢弃。
    private func feedCrypto(level: Int64, offset: Int64, data: Array<Byte>): Unit {
        if (offset < cryptoRecvOffset[level]) {
            let skip = cryptoRecvOffset[level] - offset
            if (skip >= data.size) {
                return
            }
            cryptoPending[level].add(offset, data[skip..data.size])
        } else {
            cryptoPending[level].add(offset, data)
        }
        // 按序拼接并喂给 TLS
        while (true) {
            let want = cryptoRecvOffset[level]
            let chunkOpt = cryptoPending[level].remove(want)
            if (chunkOpt.isNone()) {
                break
            }
            let chunk = chunkOpt.getOrThrow()
            for (b in chunk) {
                cryptoRecv[level].add(b)
            }
            cryptoRecvOffset[level] = want + chunk.size
            if (let Some(t) <- tls) {
                let fr = t.Feed(chunk)
                if (fr < 0) {
                    lastError = "tls feed: ${t.LastError()}"
                    return
                }
            }
        }
    }

    public let inboundDatagrams: ArrayList<Array<Byte>> = ArrayList<Array<Byte>>()

    // 从 TLS 拉取新密钥、待发送握手数据，并推进握手。
    private func pumpTls(): Unit {
        if (let Some(t) <- tls) {
            for (sec in t.TakeSecrets()) {
                installSecret(sec.level, sec.direction, sec.data)
            }
            let out = t.TakeCrypto()
            if (out.size > 0) {
                // 选择当前可用的最高写保护级别
                var level: Int64 = 0
                if (hsWrite.isSome()) {
                    level = 1
                }
                sendCrypto(level, out)
                sendPending(level, false)
            }
            if (t.IsDone() && !handshakeDone) {
                handshakeDone = true
                if (let Some(pp) <- t.TakePeerTransportParams()) {
                    parsePeerDatagramMax(pp)
                }
                sendPending(2, false)
            }
            let alert = t.AlertCode()
            if (alert != 0) {
                lastError = "tls alert ${alert}"
            }
        }
    }

    private func phaseKeys(secret: Array<Byte>, hp: Array<Byte>): PacketKeys {
        return PacketKeys(ExpandLabel(secret, "quic key", 16), ExpandLabel(secret, "quic iv", 12), hp)
    }

    private func installSecret(level: UInt32, direction: UInt32, secret: Array<Byte>): Unit {
        // OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE=2, APPLICATION=3
        let keys = KeysFromSecret(secret)
        if (level == 2) {
            if (direction == 0) {
                hsRead = Some(keys)
            } else {
                hsWrite = Some(keys)
            }
        } else if (level == 3) {
            if (direction == 0) {
                appRead = Some(keys)
                appReadSecret = secret
                appReadHp = keys.hp
            } else {
                appWrite = Some(keys)
                appWriteSecret = secret
                appWriteHp = keys.hp
            }
        }
    }

    private func enqueueFrame(level: Int64, frame: Array<Byte>): Unit {
        pendingFrames[level].add(frame)
        if (level == 2) {
            pendingFrameBytes += Int64(frame.size)
        }
    }

    private func sendCrypto(level: Int64, data: Array<Byte>): Unit {
        let frames = EncodeCryptoFrame(cryptoSendOffset[level], data)
        cryptoSendOffset[level] += data.size
        enqueueFrame(level, frames)
    }

    private let pendingFrames: Array<ArrayList<Array<Byte>>> = [
        ArrayList<Array<Byte>>(), ArrayList<Array<Byte>>(), ArrayList<Array<Byte>>()
    ]

    private func inflightBytes(): Int64 {
        var total: Int64 = 0
        for (space in spaces) {
            for ((_, sp) in space.sent) {
                total += sp.size
            }
        }
        return total
    }

    private func sendPending(level: Int64, padInitial: Bool): Unit {
        sendPending(level, padInitial, 0)
    }

    private func sendPending(level: Int64, padInitial: Bool, probeBudget: Int64): Unit {
        rateBlocked = false
        if (level == 0 && initialKeys.isNone()) {
            return
        }
        if (level == 1 && hsWrite.isNone()) {
            return
        }
        if (level == 2 && appWrite.isNone()) {
            return
        }
        let space = spaces[level]
        // ACK 只进本批第一个包
        var hasAck = false
        var ackBytes = Array<Byte>(0, repeat: 0)
        if ((level < 2 || ackPending2) && space.ackRanges.size > 0) {
            if (let Some(ack) <- space.BuildAckFrame(UInt64(0), false)) {
                ackBytes = ack
                hasAck = true
            }
        }
        // 旧实现把 ACK + 全部待发帧拼成一个包，且拼接长度超窗时整体 early-return（帧全留在队列）。
        // 队列越长越发不出去，inflight=0 也一样拒——应用侧一次大块写就把连接冻死
        // （实测入站停在 32768B、blocked=45、pend=13、sent=8），ACK 同批构造所以一并饿死。
        // 现在按包切分：一次调用在窗口允许范围内连续发多包，剩下的留队列等 ACK 释放窗口。
        let queue = pendingFrames[level]
        var inflight = inflightBytes()
        var first = true
        // 队列消费游标：只在整轮末尾出队一次。旧实现每发一包就把剩余队列整份重建，
        // 8MB 上传按 1024B 切帧 ≈ 8192 帧 × 逐包重建 ⇒ O(n²)，实测上行塌到 0.8 MB/s。
        var head: Int64 = 0
        var probesLeft = probeBudget
        while (true) {
            // 常见路径：1-RTT 单帧、无需捎带 ACK。直接拿队列里的帧去封包，
            // 省掉 PacketBuf(1200) 的分配与一次整帧复制，也让 SentPacket 只引用原帧数组。
            if (level == 2 && first && ackBytes.size == 0 && head < Int64(queue.size)) {
                let single = queue[head]
                let nextFits = head + 1 < Int64(queue.size) &&
                    Int64(single.size) + Int64(queue[head + 1].size) <= QuicMaxPacketBytes
                if (!nextFits && Int64(single.size) <= QuicMaxPacketBytes) {
                    if (!congestion.CanSend(inflight, Int64(single.size) + 64)) {
                        if (probesLeft <= 0) { break }
                        probesLeft -= 1
                    }
                    let singleLen = Int64(single.size)
                    if (sendRateBps > 0 && singleLen > 0 && (single[0] & 0xF8) == 0x08 &&
                        !rateAllow(singleLen)) {
                        rateBlocked = true
                        break
                    }
                    let pn = space.NextPacketNumber()
                    var plen: Int64 = 0
                    if (let Some(k) <- appWrite) {
                        plen = SealShortPacketFromInto(dcid, pn, single, 0, singleLen, k,
                            writeKeyPhase, sendBuf)
                    }
                    if (plen <= 0) { break }
                    head += 1
                    space.sent.add(pn, SentPacket(pn, NowUs(), true, plen, single))
                    inflight += plen
                    sendUdpRange(sendBuf, plen)
                    first = false
                    if (head >= Int64(queue.size)) { break }
                    continue
                }
            }
            let pb = PacketBuf(QuicMaxPacketBytes)
            if (first) {
                pb.putAll(ackBytes)
            }
            var hasData = false
            var taken: Int64 = 0
            var rateBytes: Int64 = 0
            while (head + taken < Int64(queue.size)) {
                let f = queue[head + taken]
                let fsize = Int64(f.size)
                // 首帧无条件进（已编码的帧不再切分），其余按预算整帧判定，
                // 否则包会攒到 1200 + 1024，真实链路上吃 IP 分片。
                if (pb.size() > 0 && pb.size() + fsize > QuicMaxPacketBytes) {
                    break
                }
                pb.putAll(f)
                taken += 1
                hasData = true
                if (sendRateBps > 0 && fsize > 0 && (f[0] & 0xF8) == 0x08) {
                    rateBytes += fsize
                }
            }
            if (hasData && !congestion.CanSend(inflight, pb.size() + 64)) {
                // PTO 探测包必须能顶破窗口发出去：cwnd 已经占满正是它要救的场景。
                if (probesLeft <= 0) {
                    break
                }
                probesLeft -= 1
            }
            if (rateBytes > 0 && !rateAllow(rateBytes)) {
                rateBlocked = true
                break
            }
            if (level == 0 && padInitial && first) {
                // 客户端 Initial 至少 1200 字节（含 IP/UDP 由链路保证，这里按 QUIC 包）
                var overhead: Int64 = 1 + 4 + 1 + dcid.size + 1 + scid.size + 2 + 2 + 4 + 16
                var need = 1280 - overhead - pb.size()
                while (need > 0) {
                    pb.put(0)
                    need -= 1
                }
            }
            if (pb.size() == 0) {
                break
            }
            let pn = space.NextPacketNumber()
            let frames = pb.view()
            var plen: Int64 = 0
            if (level == 0) {
                if (let Some(k) <- initialKeys) {
                    let packet = SealLongPacket(0xc0, UInt32(1), dcid, scid, Array<Byte>(0, repeat: 0), pn,
                        frames, k)
                    plen = Int64(packet.size)
                    if (plen > 0) { sendUdp(packet) }
                }
            } else if (level == 1) {
                if (let Some(k) <- hsWrite) {
                    let packet = SealLongPacket(0xe0, UInt32(1), dcid, scid, Array<Byte>(0, repeat: 0), pn,
                        frames, k)
                    plen = Int64(packet.size)
                    if (plen > 0) { sendUdp(packet) }
                }
            } else {
                if (let Some(k) <- appWrite) {
                    plen = SealShortPacketFromInto(dcid, pn, frames, 0, Int64(frames.size), k,
                        writeKeyPhase, sendBuf)
                    if (plen > 0) { sendUdpRange(sendBuf, plen) }
                }
            }
            if (plen <= 0) {
                // 密钥缺失（本函数入口已各自挡过）或封装失败：不要把帧留在"已发出"的错觉里
                break
            }
            // 本包确实发出去了才推进游标：拥塞窗口挡住的那批帧必须原样留在队列里。
            head += taken
            // ACK-only 包不是 ack-eliciting：不计入在途/拥塞窗口，也不等待其 ACK。
            let ackEliciting = hasData || (padInitial && level == 0)
            if (ackEliciting) {
                space.sent.add(pn, SentPacket(pn, NowUs(), true, plen, frames))
                inflight += plen
            }
            if (level == 2 && hasAck && first) {
                lastAckSentMs = DateTime.now().toUnixTimeStamp().toMilliseconds()
                ackPending2 = false
            }
            first = false
            if (head >= Int64(queue.size)) {
                break
            }
        }
        if (level == 2 && head > 0) {
            var freed: Int64 = 0
            var fi: Int64 = 0
            while (fi < head && fi < Int64(queue.size)) {
                freed += Int64(queue[fi].size)
                fi += 1
            }
            pendingFrameBytes -= freed
            if (pendingFrameBytes < 0) { pendingFrameBytes = 0 }
            if (freed > 0) { sendWake.signal() }
        }
        dropQueued(queue, head)
    }


    public func OpenStream(): Int64 {
        lock.lock()
        try {
            let id = nextBidiStream
            nextBidiStream += 4
            // 清理久已完成/关闭的流状态，避免长连接内存增长。
            let stale = ArrayList<Int64>()
            for ((k, st) in streams) {
                if (st.closed && k < id - 8) {
                    stale.add(k)
                }
            }
            for (k in stale) {
                streams.remove(k)
            }
            return id
        } finally {
            lock.unlock()
        }
    }

    // CloseStream 释放应用已关闭流的数据缓冲；此后该流只返回 EOF。
    public func CloseStream(id: Int64): Unit {
        lock.lock()
        try {
            if (let Some(st) <- streams.get(id)) {
                // 已收未消费的字节不再需要缓冲；计入连接级消费并补发 MAX_DATA，
                // 避免多次中止后连接窗口被“占住”。
                let unread = st.recvOffset - st.consumed
                if (unread > 0) {
                    st.consumed = st.recvOffset
                    connConsumed += unread
                    if (connConsumed + AppConnWindow - connMaxSent >= AppConnWindow / 2) {
                        connMaxSent = connConsumed + AppConnWindow
                        enqueueFrame(2, EncodeVarintFrame(FrameMaxData, UInt64(connMaxSent)))
                        sendPending(2, false)
                    }
                }
                // 整体替换以释放队列/HashMap 保留的大容量。
                st.data = ByteQueue()
                st.pending = HashMap<Int64, Array<Byte>>()
                st.fin = true
                st.closed = true
            }
        } finally {
            lock.unlock()
        }
    }

    public func OpenUniStream(): Int64 {
        lock.lock()
        try {
            let id = nextUniStream
            nextUniStream += 4
            return id
        } finally {
            lock.unlock()
        }
    }

    private func streamState(id: Int64): QuicStreamState {
        if (let Some(st) <- streams.get(id)) {
            return st
        }
        let st = QuicStreamState()
        streams.add(id, st)
        return st
    }

    public func WriteStream(id: Int64, data: Array<Byte>, fin: Bool): Bool {
        lock.lock()
        try {
            if (closed || appWrite.isNone()) {
                return false
            }
            var waitRounds: Int64 = 0
            while (!closed && appWrite.isSome() && pendingFrameBytes >= MaxClientQueuedBytes) {
                lock.unlock()
                sendWake.wait(Duration.millisecond * 2)
                lock.lock()
                waitRounds += 1
                if (waitRounds > 15000) {
                    return false
                }
            }
            if (closed || appWrite.isNone()) {
                return false
            }
            let st = streamState(id)
            // 单帧只能装进一个包，整块编码出的帧一旦大于 cwnd 就永久发不出去（见 sendPending）。
            // 按 QuicMaxFrameBytes 切分，接收侧按 offset 重组，协议上等价。
            var off: Int64 = 0
            let total = Int64(data.size)
            while (off < total) {
                let take = if (total - off < QuicMaxFrameBytes) { total - off } else { QuicMaxFrameBytes }
                let last = off + take >= total
                // data[a..b] 是别名视图，EncodeStreamFrame 逐字节复制进新数组，安全
                enqueueFrame(2, EncodeStreamFrame(id, st.sendOffset, data[off..off + take], fin && last, true))
                st.sendOffset += take
                off += take
            }
            if (total == 0) {
                enqueueFrame(2, EncodeStreamFrame(id, st.sendOffset, data, fin, true))
            }
            sendPending(2, false)
            return true
        } finally {
            lock.unlock()
        }
    }

    // 把当前连续可读数据拷进调用方缓冲：热路径读侧不再为每批数据分配新数组。
    // 返回 Some(0) 表示流结束，None 表示暂无数据。
    public func ReadStreamInto(id: Int64, dst: Array<Byte>): Option<Int64> {
        lock.lock()
        try {
        if (let Some(st) <- streams.get(id)) {
            if (st.closed) {
                return Some(0)
            }
            if (st.data.Size() == 0 && !st.fin) {
                return None
            }
            let n = st.data.ReadInto(dst, 0, Int64(dst.size))
            st.consumed += n
            if (st.consumed + AppStreamWindow - st.maxSent >= AppStreamWindow / 2) {
                st.maxSent = st.consumed + AppStreamWindow
                enqueueFrame(2, EncodeMaxStreamDataFrame(id, UInt64(st.maxSent)))
                sendPending(2, false)
            }
            connConsumed += n
            if (connConsumed + AppConnWindow - connMaxSent >= AppConnWindow / 2) {
                connMaxSent = connConsumed + AppConnWindow
                enqueueFrame(2, EncodeVarintFrame(FrameMaxData, UInt64(connMaxSent)))
                sendPending(2, false)
            }
            if (st.fin && st.data.Size() == 0 && st.pending.size == 0) {
                st.closed = true
                st.pending = HashMap<Int64, Array<Byte>>()
            }
            return Some(n)
        }
        return Some(0)
        } finally {
            lock.unlock()
        }
    }

    public func ReadStream(id: Int64): Option<Array<Byte>> {
        lock.lock()
        try {
        if (let Some(st) <- streams.get(id)) {
            if (st.closed) {
                return Some(Array<Byte>(0, repeat: 0))
            }
            if (st.data.Size() == 0 && !st.fin) {
                return None
            }
            // ReadAll 取走即清空，队列不再持有大块引用，无需再做「容量释放」补丁。
            let out = st.data.ReadAll()
            // 应用消费后按半窗粒度上调流级/连接级接收窗口，避免大文件在 16MB 处停住。
            let n = out.size
            st.consumed += n
            if (st.consumed + AppStreamWindow - st.maxSent >= AppStreamWindow / 2) {
                st.maxSent = st.consumed + AppStreamWindow
                enqueueFrame(2, EncodeMaxStreamDataFrame(id, UInt64(st.maxSent)))
                sendPending(2, false)
            }
            connConsumed += n
            if (connConsumed + AppConnWindow - connMaxSent >= AppConnWindow / 2) {
                connMaxSent = connConsumed + AppConnWindow
                enqueueFrame(2, EncodeVarintFrame(FrameMaxData, UInt64(connMaxSent)))
                sendPending(2, false)
            }
            if (st.fin && st.data.Size() == 0 && st.pending.size == 0) {
                st.closed = true
                st.pending = HashMap<Int64, Array<Byte>>()
            }
            return Some(out)
        }
        return None
        } finally {
            lock.unlock()
        }
    }

    // StreamRecvBytes 返回该流已连续收到的字节数：只读观测，不消费、不动流控额度。
    // 回归面用它衡量服务端多流调度是否公平（批 168 #51）。
    public func StreamRecvBytes(id: Int64): Int64 {
        lock.lock()
        try {
            if (let Some(st) <- streams.get(id)) {
                return st.recvOffset
            }
            return Int64(-1)
        } finally {
            lock.unlock()
        }
    }

    // StreamFinished 报告该流是否已收到 FIN（且 FIN 覆盖到已连续收到的字节）。批 169 的
    // 「额度抽干时 EOF 是否仍被送达」门槛要在**不消费数据、不开新额度**的前提下观测，
    // 而 Read() 会把 EOF 变成「先读完再看」，看不出差异；同样是只读观测。
    public func StreamFinished(id: Int64): Bool {
        lock.lock()
        try {
            if (let Some(st) <- streams.get(id)) {
                return st.fin
            }
            return false
        } finally {
            lock.unlock()
        }
    }

    private func peekSock(): Option<PosixUdp> {
        lock.lock()
        try {
            return sock
        } finally {
            lock.unlock()
        }
    }

    // 处理阶段：持状态锁，但每 PollQuicChunk 个数据报放一次锁，给出站线程插队的机会。
    private func processChunks(batch: ArrayList<Array<Byte>>, lens: ArrayList<Int64>): Int64 {
        var done: Int64 = 0
        let total = Int64(batch.size)
        while (done < total) {
            let take = if (total - done < PollQuicChunk) { total - done } else { PollQuicChunk }
            lock.lock()
            try {
                if (closed) {
                    return done
                }
                var k: Int64 = 0
                while (k < take) {
                    processDatagram(batch[done + k], lens[done + k])
                    k += 1
                }
            } finally {
                lock.unlock()
            }
            done += take
        }
        return done
    }

    private func advance(drained: Int64, alive: Bool): Unit {
        lock.lock()
        try {
            if (alive) {
                lastRecvMs = DateTime.now().toUnixTimeStamp().toMilliseconds()
            }
            pumpTls()
            retransmitExpired()
            if (ackPending2) {
                let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
                if (drained >= 16 || now - lastAckSentMs >= 2) {
                    lastAckSentMs = now
                    sendPending(2, false)
                }
            }
            // 令牌桶补充后从被限速挡住的位置继续发送；无速率限速时该分支恒不触发。
            if (rateBlocked && !closed && appWrite.isSome()) {
                sendPending(2, false)
            }
        } finally {
            lock.unlock()
        }
    }

    // block=false（Poll 路径）：抢不到 recvMux 说明已有线程在收，本线程直接返回、绝不排队等
    // recvMux——HY2 的每条隧道线程和后台循环都会调 Poll，排队就把并行又退回串行。
    // block=true（握手路径）：此时只有拨号线程自己，正常等待。
    private func drive(limit: Int64, block: Bool, timeoutMs: Int64): Unit {
        if (block) {
            recvMux.lock()
        } else if (!recvMux.tryLock()) {
            // 已有线程在收：本线程立刻返回，不去抢状态锁。
            // 实测这一步比「补一次 advance」把出站排队从 268ms 降到 39-66ms——
            // 空转的 poller 不再和写线程争 lock，收/发真正并行了。
            return
        }
        // recvMux 全程持有：收与处理必须同序，否则两个 poller 各持一批交错解密，
        // 旧包会被 largestReceived 判成非法包号而丢弃（V1 实测 A 组少收约 16KB 流数据）。
        try {
            recvBatch.clear()
            recvLens.clear()
            let drained = receiveLocked(recvBatch, recvLens, limit, timeoutMs)
            processChunks(recvBatch, recvLens)
            advance(drained, drained > 0)
        } finally {
            recvMux.unlock()
        }
    }

    public func Poll(): Unit {
        drive(PollQuicDrain, false, 0)
    }

    // 阻塞式驱动：给后台收包线程用。recvMux 上排队（而不是 tryLock 后立刻返回再空转），
    // 拿到后阻塞在 socket 的 receiveTimeout 上——收侧阻塞期间不持状态锁，出站线程照常发包。
    // 与 Poll() 的区别正是 hy2 后台循环此前必须靠 2ms sleep 规避的那个自旋争锁。
    public func PollBlocking(): Unit {
        drive(PollQuicDrain, true, 5)
    }

    // 读侧事件等待：上层用它取代固定 2ms 轮询。
    public func WaitRecv(timeout: Duration): Unit {
        recvWake.wait(timeout)
    }

    private func retransmitExpired(): Unit {
        let nowUs = NowUs()
        var level: Int64 = 0
        while (level < 3) {
            // 握手期两个 space 维持 1s 保守超时（PTO 口径见任务 #38）；
            // 1-RTT 数据面按 LossDelay = max(9/8*max(latest,srtt), 25ms)。
            var timeoutUs = 1000000
            if (level == 2) {
                timeoutUs = congestion.LossDelayUs()
            }
            let lost = spaces[level].RetransmitExpired(nowUs, timeoutUs, 3)
            if (lost.size > 0) {
                congestion.OnLoss()
                for (payload in lost) {
                    enqueueFrame(level, payload)
                }
                sendPending(level, level == 0)
            }
            level += 1
        }
        probeTimeout(nowUs)
    }

    // RFC 9002 §6.2 PTO：尾包丢包或反向 ACK 全丢时 largestAcked 不再推进，上面两条判据
    // （时间阈值要求「已被更大的包号越过」、包号阈值要求 largestAcked>=0）一条都不会命中，
    // sent 里的包就永久占着 inflight ⇒ cwnd 永久占满 ⇒ sendPending 再也发不出去，
    // 实测形态就是突发丢包后的 sent=64 ok=0 会话僵死。
    // 计时基准取 sent 里最老未确认包的发送时刻（不依赖 largestAcked，一个 ACK 都没回来也起算），
    // 到期把最老的两个未确认包当探测重发（必须能顶破 cwnd），指数退避，超过空闲超时即收口。
    private func probeTimeout(nowUs: Int64): Unit {
        if (closed || spaces[2].sent.size == 0) {
            return
        }
        let idleMs = Int64(options.idleTimeoutMs)
        if (idleMs > 0 && lastRecvMs > 0 && nowUs / 1000 - lastRecvMs > idleMs) {
            lastError = "idle timeout"
            closed = true
            recvWake.signal()
            return
        }
        let oldestAt = spaces[2].OldestUnackedSentAtUs()
        if (oldestAt < 0) {
            return
        }
        var shift = ptoCount
        if (shift > MaxPtoBackoff) {
            shift = MaxPtoBackoff
        }
        let ptoUs = congestion.PtoUs() << shift
        if (nowUs - oldestAt < ptoUs) {
            return
        }
        let oldest = spaces[2].OldestAckEliciting(MaxPtoProbes)
        if (oldest.size == 0) {
            return
        }
        for (pn in oldest) {
            if (let Some(sp) <- spaces[2].sent.remove(pn)) {
                enqueueFrame(2, sp.payload)
            }
        }
        ptoCount += 1
        sendPending(2, false, MaxPtoProbes)
    }

    private func sendInitialWithToken(token: Array<Byte>): Unit {
        // Retry 后重新发送 ClientHello（新 Initial 密钥，携带 token）。
        if (let Some(k) <- initialKeys) {
            let space = spaces[0]
            let frames = ArrayList<Byte>()
            // 重新发送已缓存的 CRYPTO（ClientHello）
            if (cryptoSendOffset[0] > 0) {
                // 无法从 TLS 再次取出，保留原 CH：从 cryptoRecv 不适用；由上层重新 Dial 更稳妥。
            }
            let pn = space.NextPacketNumber()
            var overhead: Int64 = 1 + 4 + 1 + dcid.size + 1 + scid.size + 2 + 2 + 4 + 16
            var need = 1280 - overhead - frames.size
            while (need > 0) {
                frames.add(0)
                need -= 1
            }
            var packet = SealLongPacket(0xc0, UInt32(1), dcid, scid, token, pn, frames.toArray(), k)
            sendUdp(packet)
        }
    }
}

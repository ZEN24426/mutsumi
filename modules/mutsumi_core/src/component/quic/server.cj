package mutsumi_core.component.quic

// 纯仓颉 QUIC 服务端（与 client.cj 共用报文/帧/包号空间/TLS 桥）。
// 覆盖：Initial/Handshake/1-RTT、TLS 1.3（OpenSSL QUIC-TLS 服务端回调）、
// ACK/重传、流收发与流控、DATAGRAM、HANDSHAKE_DONE、空闲超时。
// 供 Hysteria2/TUIC/ShadowQUIC 等服务端入站复用。

import std.collection.{ArrayList, HashMap}
import std.net.{IPSocketAddress}
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.crypto.{blake2b, cryptoRand}
import mutsumi_base.common.pool.{LargeSlabPool, CopyRawToArray}

// 纯 ACK 包的最小间隔。RFC 9000 §13.2.1 要求「至少每两个 ack-eliciting 包回一个 ACK」，
// 且不得晚于 max_ack_delay。我方 LossDelayUs 的下限是 25ms（congestion.cj:47），
// 2ms 的 ACK 延迟远在其内，不会让对端把在途包误判成丢包。
let AckMinIntervalMs: Int64 = 2


public class QuicServerOptions {
    public var certFile: String = ""
    public var keyFile: String = ""
    public var alpn: String = "h3"
    public var clientCaFile: String = ""
    public var certPem: String = ""
    public var keyPem: String = ""
    public var clientCaPem: String = ""
    public var requireClientCert: Bool = false
    public var maxIdleTimeoutMs: Int64 = 30000
    public var maxDatagramSize: Int64 = 1280
    public var maxStreamWindow: Int64 = 4 * 1024 * 1024
    public var maxConnWindow: Int64 = 8 * 1024 * 1024
    public var maxStreams: Int64 = 1000
    public var obfsType: String = ""
    public var obfsPassword: Array<Byte> = Array<Byte>(0, repeat: 0)
    public var geckoMinPacket: Int64 = 512
    public var geckoMaxPacket: Int64 = 1200

    public init() {
    }
}

public interface QuicServerHandler {
    func OnConnection(conn: QuicServerConn): Unit
}

class SrvChunk {
    var offset: Int64 = -1          // -1 表示新数据（发送时分配）
    var data: Array<Byte>
    var pos: Int64 = 0              // data 中已被抽干消费的字节数（批 164：替代整体切片重写）
    var end: Int64 = 0              // data 中本分片有效区间的尾（重传分片可共享原数组）
    var fin: Bool = false
    var retransmit: Bool = false

    init(data: Array<Byte>, fin!: Bool = false) {
        this.data = data
        this.end = Int64(data.size)
        this.fin = fin
    }

    init(offset: Int64, data: Array<Byte>, fin: Bool, start: Int64, len: Int64) {
        this.offset = offset
        this.data = data
        this.pos = start
        this.end = start + len
        this.fin = fin
        this.retransmit = true
    }
}

class SrvOutRef {
    var data: Array<Byte>
    var srcOff: Int64
    var len: Int64
    var fin: Bool

    init(data: Array<Byte>, srcOff: Int64, len: Int64, fin: Bool) {
        this.data = data
        this.srcOff = srcOff
        this.len = len
        this.fin = fin
    }
}

class SrvSentRef {
    let id: Int64
    let offset: Int64
    let len: Int64
    let fin: Bool

    init(id: Int64, offset: Int64, len: Int64, fin: Bool) {
        this.id = id
        this.offset = offset
        this.len = len
        this.fin = fin
    }
}

class SrvStream {
    var seenAny: Bool = false
    var recvData: ByteQueue = ByteQueue()
    var recvOffset: Int64 = 0
    var finOffset: Int64 = -1
    var fin: Bool = false
    var pending: HashMap<Int64, Array<Byte>> = HashMap<Int64, Array<Byte>>()
    var consumed: Int64 = 0
    var maxSent: Int64 = 0
    var sendQueue: ArrayList<SrvChunk> = ArrayList<SrvChunk>()
    // 队列里**尚未发出**的新数据字节数（重传分片不计，其流控额度在首次发送时已计入 sent）。
    // WriteStream 用它做背压，见该函数注释。
    var sendQueued: Int64 = 0
    var outstanding: HashMap<Int64, SrvOutRef> = HashMap<Int64, SrvOutRef>()
    var sendFin: Bool = false
    var sendOffset: Int64 = 0
    var sent: Int64 = 0
    var peerMax: Int64 = 0
    var finQueued: Bool = false
    var closed: Bool = false
}

public class QuicServerListener {
    private let bindAddr: IPSocketAddress
    private let options: QuicServerOptions
    private let handler: QuicServerHandler
    private var sock: Option<PosixUdp> = None
    private var running: Bool = true
    private var boundPort: UInt16 = 0
    private var saltCounter: UInt64 = 0
    private var geckoMsgId: UInt8 = 0
    private let geckoAsm: HashMap<String, GeckoAssembler> = HashMap<String, GeckoAssembler>()
    private let lock: Mutex = Mutex()
    private let byDcid: HashMap<String, QuicServerConn> = HashMap<String, QuicServerConn>()
    private let allConns: ArrayList<QuicServerConn> = ArrayList<QuicServerConn>()

    public init(bind: IPSocketAddress, options: QuicServerOptions, handler: QuicServerHandler) {
        this.bindAddr = bind
        this.options = options
        this.handler = handler
    }

    public func Start(): Option<Exception> {
        let (sOpt, sErr) = PosixUdp.Bind(bindAddr)
        if (sOpt.isNone()) {
            return sErr
        }
        let s = sOpt.getOrThrow()
        boundPort = s.Port()
        sock = Some(s)
        spawn { recvLoop() }
        spawn { tickLoop() }
        return None
    }

    public func Port(): UInt16 {
        return boundPort
    }

    public func Options(): QuicServerOptions {
        return options
    }

    public func Handler(): QuicServerHandler {
        return handler
    }

    public func Close(): Unit {
        running = false
        lock.lock()
        let connsCopy = ArrayList<QuicServerConn>()
        for (c in allConns) { connsCopy.add(c) }
        try {
            if (let Some(s) <- sock) {
                s.Close()
                sock = None
            }
        } finally {
            lock.unlock()
        }
        for (c in connsCopy) {
            c.MarkClosed()
        }
    }

    @OverflowWrapping
    func SendTo(data: Array<Byte>, addr: IPSocketAddress): Unit {
        SendToRange(data, Int64(data.size), addr)
    }

    func SendToRange(data: Array<Byte>, len: Int64, addr: IPSocketAddress): Unit {
        lock.lock()
        let sOpt = sock
        lock.unlock()
        if (let Some(s) <- sOpt) {
            if (options.obfsPassword.size == 0) {
                let _ = s.SendToRange(addr, data, len)
                return
            }
            let payload = data[0..len]
            var wires = ArrayList<Array<Byte>>()
            try {
                lock.lock()
                saltCounter += 1
                let cnt = saltCounter
                lock.unlock()
                let seed = ArrayList<Byte>()
                let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
                var x = UInt64(now) ^ (cnt * 6364136223846793005)
                var i: Int64 = 0
                while (i < 64) {
                    x = x * 2862933555777941757 + 3037000493
                    seed.add(UInt8((x >> 29) & 0xff))
                    i += 1
                }
                if (options.obfsType == "gecko" && payload.size > 0 && (payload[0] & 0x80) != 0) {
                    lock.lock()
                    geckoMsgId += 1
                    let mid = geckoMsgId
                    lock.unlock()
                    for (frag in GeckoFragment(payload, mid, options.geckoMinPacket,
                        options.geckoMaxPacket, 8, seed.toArray())) {
                        let saltInput = ArrayList<Byte>()
                        for (b in seed.toArray()) { saltInput.add(b) }
                        saltInput.add(UInt8(frag.size & 0xff))
                        let salt = blake2b(saltInput.toArray(), 8)
                        wires.add(SrvSalamanderSeal(options.obfsPassword, frag, salt))
                    }
                } else {
                    let salt = blake2b(seed.toArray(), 8)
                    wires.add(SrvSalamanderSeal(options.obfsPassword, payload, salt))
                }
                for (w in wires) {
                    let _ = s.SendTo(addr, w)
                }
            } catch (_: Exception) {
            }
        }
    }

    private func recvLoop(): Unit {
        let buf = Array<Byte>(65535, repeat: 0)
        let slab = LargeSlabPool.Borrow()
        try {
            while (running) {
                lock.lock()
                let sOpt = sock
                lock.unlock()
                if (sOpt.isNone()) {
                    break
                }
                match (sOpt.getOrThrow().ReceiveFromRaw(slab.ptr, 65535, 200)) {
                    case Some(rec) =>
                        let (addr, n) = rec
                        if (n > 0) {
                            CopyRawToArray(slab.ptr, buf, 0, n)
                            var pkt = buf[0..n]
                            if (options.obfsPassword.size > 0) {
                                match (SrvSalamanderOpen(options.obfsPassword, pkt)) {
                                    case Some(opened) => pkt = opened
                                    case None =>
                                        pkt = Array<Byte>(0, repeat: 0)
                                }
                            }
                            if (pkt.size > 0) {
                                if (options.obfsType == "gecko" && (pkt[0] & 0x80) != 0) {
                                    let key = addr.toString()
                                    lock.lock()
                                    var asm = geckoAsm.get(key)
                                    if (asm.isNone()) {
                                        let created = GeckoAssembler()
                                        geckoAsm.add(key, created)
                                        asm = Some(created)
                                    }
                                    lock.unlock()
                                    if (let Some(a) <- asm) {
                                        if (let Some(full) <- a.Accept(pkt, DateTime.now().toUnixTimeStamp().toMilliseconds())) {
                                            dispatch(full, addr)
                                        }
                                    }
                                } else {
                                    dispatch(pkt, addr)
                                }
                            }
                        }
                    case None => ()
                }
            }
        } finally {
            LargeSlabPool.Release(slab)
        }
    }

    private func dispatch(data: Array<Byte>, from: IPSocketAddress): Unit {
        if (data.size < 5) {
            return
        }
        let first = data[0]
        var typeBits: Int64 = -1
        var dcid = Array<Byte>(0, repeat: 0)
        var scid = Array<Byte>(0, repeat: 0)
        if ((first & 0x80) != 0) {
            let version = (UInt32(data[1]) << 24) | (UInt32(data[2]) << 16) |
                (UInt32(data[3]) << 8) | UInt32(data[4])
            if (version == 0) {
                return
            }
            var p: Int64 = 5
            if (p >= data.size) { return }
            let dl = Int64(data[p]); p += 1
            if (p + dl > data.size) { return }
            dcid = data[p..p + dl]; p += dl
            if (p >= data.size) { return }
            let sl = Int64(data[p]); p += 1
            if (p + sl > data.size) { return }
            scid = data[p..p + sl]
            typeBits = Int64((first >> 4) & 0x03)
        } else {
            // 所有服务端本地 CID 固定 8 字节
            if (data.size < 9) { return }
            dcid = data[1..9]
            typeBits = 2
        }
        let key = hexKey(dcid)
        if (typeBits == 2) {
        }
        lock.lock()
        var conn: Option<QuicServerConn> = byDcid.get(key)
        if (conn.isNone() && typeBits == 0) {
            let localCid = randomCid(8)
            let c = QuicServerConn(this, options, from, localCid, CopyBytes(scid), CopyBytes(dcid))
            byDcid.add(hexKey(localCid), c)
            // 首个 Initial 的随机 DCID 也登记，兼容客户端在收到响应前重传 Initial。
            if (!byDcid.contains(key)) {
                byDcid.add(key, c)
            }
            allConns.add(c)
            conn = Some(c)
        }
        lock.unlock()
        if (let Some(c) <- conn) {
            c.HandleDatagram(data)
        }
    }

    private func tickLoop(): Unit {
        while (running) {
            sleep(Duration.millisecond * 2)
            lock.lock()
            let snapshot = ArrayList<QuicServerConn>()
            for (c in allConns) { snapshot.add(c) }
            lock.unlock()
            var tickErrLogged = false
            for (c in snapshot) {
                try {
                    c.Tick()
                } catch (e: Exception) {
                    if (!tickErrLogged) {
                        tickErrLogged = true
                    }
                }
            }
            lock.lock()
            var i: Int64 = 0
            while (i < allConns.size) {
                if (allConns[i].IsClosedFast()) {
                    allConns.remove(at: i)
                } else {
                    i += 1
                }
            }
            lock.unlock()
        }
    }

    func Unregister(c: QuicServerConn): Unit {
        lock.lock()
        byDcid.remove(hexKey(c.LocalCid()))
        byDcid.remove(hexKey(c.InitialDcid()))
        lock.unlock()
    }
}

public class QuicServerConn {
    private let listener: QuicServerListener
    private let options: QuicServerOptions
    private let remote: IPSocketAddress
    private let localCid: Array<Byte>
    private let peerCid: Array<Byte>
    private let initialDcid: Array<Byte>
    private let tls: QuicTlsServer
    private let initialRead: PacketKeys
    private let initialWrite: PacketKeys
    private var hsRead: Option<PacketKeys> = None
    private var hsWrite: Option<PacketKeys> = None
    private var appRead: Option<PacketKeys> = None
    private var appWrite: Option<PacketKeys> = None
    private var appReadHp: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var appWriteHp: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var readKeyPhase: Bool = false
    private var writeKeyPhase: Bool = false
    private let spaces: Array<PacketNumberSpace> = [PacketNumberSpace(), PacketNumberSpace(), PacketNumberSpace()]
    private let cryptoRecv: Array<ArrayList<Byte>> = [ArrayList<Byte>(), ArrayList<Byte>(), ArrayList<Byte>()]
    private let cryptoRecvOffset: Array<Int64> = [0, 0, 0]
    private let cryptoSendOffset: Array<Int64> = [0, 0, 0]
    private let cryptoPending: Array<HashMap<Int64, Array<Byte>>> = [
        HashMap<Int64, Array<Byte>>(), HashMap<Int64, Array<Byte>>(), HashMap<Int64, Array<Byte>>()
    ]
    private let pendingFrames: Array<ArrayList<Array<Byte>>> = [
        ArrayList<Array<Byte>>(), ArrayList<Array<Byte>>(), ArrayList<Array<Byte>>()
    ]
    private let streams: HashMap<Int64, SrvStream> = HashMap<Int64, SrvStream>()
    private let newBidi: ArrayList<Int64> = ArrayList<Int64>()
    private let newUni: ArrayList<Int64> = ArrayList<Int64>()
    private let datagrams: ArrayList<Array<Byte>> = ArrayList<Array<Byte>>()
    private var nextUni: Int64 = 3
    private var handshakeDone: Bool = false
    private var handlerStarted: Bool = false
    private var closed: Bool = false
    private var ackPending2: Bool = false
    private var ackElicitingCount: Int64 = 0
    // 本轮 sendPending 因 ACK 节流而什么都没发：pumpDataLocked 据此停止空转。
    private var ackDeferred: Bool = false
    private var lastAckMs: Int64 = 0
    private var lastRecvMs: Int64 = 0
    // PTO（RFC 9002 §6.2）：计时基准取 sent 里最老未确认 ack-eliciting 包的发送时刻，
    // 不依赖 largestAcked；ptoCount 是连续探测次数（退避指数），收到 ACK 即归零。
    private var ptoCount: Int64 = 0
    // 本轮还允许几个探测分片顶破 cwnd（探测包不受拥塞窗口约束）。
    private var ptoProbesLeft: Int64 = 0
    private var peerMaxData: Int64 = 1048576
    private var peerMaxBidiLocal: Int64 = 262144
    private var peerMaxUni: Int64 = 262144
    private var peerDatagramMax: Int64 = 0
    private var peerIdleMs: Int64 = 30000
    private var appReadSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var appWriteSecret: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var connSent: Int64 = 0
    // 全连接范围内 sendQueued 的总和（连接级 MAX_DATA 额度也要给入队侧用上）。
    private var connQueued: Int64 = 0
    private let sentRefs: HashMap<Int64, ArrayList<SrvSentRef>> = HashMap<Int64, ArrayList<SrvSentRef>>()
    private var connConsumed: Int64 = 0
    private var connMaxSent: Int64 = 0
    private let lock: Mutex = Mutex()
    private let decPlain: Array<Byte> = Array<Byte>(65535, repeat: 0)
    private let framePool: ArrayList<QuicFrame> = ArrayList<QuicFrame>()
    private let framesOut: ArrayList<QuicFrame> = ArrayList<QuicFrame>()
    private let sendBuf: Array<Byte> = Array<Byte>(4096, repeat: 0)
    private let sendScratch: PacketBuf = PacketBuf(2400)
    // 应用层发送限速（Hysteria2 服务端 up/协商带宽）；0 表示不限速。
    private var sendRateBps: Int64 = 0
    private var rateTokens: Float64 = 0.0
    private var rateLastMs: Int64 = 0
    private var rateBlocked: Bool = false
    // 批 157：服务端拥塞控制（与 client.cj 对称）——此前仅靠 flow-control + 速率令牌，
    // 无 cwnd 约束；批量内联抽干会把在途顶到 UDP 缓冲溢出→丢包→截断（curl rc=18）。
    private let congestion: Congestion = Congestion()
    private var cwndBlocked: Bool = false
    // 事件唤醒（取代 2ms 轮询）：收侧等流数据、写侧等流控额度。
    private let recvWake: Wakeup = Wakeup()
    private let sendWake: Wakeup = Wakeup()

    // 在途未确认字节（含各 space），与 client.inflightBytes 同口径。
    private func inflightBytes(): Int64 {
        var total: Int64 = 0
        for (space in spaces) {
            for ((_, sp) in space.sent) {
                total += sp.size
            }
        }
        return total
    }

    init(listener: QuicServerListener, options: QuicServerOptions, remote: IPSocketAddress,
        localCid: Array<Byte>, peerCid: Array<Byte>, initialDcid: Array<Byte>) {
        this.listener = listener
        this.options = options
        this.remote = remote
        this.localCid = localCid
        this.peerCid = peerCid
        this.initialDcid = initialDcid
        this.initialRead = InitialClientKeys(initialDcid)
        this.initialWrite = InitialServerKeys(initialDcid)
        this.tls = if (options.certPem.size > 0 && options.keyPem.size > 0) {
            QuicTlsServer.FromPem(options.certPem, options.keyPem, options.alpn,
                options.clientCaPem, options.requireClientCert)
        } else {
            QuicTlsServer(options.certFile, options.keyFile, options.alpn,
                options.clientCaFile, options.requireClientCert)
        }
        let tp = TransportParams()
        tp.maxIdleTimeoutMs = UInt64(options.maxIdleTimeoutMs)
        tp.initialMaxData = UInt64(options.maxConnWindow)
        tp.initialMaxStreamDataBidiLocal = UInt64(options.maxStreamWindow)
        tp.initialMaxStreamDataBidiRemote = UInt64(options.maxStreamWindow)
        tp.initialMaxStreamDataUni = UInt64(options.maxStreamWindow)
        tp.initialMaxStreamsBidi = UInt64(options.maxStreams)
        tp.initialMaxStreamsUni = UInt64(options.maxStreams)
        tp.maxDatagramFrameSize = UInt64(options.maxDatagramSize)
        tp.initialSourceConnectionId = localCid
        tp.originalDestinationConnectionId = initialDcid
        let _ = tls.SetTransportParams(tp.Encode())
    }

    public func LocalCid(): Array<Byte> { return localCid }
    public func InitialDcid(): Array<Byte> { return initialDcid }
    public func RemoteAddress(): String { return remote.toString() }
    public func IsClosed(): Bool {
        lock.lock()
        try { return closed } finally { lock.unlock() }
    }

    // 无锁快速判活：供 listener 在持自身锁时使用，避免 conn→listener/listener→conn 锁序反转死锁。
    func IsClosedFast(): Bool {
        return closed
    }
    public func IsHandshakeDone(): Bool {
        lock.lock()
        try { return handshakeDone } finally { lock.unlock() }
    }

    func MarkClosed(): Unit {
        lock.lock()
        try { closed = true } finally { lock.unlock() }
        // 连接关闭后两侧等待者都应立刻退出，而不是各自睡满 2ms。
        recvWake.signal()
        sendWake.signal()
    }


    func HandleDatagram(data: Array<Byte>): Unit {
        lock.lock()
        try {
            if (closed) {
                return
            }
            lastRecvMs = DateTime.now().toUnixTimeStamp().toMilliseconds()
            var pos: Int64 = 0
            while (pos < data.size && !closed) {
                let first = data[pos]
                if ((first & 0x80) == 0) {
                    let pnOff = pos + 1 + localCid.size
                    if (pnOff + 20 > data.size) { return }
                    if (let Some(k) <- appRead) {
                        let (pp, ee) = OpenShortPacketAtInto(data, pos, Int64(data.size), localCid.size, k,
                            spaces[2].largestReceived, decPlain)
                        if (ee.isNone()) {
                            let rpn = pp.packetNumber
                            if (rpn > spaces[2].largestReceived) { spaces[2].largestReceived = rpn }
                            handlePacket(2, pp.frames, rpn)
                            return
                        }
                        // 客户端 key update：HP 不变，仅换 AEAD key/iv
                        if (appReadSecretOk()) {
                            let nextSecret = ExpandLabel(currentReadSecret(), "quic ku", 32)
                            let nextKeys = phaseKeys(nextSecret, appReadHp)
                            let (p2, e2) = OpenShortPacketAtInto(data, pos, Int64(data.size), localCid.size, nextKeys,
                                spaces[2].largestReceived, decPlain)
                            if (e2.isNone()) {
                                installReadKeys(nextSecret, nextKeys)
                                // 对端发起 key update：本端必须同步更新发送密钥并翻转写相位，
                                // 否则对端会以 "peer didn't update keys" 触发 PROTOCOL_VIOLATION。
                                if (let Some(_) <- appWrite) {
                                    let nextW = ExpandLabel(appWriteSecret, "quic ku", 32)
                                    let wkeys = phaseKeys(nextW, appWriteHp)
                                    appWriteSecret = nextW
                                    appWrite = Some(wkeys)
                                    writeKeyPhase = !writeKeyPhase
                                }
                                let rpn = p2.packetNumber
                                if (rpn > spaces[2].largestReceived) { spaces[2].largestReceived = rpn }
                                handlePacket(2, p2.frames, rpn)
                                return
                            }
                        }
                    }
                    return
                }
                // 长头：解析以便切分
                let version = (UInt32(data[pos + 1]) << 24) | (UInt32(data[pos + 2]) << 16) |
                    (UInt32(data[pos + 3]) << 8) | UInt32(data[pos + 4])
                if (version == 0) { return }
                let typeBits = Int64((first >> 4) & 0x03)
                var p = pos + 5
                if (p >= data.size) { return }
                let dl = Int64(data[p]); p += 1
                if (p + dl > data.size) { return }
                p += dl
                if (p >= data.size) { return }
                let sl = Int64(data[p]); p += 1
                if (p + sl > data.size) { return }
                p += sl
                if (typeBits == 0) {
                    let tokOpt = ReadVarint(data, p)
                    if (tokOpt.isNone()) { return }
                    let (tokLen, p1) = tokOpt.getOrThrow()
                    p = p1 + Int64(tokLen)
                }
                let lenOpt = ReadVarint(data, p)
                if (lenOpt.isNone()) { return }
                let (payloadLen, p2) = lenOpt.getOrThrow()
                let end = p2 + Int64(payloadLen)
                if (end > data.size) { return }
                if (typeBits == 0) {
                    let (hp, err) = OpenLongPacket(data[pos..end], initialRead, spaces[0].largestReceived)
                    if (err.isSome()) {
                        return
                    }
                    if (hp.packetNumber > spaces[0].largestReceived) {
                        spaces[0].largestReceived = hp.packetNumber
                    }
                    handlePacket(0, hp.frames, hp.packetNumber)
                } else if (typeBits == 2) {
                    if (let Some(k) <- hsRead) {
                        let (hp, err) = OpenLongPacket(data[pos..end], k, spaces[1].largestReceived)
                        if (err.isSome()) { return }
                        if (hp.packetNumber > spaces[1].largestReceived) {
                            spaces[1].largestReceived = hp.packetNumber
                        }
                        handlePacket(1, hp.frames, hp.packetNumber)
                    }
                }
                pos = end
            }
        } finally {
            lock.unlock()
        }
        pumpTls()
        flushAcks()
        pumpData()
    }

    private func appReadSecretOk(): Bool { return appReadSecret.size > 0 }

    private func currentReadSecret(): Array<Byte> { return appReadSecret }

    private func phaseKeys(secret: Array<Byte>, hp: Array<Byte>): PacketKeys {
        return PacketKeys(ExpandLabel(secret, "quic key", 16), ExpandLabel(secret, "quic iv", 12), hp)
    }

    private func installReadKeys(secret: Array<Byte>, keys: PacketKeys): Unit {
        appReadSecret = secret
        appRead = Some(keys)
        readKeyPhase = !readKeyPhase
    }

    private func handlePacket(level: Int64, payload: Array<Byte>, pn: Int64): Unit {
        if (spaces[level].Contains(pn)) {
            return
        }
        let frames = framesOut
        let err = DecodeFramesPool(payload, framePool, frames)
        if (err.isSome() && frames.size == 0) {
            return
        }
        var ackEliciting = false
        for (f in frames) {
            if (f.kind == FramePadding || f.kind == FrameAck || f.kind == FrameAckEcn) {
                if (f.kind == FrameAck || f.kind == FrameAckEcn) {
                    // AckInFlight 按 sent 的键求交：旧实现这里是三遍「按区间逐包号扫」
                    // （已确认字节统计 / OnAckReceived / sentRefs 清理），区间跨度随连接
                    // 累计包号线性增长，实测单帧跨度到 3 万，8 流下载时服务端处理批被它吃掉一半。
                    let nowAck = NowUs()
                    let (acked, rtt, hit) = spaces[level].AckInFlight(f.ackRanges, nowAck)
                    if (acked > 0) {
                        congestion.OnAck(acked, rtt)
                    }
                    if (level == 2) {
                        // sentRefs 的键恒是 sent 的子集（同一处 add、丢包路径两处一起 remove），
                        // 所以按命中列表清就够，不必再扫一遍区间。
                        for (pn in hit) {
                            if (let Some(rs) <- sentRefs.remove(pn)) {
                                for (ref in rs) {
                                    if (let Some(st) <- streams.get(ref.id)) {
                                        st.outstanding.remove(ref.offset)
                                    }
                                }
                            }
                        }
                        sendPending(2, false)
                    }
                    ptoCount = 0
                }
                continue
            }
            ackEliciting = true
            if (f.kind == FrameCrypto) {
                feedCrypto(level, f.offset, CopyBytes(f.data))
            } else if (f.kind == FrameConnectionClose || f.kind == FrameConnectionCloseApp) {
                closed = true
                return
            } else if (f.kind >= FrameStream && f.kind <= 0x0f) {
                onStreamFrame(f)
            } else if (f.kind == FrameDatagram || f.kind == FrameDatagramLen) {
                datagrams.add(CopyBytes(f.data))
                recvWake.signal()
            } else if (f.kind == FrameMaxData) {
                if (Int64(f.maxValue) > peerMaxData) {
                    peerMaxData = Int64(f.maxValue)
                }
                sendPending(2, false)
            } else if (f.kind == FrameMaxStreamData) {
                let st = streamState(f.streamId)
                if (Int64(f.maxValue) > st.peerMax) {
                    st.peerMax = Int64(f.maxValue)
                }
                sendPending(2, false)
            } else if (f.kind == FrameStreamDataBlocked) {
                let st = streamState(f.streamId)
                st.maxSent = st.consumed + options.maxStreamWindow
                pendingFrames[2].add(EncodeMaxStreamDataFrame(f.streamId, UInt64(st.maxSent)))
            } else if (f.kind == FrameDataBlocked) {
                // 连接级阻塞：对端需要更多窗口，按已消费补发
                connMaxSent = connConsumed + options.maxConnWindow
                pendingFrames[2].add(EncodeVarintFrame(FrameMaxData, UInt64(connMaxSent)))
            } else if (f.kind == FrameNewConnectionId || f.kind == FrameRetireConnectionId) {
                // 服务端只使用单一 CID
            }
        }
        spaces[level].MarkReceived(pn)
        if (level < 2) {
            // 纯 ACK/PADDING 包不触发 ACK，避免 Initial/Handshake 乒乓
            if (ackEliciting) { sendPending(level, false) }
        } else {
            if (ackEliciting) {
                ackPending2 = true
                ackElicitingCount += 1
            }
            if (pendingFrames[2].size > 0) {
                // 控制帧（MAX_DATA/MAX_STREAM_DATA 等）需要尽快发出。
                // ackPending2 交给 sendPending 在真正挂上 ACK 时清，被节流推迟时必须保留。
                sendPending(2, false)
            }
        }
        // 收到任何包都可能腾出写侧额度（ACK 释放 cwnd、MAX_DATA/MAX_STREAM_DATA 抬高流控），
        // 叫醒阻塞在 WriteStream 里的线程；多余的唤醒只是让等待侧多查一次额度，无害。
        sendWake.signal()
    }

    private func onStreamFrame(f: QuicFrame): Unit {
        let st = streamState(f.streamId)
        if ((f.streamId & 0x3) == 0) {
            // 客户端发起的双向流
            if (!st.seenAny && !newBidi.contains(f.streamId)) {
                st.seenAny = true
                newBidi.add(f.streamId)
            }
        } else if ((f.streamId & 0x3) == 2) {
            // 客户端发起的单向流
            if (!st.seenAny && !newUni.contains(f.streamId)) {
                st.seenAny = true
                newUni.add(f.streamId)
            }
        }
        var start: Int64 = 0
        if (f.offset < st.recvOffset) {
            start = st.recvOffset - f.offset
        }
        if (start < f.data.size) {
            let abs = f.offset + start
            let chunk = f.data[start..f.data.size]
            if (abs > st.recvOffset) {
                if (let Some(exist) <- st.pending.get(abs)) {
                    if (chunk.size > exist.size) { st.pending.add(abs, CopyBytes(chunk)) }
                } else {
                    st.pending.add(abs, CopyBytes(chunk))
                }
            } else {
                st.recvData.Add(chunk)
                st.recvOffset = abs + chunk.size
                var advanced = true
                while (advanced) {
                    advanced = false
                    if (let Some(next) <- st.pending.remove(st.recvOffset)) {
                        st.recvData.Add(next)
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
                                st.recvData.Add(v[(st.recvOffset - bestKey)..v.size])
                                st.recvOffset = bestEnd
                                advanced = true
                            }
                        }
                    }
                }
            }
        }
        if (f.fin) {
            let fo = f.offset + f.data.size
            if (fo > st.finOffset) { st.finOffset = fo }
            if (st.recvOffset >= st.finOffset) { st.fin = true }
        }
        // 有新流 / 新数据 / FIN：叫醒 ReadStreamBlocking 与 hy2 上层的读等待。
        recvWake.signal()
    }

    private func streamState(id: Int64): SrvStream {
        if (let Some(st) <- streams.get(id)) { return st }
        let st = SrvStream()
        if ((id & 0x3) == 0) {
            st.peerMax = peerMaxBidiLocal
        } else {
            st.peerMax = peerMaxUni
        }
        streams.add(id, st)
        return st
    }

    private func feedCrypto(level: Int64, offset: Int64, data: Array<Byte>): Unit {
        if (offset < cryptoRecvOffset[level]) {
            let skip = cryptoRecvOffset[level] - offset
            if (skip >= data.size) { return }
            cryptoPending[level].add(offset, data[skip..data.size])
        } else {
            cryptoPending[level].add(offset, data)
        }
        while (true) {
            let want = cryptoRecvOffset[level]
            let chunkOpt = cryptoPending[level].remove(want)
            if (chunkOpt.isNone()) { break }
            let chunk = chunkOpt.getOrThrow()
            for (b in chunk) { cryptoRecv[level].add(b) }
            cryptoRecvOffset[level] = want + chunk.size
        }
    }

    private func pumpTls(): Unit {
        lock.lock()
        try {
            if (closed) { return }
            var level: Int64 = 0
            while (level < 3) {
                if (cryptoRecv[level].size > 0) {
                    let buf = Array<Byte>(cryptoRecv[level].size, repeat: 0)
                    for (i in 0..buf.size) { buf[i] = cryptoRecv[level][i] }
                    cryptoRecv[level].clear()
                    let r = tls.Feed(buf)
                    if (r < 0) {
                        closed = true
                        return
                    }
                }
                level += 1
            }
            let secrets = tls.TakeSecrets()
            for (sec in secrets) {
                if (sec.level == 2) {
                    let keys = KeysFromSecret(sec.data)
                    if (sec.direction == 0) {
                        hsRead = Some(keys)
                    } else {
                        hsWrite = Some(keys)
                    }
                } else if (sec.level == 3) {
                    let keys = KeysFromSecret(sec.data)
                    if (sec.direction == 0) {
                        appReadSecret = sec.data
                        appRead = Some(keys)
                        appReadHp = keys.hp
                        if (let Some(pp) <- tls.TakePeerTransportParams()) {
                            parsePeerParams(pp)
                        }
                    } else {
                        appWriteSecret = sec.data
                        appWrite = Some(keys)
                        appWriteHp = keys.hp
                    }
                }
            }
            let out = tls.TakeCrypto()
            if (out.size > 0) {
                var pos: Int64 = 0
                while (pos + 4 <= out.size) {
                    let typ = out[pos]
                    let mlen = (Int64(out[pos + 1]) << 16) | (Int64(out[pos + 2]) << 8) | Int64(out[pos + 3])
                    let total = 4 + mlen
                    if (pos + total > out.size) { break }
                    let msg = out[pos..pos + total]
                    var lvl: Int64
                    if (typ == 0x02) {
                        lvl = 0
                    } else if (typ == 0x04 || typ == 0x18 || typ == 0x05) {
                        lvl = 2
                    } else {
                        lvl = 1
                    }
                    sendCrypto(lvl, msg)
                    pos += total
                }
            }
            if (tls.IsDone() && !handshakeDone) {
                handshakeDone = true
                pendingFrames[2].add(EncodeEmptyFrame(FrameHandshakeDone))
            }
            if (handshakeDone && !handlerStarted && appWrite.isSome()) {
                handlerStarted = true
                let c = this
                spawn { listener.Handler().OnConnection(c) }
            }
            var lvl: Int64 = 0
            while (lvl < 3) {
                if (pendingFrames[lvl].size > 0) {
                    sendPending(lvl, lvl == 0)
                }
                lvl += 1
            }
        } catch (_: Exception) {
        } finally {
            lock.unlock()
        }
        flushAcks()
    }

    private func sendCrypto(level: Int64, msg: Array<Byte>): Unit {
        let off = cryptoSendOffset[level]
        pendingFrames[level].add(EncodeCryptoFrame(off, msg))
        cryptoSendOffset[level] = off + msg.size
    }

    private func parsePeerParams(pp: Array<Byte>): Unit {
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
            if (pid == 0x01 || pid == 0x04 || pid == 0x05 || pid == 0x07 || pid == 0x20) {
                let vOpt = ReadVarint(pp, p2)
                if (let Some((v, _)) <- vOpt) {
                    if (pid == 0x01) { peerIdleMs = Int64(v) }
                    else if (pid == 0x04) { peerMaxData = Int64(v) }
                    else if (pid == 0x05) { peerMaxBidiLocal = Int64(v) }
                    else if (pid == 0x07) { peerMaxUni = Int64(v) }
                    else if (pid == 0x20) { peerDatagramMax = Int64(v) }
                }
            }
            pos = end
        }
    }

    private func flushAcks(): Unit {
        lock.lock()
        try {
            if (closed || !ackPending2) { return }
            // ACK 是否真发由 sendPending 统一节流判定；这里不再自行清 ackPending2，
            // 否则被推迟的那次会把待发标记抹掉，ACK 就再也不会补发了。
            sendPending(2, false)
        } finally {
            lock.unlock()
        }
    }

    private func hasStreamData(): Bool {
        for ((_, st) in streams) {
            if (!st.closed && st.sendQueue.size > 0) { return true }
        }
        return false
    }

    private func sendPending(level: Int64, _: Bool): Unit {
        // 调用方须持锁
        if (closed) { return }
        if (level == 2 && appWrite.isNone()) { return }
        if (level == 1 && hsWrite.isNone()) { return }
        let space = spaces[level]
        let queue = pendingFrames[level]
        ackDeferred = false
        // ACK 合并：只有 ACK 可发时，攒够 2 个 ack-eliciting 包或距上次 ACK 满 AckMinIntervalMs
        // 才单独发一个纯 ACK 包。旧实现只要 ackRanges 非空就在每次 sendPending 里挂 ACK，
        // 而 sendPending 会被「收到对端 ACK / MAX_DATA / MAX_STREAM_DATA / 控制帧」等十余处调用，
        // 于是对端每来一包就回一个 32~63B 的纯 ACK 小包（实测上行方向这类包占比极高）。
        // 带数据帧的包照旧捎带 ACK（不额外占包），被推迟的 ACK 由 ackPending2 驱动
        // flushAcks 在下一轮 Tick 补发，不影响丢包恢复。
        if (level == 2 && queue.size == 0 && !hasStreamData()) {
            let nowAck = DateTime.now().toUnixTimeStamp().toMilliseconds()
            if (ackElicitingCount < 2 && nowAck - lastAckMs < AckMinIntervalMs) {
                ackDeferred = true
                return
            }
        }
        var ackFrame: Option<Array<Byte>> = None
        if ((level < 2 || ackPending2) && space.ackRanges.size > 0) {
            if (let Some(ack) <- space.BuildAckFrame(UInt64(0), false)) {
                ackFrame = Some(ack)
            }
        }
        // 一个包内的帧明文字节预算与客户端一致（QuicMaxPacketBytes）：待发帧积压时
        // 拆成多个包按序发出，避免拼出超长包在真实链路上吃 IP 分片。
        var taken: Int64 = 0
        var first = true
        var inflight = inflightBytes()
        while (true) {
            let pb = if (level == 2) {
                sendScratch.reset()
                sendScratch
            } else {
                PacketBuf(QuicMaxPacketBytes)
            }
            var hasAck = false
            if (first) {
                if (let Some(ack) <- ackFrame) {
                    pb.putAll(ack)
                    hasAck = true
                }
            }
            var hasData = false
            while (taken < Int64(queue.size)) {
                let f = queue[taken]
                // 首帧无条件进（已编码的帧不再切分），其余按预算整帧判定
                if (pb.size() > 0 && pb.size() + Int64(f.size) > QuicMaxPacketBytes) {
                    break
                }
                pb.putAll(f)
                taken += 1
                hasData = true
            }
            let refs = ArrayList<SrvSentRef>()
            var streamAdded = false
            if (level == 2) {
                let (h2, a2) = packStreams(pb, hasData, refs, congestion.cwnd - inflight)
                hasData = h2
                streamAdded = a2
            }
            if (pb.size() == 0) { break }
            if (level == 0) {
                while (pb.size() + 64 < 1200) { pb.put(0) }
            }
            let pn = space.NextPacketNumber()
            let frames = pb.view()
            var longPacket = NoPayloadBytes
            var plen: Int64 = 0
            if (level == 0) {
                longPacket = SealLongPacket(0xc0, UInt32(1), peerCid, localCid, Array<Byte>(0, repeat: 0), pn,
                    frames, initialWrite)
                plen = Int64(longPacket.size)
            } else if (level == 1) {
                if (let Some(k) <- hsWrite) {
                    longPacket = SealLongPacket(0xe0, UInt32(1), peerCid, localCid, Array<Byte>(0, repeat: 0), pn,
                        frames, k)
                    plen = Int64(longPacket.size)
                }
            } else {
                if (let Some(k) <- appWrite) {
                    plen = SealShortPacketFromInto(peerCid, pn, frames, 0, Int64(frames.size), k,
                        writeKeyPhase, sendBuf)
                }
            }
            if (plen <= 0) { break }
            let eliciting = hasData || (level < 2 && !hasAck) || (level == 2 && hasData)
            if (eliciting) {
                if (level == 2) {
                    // 1-RTT 重传走 sentRefs/流级队列，不保留包载荷；frames 指向复用缓冲。
                    space.sent.add(pn, SentPacket(pn, NowUs(), true, plen, true))
                } else {
                    space.sent.add(pn, SentPacket(pn, NowUs(), true, plen, frames))
                }
                inflight += plen
                if (level == 2 && refs.size > 0) {
                    sentRefs.add(pn, refs)
                }
            }
            if (level == 2) {
                listener.SendToRange(sendBuf, plen, remote)
            } else {
                listener.SendTo(longPacket, remote)
            }
            if (level == 2 && hasAck) {
                lastAckMs = DateTime.now().toUnixTimeStamp().toMilliseconds()
                ackPending2 = false
                ackElicitingCount = 0
            }
            first = false
            if (taken >= Int64(queue.size) && !streamAdded) { break }
        }
        // 只摘掉已装进包的帧；本轮没装下的留在队列里等下一次 sendPending。
        dropQueued(queue, taken)
    }

    // 本包该服务哪条流。原先固定取 HashMap 顺序里第一条有数据的流：一个 application 包
    // 只装得下一个 ~1100B 分片，于是排在后面的流要等前面每条流把整块窗口（16MiB）抽干
    // 才轮到——8 条并发下载时末条流等待 ~8s，越过 HY2 客户端 6s 读超时被截断（#51）。
    // 改选「累计已送字节最少」的可发送流，重传分片优先（空洞不补，其后续数据在对端无处
    // 安放）——等价于 max-min 公平，且无需为流维护额外队列。
    private func selectStream(): Int64 {
        // 调用方须持锁。返回 -1 表示没有可发送的流。
        var best: Int64 = -1
        var bestKey: Int64 = 0
        for ((id, st) in streams) {
            if (st.closed || st.sendQueue.size == 0) {
                continue
            }
            let head = st.sendQueue[0]
            // 队头是「只有 FIN、没有数据」的分片时不过流控门：零长 STREAM 帧不占额度
            // （RFC 9002 §4.5 只计数据字节），拿它去撞已抽干的窗口会把 EOF 一直压到超时，
            // 对端表现为「数据齐了但 never FIN」。
            let headLeft = head.end - head.pos
            let finOnly = headLeft <= 0 && head.fin
            if (!finOnly && !head.retransmit &&
                min(st.peerMax - st.sent, peerMaxData - connSent) <= 0) {
                continue
            }
            // 重传分片整体优先（空洞不补，其后的新数据在对端无处安放），但同档内仍按
            // 「累计已送最少」排序——否则多条流同时有空洞时又会退化成迭代顺序的隐式优先级。
            let key = if (head.retransmit) { st.sent - (Int64(1) << 40) } else { st.sent }
            if (best < 0 || key < bestKey) {
                best = id
                bestKey = key
            }
        }
        return best
    }

    private func packStreams(pb: PacketBuf, hadData: Bool,
        refs: ArrayList<SrvSentRef>, cwndLeft: Int64): (Bool, Bool) {
        var any = hadData
        var added = false
        let pickId = selectStream()
        for ((id, st) in streams) {
            if (st.closed || id != pickId) { continue }
            while (st.sendQueue.size > 0) {
                let entry = st.sendQueue[0]
                let isNew = !entry.retransmit
                let remain = entry.end - entry.pos
                var offset = entry.offset
                var take = remain
                if (isNew) {
                    let budget = min(st.peerMax - st.sent, peerMaxData - connSent)
                    // 额度抽干时只有「FIN-only」分片可以插队（零长帧不占额度，见 selectStream）；
                    // 否则 EOF 会被压在已关闭的窗口里直到对端读超时。
                    if (budget <= 0 && !(remain <= 0 && entry.fin)) {
                        break
                    }
                    offset = st.sendOffset
                    take = if (budget > 0) { min(budget, min(remain, Int64(1100))) } else { Int64(0) }
                } else {
                    take = min(remain, Int64(1100))
                }
                if (remain == 0 && !entry.fin) {
                    st.sendQueue.remove(at: 0)
                    continue
                }
                if (take <= 0 && !entry.fin) { break }
                let fin = entry.fin
                // STREAM 帧头直接写进包缓冲，载荷从 sendQueue 原数组整段切片赋值。
                // 旧路径先 EncodeStreamFrame 出一个新数组、再逐字节搬进 frames，
                // 同一份字节要过两遍单元素循环 + 两次分配。
                var kind = FrameStream | 0x02
                if (fin) {
                    kind |= 0x01
                }
                if (offset > 0) {
                    kind |= 0x04
                }
                var fsize: Int64 = 1 + VarintLen(UInt64(id)) + VarintLen(UInt64(take))
                if (offset > 0) {
                    fsize += VarintLen(UInt64(offset))
                }
                if (pb.size() > 0 && pb.size() + fsize + take > 2300) { break }
                // 拥塞窗口：本包累计字节不得超过剩余 cwnd（预留 ~64B 包头/AEAD）。
                if (pb.size() + fsize + 64 > cwndLeft) {
                    // PTO 探测分片必须能顶破窗口发出去：cwnd 占满正是它要救的场景。
                    if (ptoProbesLeft <= 0) {
                        cwndBlocked = true
                        break
                    }
                    ptoProbesLeft -= 1
                }
                // 计费口径：按「真正上线的帧字节」扣令牌，即帧头 + 载荷。
                // 原先只扣 fsize（帧头 5~7B），1100B 载荷几乎不计费 ⇒ 125MB/s 的桶
                // 实际放出去的是它的 100 多倍，配置里的 up/down 封顶形同不存在。
                if (!rateAllow(fsize + take)) {
                    rateBlocked = true
                    break
                }
                pb.put(UInt8(kind))
                pb.putVarint(UInt64(id))
                if (offset > 0) {
                    pb.putVarint(UInt64(offset))
                }
                pb.putVarint(UInt64(take))
                let chunk = if (take > 0) { entry.data[entry.pos..(entry.pos + take)] } else {
                    Array<Byte>(0, repeat: 0)
                }
                pb.putAll(chunk)
                added = true
                if (isNew) {
                    st.sendOffset += take
                    st.sent += take
                    connSent += take
                    // 保留原数组区间引用，不再为每个 1100B 分片复制一份等 ACK。
                    st.outstanding.add(offset, SrvOutRef(entry.data, entry.pos, take, fin))
                }
                if (fin) {
                    st.finQueued = true
                }
                refs.add(SrvSentRef(id, offset, take, fin))
                any = true
                if (take >= remain) {
                    st.sendQueue.remove(at: 0)
                } else {
                    // 批 164：原先这里整体切一次剩余数组重新入队（16MB 窗口 × 每 1100B 一包
                    // = 单次抽干复制上百 MB），改为推进游标；fin 必须延后到末片再打，
                    // 否则中途分片会提前结束流。
                    entry.pos += take
                    entry.fin = false
                }
                if (isNew) {
                    st.sendQueued -= take
                    connQueued -= take
                }
                if (fin) { break }
            }
        }
        return (any, added)
    }

    // 把指定的在途包按 offset 重新排进各流的 sendQueue（丢包恢复与 PTO 探测共用）。
    // 1-RTT 不能重放原始帧：MAX_STREAM_DATA/MAX_DATA 是单调的，重放旧帧会把额度顶回去。
    private func requeueByPn(pns: ArrayList<Int64>): Unit {
        for (pn in pns) {
            if (let Some(sp) <- spaces[2].sent.get(pn)) {
                sp.declaredLost = true
            }
            let _ = spaces[2].sent.remove(pn)
            if (let Some(rs) <- sentRefs.remove(pn)) {
                for (ref in rs) {
                    if (let Some(st) <- streams.get(ref.id)) {
                        if (let Some(out) <- st.outstanding.get(ref.offset)) {
                            var dup = false
                            for (q in st.sendQueue) {
                                if (q.retransmit && q.offset == ref.offset) { dup = true; break }
                            }
                            if (!dup) {
                                st.sendQueue.add(SrvChunk(ref.offset, out.data, out.fin, out.srcOff, out.len))
                            }
                        }
                    }
                }
            }
        }
    }

    func Tick(): Unit {
        lock.lock()
        try {
            if (closed) { return }
            let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
            let nowUs = NowUs()
            // 握手期 space 维持保守的 1s 超时（PTO/探针口径另批，任务 #38）。
            let hsTimeoutUs = 1000000
            let idle = min(options.maxIdleTimeoutMs, peerIdleMs)
            if (lastRecvMs > 0 && ((idle > 0 && now - lastRecvMs > idle) || (now - lastRecvMs > 60000))) {
                closed = true
                return
            }
            var level: Int64 = 0
            while (level < 2) {
                let lost = spaces[level].RetransmitExpired(nowUs, hsTimeoutUs, 3)
                if (lost.size > 0) {
                    for (payload in lost) { pendingFrames[level].add(payload) }
                }
                if (pendingFrames[level].size > 0) {
                    sendPending(level, level == 0)
                }
                level += 1
            }
            // 探测额度只在本次 Tick 内有效，避免残留额度让别的发送路径白顶 cwnd。
            ptoProbesLeft = 0
            // 1-RTT：按 offset 做流级重传（原始帧重放会破坏 MAX_* 单调性）。
            let lossDelayUs = congestion.LossDelayUs()
            let lostPns = ArrayList<Int64>()
            for ((pn, sp) in spaces[2].sent) {
                if (sp.declaredLost) { continue }
                // RFC 9002 §6.1.2：时间阈值只作用于"已被更大的已确认包号越过"的包。
                // 缺这个前提会把窗口尾部那些只是还没轮到 ACK 的包判成丢包，
                // 每次误判都触发一次 ×0.7 收缩（批 167 首版实测吞吐塌 6~8×、服务端 CPU 翻 3 倍）。
                let ackedBeyond = spaces[2].largestAcked >= 0 && pn <= spaces[2].largestAcked
                let tooOld = ackedBeyond && nowUs - sp.sentAtUs >= lossDelayUs
                let belowAck = pn <= spaces[2].largestAcked - 3
                if (tooOld || belowAck) { lostPns.add(pn) }
            }
            if (lostPns.size > 0) {
                congestion.OnLoss()
            }
            requeueByPn(lostPns)
            // RFC 9002 §6.2 PTO：与客户端同因——反向 ACK 全丢或尾包丢包时 largestAcked 不再
            // 推进，上面两条判据都不命中，sent 永久占着 inflight ⇒ cwnd 永久占满。
            // 计时基准取 sent 里最老未确认包的发送时刻（不依赖 largestAcked，一个 ACK 都没回来也起算）；
            // 探测包必须能顶破 cwnd（否则救不回来），但不算丢包信号，不触发 OnLoss。
            let oldestAt = spaces[2].OldestUnackedSentAtUs()
            if (oldestAt >= 0) {
                var shift = ptoCount
                if (shift > MaxPtoBackoff) {
                    shift = MaxPtoBackoff
                }
                if (nowUs - oldestAt >= congestion.PtoUs() << shift) {
                    let probes = ArrayList<Int64>()
                    for (pn in spaces[2].OldestAckEliciting(MaxPtoProbes)) {
                        if (sentRefs.contains(pn)) {
                            probes.add(pn)
                        }
                    }
                    if (probes.size > 0) {
                        requeueByPn(probes)
                        ptoCount += 1
                        ptoProbesLeft = MaxPtoProbes
                    }
                }
            }
            pumpDataLocked()
            ptoProbesLeft = 0
        } finally {
            lock.unlock()
        }
        pumpTls()
        flushAcks()
        // Tick 里的丢包判定与重传会改变在途字节，额度可能因此腾出。
        sendWake.signal()
    }

    // ACK 一到就把腾出的窗口用掉，不必等 2ms 的 Tick。批 161 实测 L2 未因此变化
    // （L2 的瓶颈另有其处，见 HANDOVER §六十八），保留是因为它去掉了发送侧的固定延迟，
    // 且后续动拥塞控制时不必再叠一层 tick 噪声。
    private func pumpData(): Unit {
        lock.lock()
        try {
            if (closed || appWrite.isNone()) { return }
            pumpDataLocked()
        } finally {
            lock.unlock()
        }
    }

    private func pumpDataLocked(): Unit {
        var guard: Int64 = 0
        while (guard < 512) {
            var hasQueued = pendingFrames[2].size > 0 || ackPending2
            if (!hasQueued) {
                for ((_, st) in streams) {
                    if (st.sendQueue.size > 0) { hasQueued = true; break }
                }
            }
            if (!hasQueued) { break }
            rateBlocked = false
            cwndBlocked = false
            sendPending(2, false)
            guard += 1
            // 令牌/拥塞窗口耗尽：本轮不再空转（ACK 已随上一包带走）。
            // ackDeferred：纯 ACK 被节流推迟，本轮无事可做，继续转也只是空转。
            if (rateBlocked || cwndBlocked || ackDeferred) { break }
        }
    }

    // === 协议层 API ===

    public func AcceptBidiStream(): Option<Int64> {
        lock.lock()
        try {
            if (newBidi.size > 0) {
                return Some(newBidi.remove(at: 0))
            }
            return None
        } finally {
            lock.unlock()
        }
    }

    // RFC 5705 / TLS 1.3 exporter（TUIC v5 token 用）。
    public func ExportKeyingMaterial(label: Array<Byte>, context: Array<Byte>,
        length: Int64): Option<Array<Byte>> {
        return this.tls.ExportKeyingMaterial(label, context, length)
    }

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

    public func ReadStream(id: Int64): Option<Array<Byte>> {
        lock.lock()
        try {
            if (let Some(st) <- streams.get(id)) {
                if (st.recvData.Size() == 0) {
                    if (st.fin && st.recvOffset >= st.finOffset) {
                        return Some(Array<Byte>(0, repeat: 0))
                    }
                    return None
                }
                let out = st.recvData.ReadAll()
                let n = out.size
                st.consumed += n
                if (st.consumed + options.maxStreamWindow - st.maxSent >= options.maxStreamWindow / 2) {
                    st.maxSent = st.consumed + options.maxStreamWindow
                    pendingFrames[2].add(EncodeMaxStreamDataFrame(id, UInt64(st.maxSent)))
                }
                connConsumed += n
                if (connConsumed + options.maxConnWindow - connMaxSent >= options.maxConnWindow / 2) {
                    connMaxSent = connConsumed + options.maxConnWindow
                    pendingFrames[2].add(EncodeVarintFrame(FrameMaxData, UInt64(connMaxSent)))
                }
                if (pendingFrames[2].size > 0) { sendPending(2, false) }
                return Some(out)
            }
            return None
        } finally {
            lock.unlock()
        }
    }

    public func ReadStreamBlocking(id: Int64, timeoutMs: Int64): Option<Array<Byte>> {
        let start = DateTime.now().toUnixTimeStamp().toMilliseconds()
        while (DateTime.now().toUnixTimeStamp().toMilliseconds() - start < timeoutMs) {
            let r = ReadStream(id)
            if (r.isSome()) { return r }
            if (IsClosed()) { return Some(Array<Byte>(0, repeat: 0)) }
            recvWake.wait(Duration.millisecond * 2)
        }
        return None
    }

    // 应用层等流事件（新流 / 新数据 / FIN / 新数据报）用：取代固定 2ms 轮询。
    // 等待侧不得持有本连接的状态锁。
    public func WaitRecv(timeout: Duration): Unit {
        recvWake.wait(timeout)
    }

    public func StreamFin(id: Int64): Bool {        lock.lock()
        try {
            if (let Some(st) <- streams.get(id)) {
                return st.fin && st.recvData.Size() == 0
            }
            return false
        } finally {
            lock.unlock()
        }
    }

    // 应用写事件内联抽干本流（批 157 引入），终止条件：本流队列空 / 令牌耗尽
    // (rateBlocked) / 拥塞窗口耗尽(cwndBlocked) / 流控预算未推进(connSent 不变 → 等 MAX_DATA/ACK)。
    private func drainStream(st: SrvStream): Unit {
        var wguard: Int64 = 0
        while (wguard < 200000 && st.sendQueue.size > 0) {
            let before = connSent
            rateBlocked = false
            cwndBlocked = false
            sendPending(2, false)
            wguard += 1
            if (rateBlocked || cwndBlocked) { break }
            if (connSent == before) { break }
        }
    }

    // 额度耗尽时让出锁等抽干侧推进（Tick 线程需要同一把锁发包），每轮 2ms。
    // 上限 15000 轮 = 连续 30s 零进度：超过即判定流停滞返回 false，由上层关会话——
    // 阻塞而非无限入队才是上游 quic-go 的语义，返回 false 只是替代"永久阻塞"。
    private let writeWaitRounds: Int64 = 15000

    public func WriteStream(id: Int64, data: Array<Byte>, fin: Bool): Bool {
        lock.lock()
        if (closed || appWrite.isNone()) {
            lock.unlock()
            return false
        }
        let st = streamState(id)
        // 批 164 背压：**入队**也必须受流控额度约束。原先只在抽干时算 budget，
        // 慢链路下整份响应体都堆进 sendQueue，而 packStreams 又把已发包复制进
        // outstanding 等 ACK —— 实测 128MB 下载让服务端峰值多吃 ~272MB（≈ 2× 载荷）。
        var off: Int64 = 0
        var rounds: Int64 = 0
        var ok = true
        while (off < data.size) {
            let credit = min(st.peerMax - st.sent - st.sendQueued,
                             peerMaxData - connSent - connQueued)
            if (credit <= 0) {
                lock.unlock()
                sendWake.wait(Duration.millisecond * 2)
                lock.lock()
                rounds += 1
                if (closed || appWrite.isNone() || rounds > writeWaitRounds) {
                    ok = false
                    break
                }
                continue
            }
            let take = min(credit, data.size - off)
            let copy = Array<Byte>(take, repeat: 0)
            copy[0..take] = data[off..off + take]
            st.sendQueue.add(SrvChunk(copy))
            st.sendQueued += take
            connQueued += take
            off += take
            // 有进展就重新计时：上限是"连续 30s 腾不出额度"，不是"这次写总共花了 30s"。
            rounds = 0
            try {
                drainStream(st)
            } catch (e: Exception) {
                ok = false
                break
            }
        }
        if (ok && fin && !st.finQueued) {
            st.sendFin = true
            st.finQueued = true
            st.sendQueue.add(SrvChunk(Array<Byte>(0, repeat: 0), fin: true))
            try {
                drainStream(st)
            } catch (e: Exception) {
                ok = false
            }
        }
        lock.unlock()
        return ok
    }

    // public 仅为 verify 面 t_quicbp164.cj 的背压断言：入队侧受流控额度约束是行为契约，
    // 不只是内部实现（否则慢链路下整份响应体会堆在 sendQueue，见 WriteStream 注释）。
    public func SendQueuedBytes(id: Int64): Int64 {
        lock.lock()
        try {
            if (let Some(st) <- streams.get(id)) {
                return st.sendQueued
            }
            return 0
        } finally {
            lock.unlock()
        }
    }

    public func ConnQueuedBytes(): Int64 {
        lock.lock()
        try {
            return connQueued
        } finally {
            lock.unlock()
        }
    }

    public func CloseStream(id: Int64): Unit {        lock.lock()
        try {
            if (let Some(st) <- streams.get(id)) {
                // 优雅关闭：已排队数据必须继续发送，不能丢弃（否则大文件/快速关流会截断）。
                if (!st.finQueued) {
                    st.sendFin = true
                    st.finQueued = true
                    st.sendQueue.add(SrvChunk(Array<Byte>(0, repeat: 0), fin: true))
                }
                st.recvData = ByteQueue()
                st.pending = HashMap<Int64, Array<Byte>>()
                sendPending(2, false)
            }
        } finally {
            lock.unlock()
        }
    }

    public func OpenUniStream(): Int64 {
        lock.lock()
        try {
            let id = nextUni
            nextUni += 4
            let st = SrvStream()
            st.peerMax = peerMaxUni
            streams.add(id, st)
            return id
        } finally {
            lock.unlock()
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

    public func SendDatagram(data: Array<Byte>): Bool {
        lock.lock()
        try {
            if (closed || appWrite.isNone() || peerDatagramMax <= 0) { return false }
            pendingFrames[2].add(EncodeDatagramFrame(data, true))
            sendPending(2, false)
            return true
        } finally {
            lock.unlock()
        }
    }

    public func TakeDatagram(): Option<Array<Byte>> {
        lock.lock()
        try {
            if (datagrams.size > 0) {
                return Some(datagrams.remove(at: 0))
            }
            return None
        } finally {
            lock.unlock()
        }
    }

    public func Close(): Unit {
        lock.lock()
        try {
            closed = true
        } finally {
            lock.unlock()
        }
        recvWake.signal()
        sendWake.signal()
        listener.Unregister(this)
    }

    // 认证完成后由 Hysteria2 会话设置发送速率（字节/秒，0=不限）。
    // 速率同时决定拥塞窗口口径，与客户端 client.cj:181 的 ConfigureBrutal 对称：
    // 只装令牌桶不抬 cwnd 时，服务端下行始终走默认自适应窗口，客户端声明的 rx（up/down 配置）
    // 就落不到窗口上——实测单流下行被钉在 ~21 MB/s 而 CPU 仅 ~25%。
    // bps<=0 且从未启用 Brutal 时不碰窗口：DisableBrutal 会把 ssthresh 压到当前 cwnd，
    // 反过来让慢启动提前退出。
    public func SetSendRateBps(bps: Int64): Unit {
        lock.lock()
        try {
            if (bps != sendRateBps) {
                sendRateBps = bps
                rateTokens = 0.0
                rateLastMs = 0
            }
            if (bps > 0) {
                congestion.ConfigureBrutal(bps)
            } else if (congestion.brutal) {
                congestion.DisableBrutal()
            }
        } finally {
            lock.unlock()
        }
    }

    // 调用方须持有 lock（packStreams/Tick 路径）。
    func rateAllow(n: Int64): Bool {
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
}

func hexKey(data: Array<Byte>): String {
    let chars = "0123456789abcdef".toArray()
    let out = Array<Byte>(data.size * 2, repeat: 0)
    var i: Int64 = 0
    for (b in data) {
        let v = Int64(b)
        out[i] = chars[v >> 4]
        out[i + 1] = chars[v & 0x0f]
        i += 2
    }
    return String.fromUtf8(out)
}

func randomCid(n: Int64): Array<Byte> {
    try {
        return cryptoRand(n)
    } catch (_: Exception) {
        let out = Array<Byte>(n, repeat: 0)
        let now = DateTime.now().toUnixTimeStamp().toMilliseconds()
        var x = UInt64(now)
        var i: Int64 = 0
        while (i < n) {
            x = x * 6364136223846793005 + 1442695040888963407
            out[i] = UInt8((x >> 33) & 0xff)
            i += 1
        }
        return out
    }
}

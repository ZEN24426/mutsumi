package mutsumi_proto.transport.shadowsocks

// 对齐 sing-shadowsocks shadowaead_2022 UDP（udpSession）：
// AES-GCM 系：每包 [AES(iPSK)(header16=[sid][pid])][可选 EIH16][AEAD(sessionKey(uPSK,sid),
//   nonce=header[4:16])(body)]，body=[type][epoch8][padLen2][pad][addrport][payload]；
//   EIH = AES(iPSK)(pskHash(uPSK) XOR header)。
// chacha 系：每包 [nonce24][XChaCha20-Poly1305(udpKey=psk)(sid8||pid8||type||epoch8||
//   clientSid8||padLen2||pad||addrport||payload)]（多 PSK 不支持）。
// 服务端响应：AES 形态 header 用 AES(uPSK) 加密、body 依次 [1][epoch][clientSid][padLen]；
//   chacha 形态同加密但无 AES header。session 数据方向用滑动窗口去重。
// 差异：服务端 session 表无 LRU/TTL 淘汰（上游 udpnat/LruCache 60s + 最多两个 remote session）[-]。

import std.collection.{ArrayList, HashMap}
import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.crypto.{AES, AEAD, GCM, XChaCha20Poly1305, blake3Sum512, cryptoRand}
import mutsumi_base.common.net

let packetNonceSize2022: Int64 = 24

func ss2022NowSec(): Int64 {
    return DateTime.now().toUnixTimeStamp().toSeconds()
}

func ss2022RandU64(): UInt64 {
    let b = cryptoRand(8)
    var v: UInt64 = 0
    for (i in 0..8) {
        v = (v << 8) | UInt64(b[i])
    }
    return v
}

func ss2022U64Bytes(v: UInt64): Array<Byte> {
    return beU64Bytes(v)
}

func ss2022PutU64(b: Array<Byte>, off: Int64, v: UInt64): Unit {
    let e = beU64Bytes(v)
    b[off..(off + 8)] = e[0..8]
}

func ss2022KeyFromSid(psk: Array<Byte>, sid: UInt64, keyLen: Int64): Array<Byte> {
    return SessionKey2022(psk, ss2022U64Bytes(sid), keyLen)
}

// ss2022TargetFromAddr：net.Addr → (atyp, addrBytes, port)（仅 IP 型 UDPAddr）。
func ss2022TargetFromAddr(addr: net.Addr): (Byte, Array<Byte>, UInt16) {
    if (let Some(ua) <- (addr as net.UDPAddr)) {
        if (ua.IP.IsValid() && ua.IP.Is4()) {
            return (SocksAtypIPv4, ua.IP.AsSlice(), ua.Port)
        }
        if (ua.IP.IsValid()) {
            return (SocksAtypIPv6, ua.IP.AsSlice(), ua.Port)
        }
    }
    return (0, Array<Byte>(0, repeat: 0), UInt16(0))
}

// padding：仅目标端口 53 且载荷 < 900 时随机填充（对照上游语义）。
func ss2022PacketPadding(destPort: UInt16, payloadLen: Int64): Int64 {
    if (destPort == 53 && payloadLen < maxPaddingLength2022) {
        return cryptoRandU16(1, maxPaddingLength2022 - payloadLen)
    }
    return 0
}

// SlidingWindow2022：64bit 块 × 128 环（窗口 8128），对照上游 slidingwindow.go。
class SlidingWindow2022 {
    var last: UInt64 = 0
    var ring: Array<UInt64> = Array<UInt64>(128, repeat: 0)

    func Check(counter: UInt64): Bool {
        if (counter > last) {
            return true
        }
        if (last - counter > 8128) {
            return false
        }
        let blockIndex = (counter >> 6) & 127
        let bitIndex = counter & 63
        return ((ring[Int64(blockIndex)] >> UInt64(bitIndex)) & 1) == 0
    }

    @OverflowWrapping
    func Add(counter: UInt64): Unit {
        let blockIndexFull = counter >> 6
        if (counter > last) {
            let lastBlockIndex = last >> 6
            var diff = Int64(blockIndexFull - lastBlockIndex)
            if (diff > 128) {
                diff = 128
            }
            var idx = lastBlockIndex
            var i: Int64 = 0
            while (i < diff) {
                idx = (idx + 1) & 127
                ring[Int64(idx)] = 0
                i += 1
            }
            last = counter
        }
        let bi = Int64(blockIndexFull & 127)
        let bit = counter & 63
        ring[bi] = ring[bi] | (UInt64(1) << UInt64(bit))
    }

    func Reset(): Unit {
        last = 0
        ring = Array<UInt64>(128, repeat: 0)
    }
}

// SS2022UdpClientState：客户端 UDP 会话（sessionId/包序/远端 session 窗口）。
class SS2022UdpClientState {
    let method: Method2022
    let useChacha: Bool
    var sessionId: UInt64
    var packetId: UInt64 = 0
    var cipher: Option<AEAD> = None // AES 形态
    var udpCipher: Option<AEAD> = None // chacha 形态
    var remoteSessionId: UInt64 = 0
    var lastRemoteSessionId: UInt64 = 0
    var lastRemoteSeen: Int64 = 0
    var remoteCipher: Option<AEAD> = None
    var lastRemoteCipher: Option<AEAD> = None
    let window: SlidingWindow2022 = SlidingWindow2022()
    let lastWindow: SlidingWindow2022 = SlidingWindow2022()

    init(method: Method2022) {
        this.method = method
        this.useChacha = method.useChacha
        this.sessionId = ss2022RandU64()
        let uPSK = method.pskList[method.pskList.size - 1]
        if (method.useChacha) {
            this.udpCipher = Some(XChaCha20Poly1305(uPSK))
        } else {
            let key = ss2022KeyFromSid(uPSK, this.sessionId, method.KeySaltLength)
            this.cipher = Some(GCM(AES(key)))
        }
    }
}

// SS2022UDPConn：2022 UDP 客户端 PacketConn（内层为发往 ss 服务器的 PacketConn）。
public class SS2022UDPConn <: net.PacketConn {
    private let pc: net.PacketConn
    private let serverAddr: net.Addr
    private let method: Method2022
    private let st: SS2022UdpClientState
    private let mux: Mutex

    public init(pc: net.PacketConn, serverAddr: net.Addr, method: Method2022) {
        this.pc = pc
        this.serverAddr = serverAddr
        this.method = method
        this.st = SS2022UdpClientState(method)
        this.mux = Mutex()
    }

    @OverflowWrapping
    public func WriteTo(buffer: Array<Byte>, offset: Int64, length: Int64,
        addr: net.Addr): (Int64, Option<Exception>) {
        let (atyp, ab, port) = ss2022TargetFromAddr(addr)
        if (atyp == 0) {
            return (0, Some(Exception("ss 2022: invalid udp target")))
        }
        let addrPort = WriteSocksTarget(atyp, ab, port)
        mux.lock()
        try {
            if (st.useChacha) {
                let nonce = cryptoRand(packetNonceSize2022)
                let padLen = ss2022PacketPadding(port, length)
                let plainLen = 16 + 1 + 8 + 2 + padLen + addrPort.size + length
                let plain = Array<Byte>(plainLen, repeat: 0)
                ss2022PutU64(plain, 0, st.sessionId)
                ss2022PutU64(plain, 8, st.packetId)
                st.packetId += 1
                plain[16] = headerTypeClient
                let eb = beU64Bytes(UInt64(ss2022NowSec()))
                plain[17..25] = eb[0..8]
                let pb = beU16Bytes(padLen)
                plain[25] = pb[0]
                plain[26] = pb[1]
                plain[(27 + padLen)..(27 + padLen + addrPort.size)] = addrPort[0..addrPort.size]
                plain[(27 + padLen + addrPort.size)..plainLen] = buffer[offset..(offset + length)]
                let aead = st.udpCipher.getOrThrow()
                let ct = aead.Seal(nonce, plain, Array<Byte>(0, repeat: 0))
                let out = Array<Byte>(packetNonceSize2022 + ct.size, repeat: 0)
                out[0..packetNonceSize2022] = nonce[0..packetNonceSize2022]
                out[packetNonceSize2022..out.size] = ct[0..ct.size]
                let (_, werr) = pc.WriteTo(out, 0, out.size, serverAddr)
                if (werr.isSome()) {
                    return (0, werr)
                }
                return (length, None)
            }
            // AES 形态
            let header = Array<Byte>(16, repeat: 0)
            ss2022PutU64(header, 0, st.sessionId)
            ss2022PutU64(header, 8, st.packetId)
            st.packetId += 1
            let pskLen = method.pskList.size
            let eihLen = if (pskLen > 1) { (pskLen - 1) * 16 } else { 0 }
            let padLen = ss2022PacketPadding(port, length)
            let eih = Array<Byte>(eihLen, repeat: 0)
            if (eihLen > 0) {
                var i: Int64 = 0
                while (i < pskLen - 1) {
                    let hash = method.pskHash[(i * 16)..(i * 16 + 16)]
                    let blk = Array<Byte>(16, repeat: 0)
                    for (j in 0..16) {
                        blk[j] = UInt8(UInt32(hash[j] ^ header[j]) & 0xff)
                    }
                    let enc = Array<Byte>(16, repeat: 0)
                    AES(method.pskList[Int64(i)]).encryptBlock(blk, enc)
                    eih[(i * 16)..(i * 16 + 16)] = enc[0..16]
                    i += 1
                }
            }
            // 注意：EIH 不进 AEAD 区域（仅 AES(iPSK) 加密），server 单独解
            let bodyLen = 1 + 8 + 2 + padLen + addrPort.size + length
            let body = Array<Byte>(bodyLen, repeat: 0)
            body[0] = headerTypeClient
            let eb = beU64Bytes(UInt64(ss2022NowSec()))
            body[1..9] = eb[0..8]
            let pb = beU16Bytes(padLen)
            body[9] = pb[0]
            body[10] = pb[1]
            let ap0 = 11 + padLen
            body[ap0..(ap0 + addrPort.size)] = addrPort[0..addrPort.size]
            body[(ap0 + addrPort.size)..bodyLen] = buffer[offset..(offset + length)]
            let nonce = Array<Byte>(12, repeat: 0)
            nonce[0..12] = header[4..16]
            let aead = st.cipher.getOrThrow()
            let ct = aead.Seal(nonce, body, Array<Byte>(0, repeat: 0))
            let encHeader = Array<Byte>(16, repeat: 0)
            AES(method.pskList[0]).encryptBlock(header, encHeader)
            let out = Array<Byte>(16 + eihLen + ct.size, repeat: 0)
            out[0..16] = encHeader[0..16]
            if (eihLen > 0) {
                out[16..(16 + eihLen)] = eih[0..eihLen]
            }
            out[(16 + eihLen)..out.size] = ct[0..ct.size]
            let (_, werr) = pc.WriteTo(out, 0, out.size, serverAddr)
            if (werr.isSome()) {
                return (0, werr)
            }
            return (length, None)
        } finally {
            mux.unlock()
        }
    }

    @OverflowWrapping
    public func ReadFrom(buffer: Array<Byte>, offset: Int64,
        length: Int64): (Int64, net.Addr, Option<Exception>) {
        let tmp = Array<Byte>(65535, repeat: 0)
        let (n, from, rerr) = pc.ReadFrom(tmp, 0, tmp.size)
        if (rerr.isSome()) {
            return (0, from, rerr)
        }
        mux.lock()
        try {
            let uPSK = method.pskList[method.pskList.size - 1]
            if (st.useChacha) {
                if (n < packetNonceSize2022 + 30) {
                    return (0, serverAddr, Some(Exception("ss 2022 udp: short packet")))
                }
                let nonce = Array<Byte>(packetNonceSize2022, repeat: 0)
                nonce[0..packetNonceSize2022] = tmp[0..packetNonceSize2022]
                let ct = Array<Byte>(n - packetNonceSize2022, repeat: 0)
                ct[0..ct.size] = tmp[packetNonceSize2022..n]
                let (plain, oerr) = st.udpCipher.getOrThrow().Open(nonce, ct,
                    Array<Byte>(0, repeat: 0))
                if (oerr.isSome()) {
                    return (0, serverAddr, oerr)
                }
                return parseResponseChacha(st, plain, buffer, offset, length, serverAddr)
            }
            if (n < 32) {
                return (0, serverAddr, Some(Exception("ss 2022 udp: short packet")))
            }
            let encHeader = Array<Byte>(16, repeat: 0)
            encHeader[0..16] = tmp[0..16]
            let header = Array<Byte>(16, repeat: 0)
            AES(uPSK).decryptBlock(encHeader, header)
            let sid = beU64Read(header, 0)
            let pid = beU64Read(header, 8)
            var cipher: AEAD
            var isNew = false
            if (sid == st.remoteSessionId && st.remoteCipher.isSome()) {
                cipher = st.remoteCipher.getOrThrow()
                if (!st.window.Check(pid)) {
                    return (0, serverAddr, Some(Exception("ss 2022 udp: duplicate packet")))
                }
            } else if (sid == st.lastRemoteSessionId && st.lastRemoteCipher.isSome()) {
                cipher = st.lastRemoteCipher.getOrThrow()
                if (!st.lastWindow.Check(pid)) {
                    return (0, serverAddr, Some(Exception("ss 2022 udp: duplicate packet")))
                }
            } else {
                let key = ss2022KeyFromSid(uPSK, sid, method.KeySaltLength)
                cipher = GCM(AES(key))
                isNew = true
            }
            let nonce = Array<Byte>(12, repeat: 0)
            nonce[0..12] = header[4..16]
            let ct = Array<Byte>(n - 16, repeat: 0)
            ct[0..ct.size] = tmp[16..n]
            let (plain, oerr) = cipher.Open(nonce, ct, Array<Byte>(0, repeat: 0))
            if (oerr.isSome()) {
                return (0, serverAddr, oerr)
            }
            if (isNew) {
                let now = ss2022NowSec()
                if (st.remoteSessionId != 0) {
                    if (now - st.lastRemoteSeen < 60) {
                        return (0, serverAddr, Some(Exception("ss 2022 udp: too many server sessions")))
                    }
                    st.lastRemoteSessionId = st.remoteSessionId
                    st.lastRemoteCipher = st.remoteCipher
                    st.lastRemoteSeen = now
                    st.lastWindow.Reset()
                }
                st.remoteSessionId = sid
                st.remoteCipher = Some(cipher)
                st.window.Reset()
            }
            if (sid == st.remoteSessionId) {
                st.window.Add(pid)
            } else {
                st.lastWindow.Add(pid)
                st.lastRemoteSeen = ss2022NowSec()
            }
            return parseResponseAES(plain, st.sessionId, buffer, offset, length, serverAddr)
        } finally {
            mux.unlock()
        }
    }

    public func LocalAddr(): net.Addr {
        return pc.LocalAddr()
    }

    public func Close(): Unit {
        pc.Close()
    }

    public func SetDeadline(t: Int64): Unit {
        pc.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        pc.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        pc.SetWriteDeadline(t)
    }
}

// parseResponseAES：明文 [1][epoch8][clientSid8][padLen2][pad][addrport][payload]。
func parseResponseAES(plain: Array<Byte>, sessionId: UInt64, buffer: Array<Byte>,
    offset: Int64, length: Int64, fallback: net.Addr): (Int64, net.Addr, Option<Exception>) {
    if (plain.size < 1 + 8 + 8 + 2) {
        return (0, fallback, Some(Exception("ss 2022 udp: short response")))
    }
    if (plain[0] != headerTypeServer) {
        return (0, fallback, Some(Exception("ss 2022 udp: bad response type")))
    }
    let epoch = Int64(beU64Read(plain, 1))
    let diff = ss2022NowSec() - epoch
    let absDiff = if (diff < 0) { -diff } else { diff }
    if (absDiff > 30) {
        return (0, fallback, Some(Exception("ss 2022 udp: bad timestamp")))
    }
    let clientSid = beU64Read(plain, 9)
    if (clientSid != sessionId) {
        return (0, fallback, Some(Exception("ss 2022 udp: bad client session id")))
    }
    let padLen = beU16Read(plain, 17)
    let ap0 = 19 + padLen
    if (ap0 > plain.size) {
        return (0, fallback, Some(Exception("ss 2022 udp: bad padding")))
    }
    return ss2022ReturnPayload(plain, ap0, buffer, offset, length, fallback)
}

// parseResponseChacha：明文 [sid8][pid8][1][epoch8][clientSid8][padLen2][pad][addrport][payload]。
func parseResponseChacha(st: SS2022UdpClientState, plain: Array<Byte>,
    buffer: Array<Byte>, offset: Int64, length: Int64,
    fallback: net.Addr): (Int64, net.Addr, Option<Exception>) {
    if (plain.size < 16 + 1 + 8 + 8 + 2) {
        return (0, fallback, Some(Exception("ss 2022 udp: short response")))
    }
    let sid = beU64Read(plain, 0)
    let pid = beU64Read(plain, 8)
    var isNew = false
    if (sid == st.remoteSessionId) {
        if (!st.window.Check(pid)) {
            return (0, fallback, Some(Exception("ss 2022 udp: duplicate packet")))
        }
    } else if (sid == st.lastRemoteSessionId) {
        if (!st.lastWindow.Check(pid)) {
            return (0, fallback, Some(Exception("ss 2022 udp: duplicate packet")))
        }
    } else {
        isNew = true
    }
    if (isNew) {
        let now = ss2022NowSec()
        if (st.remoteSessionId != 0) {
            if (now - st.lastRemoteSeen < 60) {
                return (0, fallback, Some(Exception("ss 2022 udp: too many server sessions")))
            }
            st.lastRemoteSessionId = st.remoteSessionId
            st.lastRemoteSeen = now
            st.lastWindow.Reset()
        }
        st.remoteSessionId = sid
        st.window.Reset()
    }
    if (sid == st.remoteSessionId) {
        st.window.Add(pid)
    } else {
        st.lastWindow.Add(pid)
        st.lastRemoteSeen = ss2022NowSec()
    }
    if (plain[16] != headerTypeServer) {
        return (0, fallback, Some(Exception("ss 2022 udp: bad response type")))
    }
    let epoch = Int64(beU64Read(plain, 17))
    let diff = ss2022NowSec() - epoch
    let absDiff = if (diff < 0) { -diff } else { diff }
    if (absDiff > 30) {
        return (0, fallback, Some(Exception("ss 2022 udp: bad timestamp")))
    }
    let clientSid = beU64Read(plain, 25)
    if (clientSid != st.sessionId) {
        return (0, fallback, Some(Exception("ss 2022 udp: bad client session id")))
    }
    let padLen = beU16Read(plain, 33)
    let ap0 = 35 + padLen
    if (ap0 > plain.size) {
        return (0, fallback, Some(Exception("ss 2022 udp: bad padding")))
    }
    return ss2022ReturnPayload(plain, ap0, buffer, offset, length, fallback)
}

// ss2022ReturnPayload：解析 addrport + 载荷，返回 (payloadLen, 来源 UDPAddr)。
func ss2022ReturnPayload(plain: Array<Byte>, ap0: Int64, buffer: Array<Byte>,
    offset: Int64, length: Int64, fallback: net.Addr): (Int64, net.Addr, Option<Exception>) {
    let (t, terr) = ParseSocksTarget(plain[ap0..plain.size])
    if (terr.isSome()) {
        return (0, fallback, terr)
    }
    if (t.Rest.size > length) {
        return (0, fallback, Some(Exception("ss 2022 udp: short buffer")))
    }
    buffer[offset..(offset + t.Rest.size)] = t.Rest[0..t.Rest.size]
    return (t.Rest.size, fallback, None)
}

// SS2022UdpSession：服务端按客户端 sessionId 维护的状态。
public class SS2022UdpSession {
    let clientSessionId: UInt64
    let serverSessionId: UInt64
    let uPSK: Array<Byte>
    let useChacha: Bool
    let remoteCipher: AEAD
    let respCipher: AEAD
    var packetId: UInt64 = 0
    var lastSeen: Int64 = 0
    let window: SlidingWindow2022 = SlidingWindow2022()
    let mux: Mutex = Mutex()

    init(clientSessionId: UInt64, uPSK: Array<Byte>, useChacha: Bool, keyLen: Int64) {
        this.clientSessionId = clientSessionId
        this.serverSessionId = ss2022RandU64()
        this.uPSK = uPSK
        this.useChacha = useChacha
        if (useChacha) {
            // chacha 形态：整包用基础 udpKey（psk）加解密，无 session 子键
            this.remoteCipher = XChaCha20Poly1305(uPSK)
            this.respCipher = XChaCha20Poly1305(uPSK)
        } else {
            let rkey = ss2022KeyFromSid(uPSK, clientSessionId, keyLen)
            let skey = ss2022KeyFromSid(uPSK, this.serverSessionId, keyLen)
            this.remoteCipher = GCM(AES(rkey))
            this.respCipher = GCM(AES(skey))
        }
    }
}

// SS2022UDPPacketInfo：服务端解析结果。
public class SS2022UDPPacketInfo {
    public let Target: Array<Byte>
    public let Payload: Array<Byte>
    public let User: String
    public let Session: SS2022UdpSession

    init(target: Array<Byte>, payload: Array<Byte>, user: String,
        session: SS2022UdpSession) {
        this.Target = target
        this.Payload = payload
        this.User = user
        this.Session = session
    }
}

// SS2022UDPHandler：服务端 UDP 解包/回包（sessions 无 TTL 淘汰 [-]）。
public class SS2022UDPHandler {
    private let method: Method2022
    private let users: Array<SS2022User>
    private let sessions: HashMap<UInt64, SS2022UdpSession>
    private let mux: Mutex

    public init(method: Method2022, users: Array<SS2022User>) {
        this.method = method
        this.users = users
        this.sessions = HashMap<UInt64, SS2022UdpSession>()
        this.mux = Mutex()
    }

    @OverflowWrapping
    public func Parse(data: Array<Byte>, from: net.Addr): (Option<SS2022UDPPacketInfo>, Option<Exception>) {
        let _ = from
        if (method.useChacha) {
            if (data.size < packetNonceSize2022 + 30) {
                return (None, Some(Exception("ss 2022 udp: short packet")))
            }
            let nonce = Array<Byte>(packetNonceSize2022, repeat: 0)
            nonce[0..packetNonceSize2022] = data[0..packetNonceSize2022]
            let uPSK = method.pskList[0]
            let aead = XChaCha20Poly1305(uPSK)
            let ct = Array<Byte>(data.size - packetNonceSize2022, repeat: 0)
            ct[0..ct.size] = data[packetNonceSize2022..data.size]
            let (plain, oerr) = aead.Open(nonce, ct, Array<Byte>(0, repeat: 0))
            if (oerr.isSome()) {
                return (None, oerr)
            }
            if (plain.size < 16 + 1 + 8 + 2) {
                return (None, Some(Exception("ss 2022 udp: short body")))
            }
            let sid = beU64Read(plain, 0)
            let pid = beU64Read(plain, 8)
            let sess = getOrCreateSession(sid, uPSK, true)
            if (!sess.window.Check(pid)) {
                return (None, Some(Exception("ss 2022 udp: duplicate packet")))
            }
            sess.window.Add(pid)
            if (plain[16] != headerTypeClient) {
                return (None, Some(Exception("ss 2022 udp: bad request type")))
            }
            let epoch = Int64(beU64Read(plain, 17))
            let diff = ss2022NowSec() - epoch
            let absDiff = if (diff < 0) { -diff } else { diff }
            if (absDiff > 30) {
                return (None, Some(Exception("ss 2022 udp: bad timestamp")))
            }
            let padLen = beU16Read(plain, 25)
            let ap0 = 27 + padLen
            if (ap0 > plain.size) {
                return (None, Some(Exception("ss 2022 udp: bad padding")))
            }
            return ss2022ServerParseTarget(plain, ap0, "", sess)
        }
        // AES 形态
        if (data.size < 32) {
            return (None, Some(Exception("ss 2022 udp: short packet")))
        }
        let encHeader = Array<Byte>(16, repeat: 0)
        encHeader[0..16] = data[0..16]
        let header = Array<Byte>(16, repeat: 0)
        AES(method.pskList[0]).decryptBlock(encHeader, header)
        let sid = beU64Read(header, 0)
        let pid = beU64Read(header, 8)
        var uPSK = method.pskList[0]
        var user = ""
        var off: Int64 = 16
        if (users.size > 0) {
            if (data.size < 48) {
                return (None, Some(Exception("ss 2022 udp: short eih")))
            }
            let encEih = Array<Byte>(16, repeat: 0)
            encEih[0..16] = data[16..32]
            let eih = Array<Byte>(16, repeat: 0)
            AES(method.pskList[0]).decryptBlock(encEih, eih)
            let hash = Array<Byte>(16, repeat: 0)
            for (j in 0..16) {
                hash[j] = UInt8(UInt32(eih[j] ^ header[j]) & 0xff)
            }
            var matched = false
            for (u in users) {
                let h = blake3Sum512(u.Psk)
                if (compareBytes(h[0..16], hash) == 0) {
                    uPSK = u.Psk
                    user = u.Name
                    matched = true
                    break
                }
            }
            if (!matched) {
                return (None, Some(Exception("ss 2022 udp: no matching user")))
            }
            off = 32
        }
        let sess = getOrCreateSession(sid, uPSK, false)
        if (!sess.window.Check(pid)) {
            return (None, Some(Exception("ss 2022 udp: duplicate packet")))
        }
        let nonce = Array<Byte>(12, repeat: 0)
        nonce[0..12] = header[4..16]
        let ct = Array<Byte>(data.size - off, repeat: 0)
        ct[0..ct.size] = data[off..data.size]
        let (plain, oerr) = sess.remoteCipher.Open(nonce, ct, Array<Byte>(0, repeat: 0))
        if (oerr.isSome()) {
            return (None, oerr)
        }
        sess.window.Add(pid)
        if (plain.size < 1 + 8 + 2) {
            return (None, Some(Exception("ss 2022 udp: short body")))
        }
        if (plain[0] != headerTypeClient) {
            return (None, Some(Exception("ss 2022 udp: bad request type")))
        }
        let epoch = Int64(beU64Read(plain, 1))
        let diff = ss2022NowSec() - epoch
        let absDiff = if (diff < 0) { -diff } else { diff }
        if (absDiff > 30) {
            return (None, Some(Exception("ss 2022 udp: bad timestamp")))
        }
        let padLen = beU16Read(plain, 9)
        let ap0 = 11 + padLen
        if (ap0 > plain.size) {
            return (None, Some(Exception("ss 2022 udp: bad padding")))
        }
        return ss2022ServerParseTarget(plain, ap0, user, sess)
    }

    func getOrCreateSession(sid: UInt64, uPSK: Array<Byte>,
        useChacha: Bool): SS2022UdpSession {
        mux.lock()
        try {
            let now = ss2022NowSec()
            if (let Some(s) <- sessions.get(sid)) {
                s.lastSeen = now
                return s
            }
            // 简易 TTL 淘汰：>2048 会话时清理 120s 未活动（对照上游 LruCache 语义）
            if (sessions.size > 2048) {
                let rm = ArrayList<UInt64>()
                for (k in sessions.keys()) {
                    let old = sessions.get(k).getOrThrow()
                    if (now - old.lastSeen > 120) {
                        rm.add(k)
                    }
                }
                for (k in rm) {
                    sessions.remove(k)
                }
            }
            let s = SS2022UdpSession(sid, uPSK, useChacha, method.KeySaltLength)
            s.lastSeen = now
            sessions.add(sid, s)
            return s
        } finally {
            mux.unlock()
        }
    }

    public func SessionCount(): Int64 {
        mux.lock()
        try {
            return sessions.size
        } finally {
            mux.unlock()
        }
    }

    @OverflowWrapping
    public func BuildResponse(sess: SS2022UdpSession, payload: Array<Byte>,
        destAddrPort: Array<Byte>): (Array<Byte>, Option<Exception>) {
        let destPort = UInt16(beU16Read(destAddrPort, destAddrPort.size - 2))
        let padLen = ss2022PacketPadding(destPort, payload.size)
        sess.mux.lock()
        try {
            sess.lastSeen = ss2022NowSec()
            let pid = sess.packetId
            sess.packetId += 1
            if (sess.useChacha) {
                let nonce = cryptoRand(packetNonceSize2022)
                let plainLen = 16 + 1 + 8 + 8 + 2 + padLen + destAddrPort.size + payload.size
                let plain = Array<Byte>(plainLen, repeat: 0)
                ss2022PutU64(plain, 0, sess.serverSessionId)
                ss2022PutU64(plain, 8, pid)
                plain[16] = headerTypeServer
                let eb = beU64Bytes(UInt64(ss2022NowSec()))
                plain[17..25] = eb[0..8]
                ss2022PutU64(plain, 25, sess.clientSessionId)
                let pb = beU16Bytes(padLen)
                plain[33] = pb[0]
                plain[34] = pb[1]
                let ap0 = 35 + padLen
                plain[ap0..(ap0 + destAddrPort.size)] = destAddrPort[0..destAddrPort.size]
                plain[(ap0 + destAddrPort.size)..plainLen] = payload[0..payload.size]
                let ct = sess.respCipher.Seal(nonce, plain, Array<Byte>(0, repeat: 0))
                let out = Array<Byte>(packetNonceSize2022 + ct.size, repeat: 0)
                out[0..packetNonceSize2022] = nonce[0..packetNonceSize2022]
                out[packetNonceSize2022..out.size] = ct[0..ct.size]
                return (out, None)
            }
            let header = Array<Byte>(16, repeat: 0)
            ss2022PutU64(header, 0, sess.serverSessionId)
            ss2022PutU64(header, 8, pid)
            let plainLen = 1 + 8 + 8 + 2 + padLen + destAddrPort.size + payload.size
            let plain = Array<Byte>(plainLen, repeat: 0)
            plain[0] = headerTypeServer
            let eb = beU64Bytes(UInt64(ss2022NowSec()))
            plain[1..9] = eb[0..8]
            ss2022PutU64(plain, 9, sess.clientSessionId)
            let pb = beU16Bytes(padLen)
            plain[17] = pb[0]
            plain[18] = pb[1]
            let ap0 = 19 + padLen
            plain[ap0..(ap0 + destAddrPort.size)] = destAddrPort[0..destAddrPort.size]
            plain[(ap0 + destAddrPort.size)..plainLen] = payload[0..payload.size]
            let nonce = Array<Byte>(12, repeat: 0)
            nonce[0..12] = header[4..16]
            let ct = sess.respCipher.Seal(nonce, plain, Array<Byte>(0, repeat: 0))
            let encHeader = Array<Byte>(16, repeat: 0)
            AES(sess.uPSK).encryptBlock(header, encHeader)
            let out = Array<Byte>(16 + ct.size, repeat: 0)
            out[0..16] = encHeader[0..16]
            out[16..out.size] = ct[0..ct.size]
            return (out, None)
        } finally {
            sess.mux.unlock()
        }
    }
}

func ss2022ServerParseTarget(plain: Array<Byte>, ap0: Int64, user: String,
    sess: SS2022UdpSession): (Option<SS2022UDPPacketInfo>, Option<Exception>) {
    let (t, terr) = ParseSocksTarget(plain[ap0..plain.size])
    if (terr.isSome()) {
        return (None, terr)
    }
    let addrLen = plain.size - ap0 - t.Rest.size
    let target = Array<Byte>(addrLen, repeat: 0)
    target[0..addrLen] = plain[ap0..(ap0 + addrLen)]
    return (Some(SS2022UDPPacketInfo(target, t.Rest, user, sess)), None)
}

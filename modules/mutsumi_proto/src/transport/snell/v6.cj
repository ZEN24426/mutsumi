package mutsumi_proto.transport.snell

// 对照 mihomo transport/snell/v6.go（unshaped / unsafe-raw 两种模式）。
// v6 沿用 v4 的 7B 头 [4][0][0][padLen BE16][payloadLen BE16] 与 salt+nonce 记录层，
// 但：reserved 必须为 0、padLen 必须为 0、无初始/节奏 padding；payloadLen=0 为 EOF 零块。
//   - unshaped：salt16 + AES-128-GCM(snellKDF(psk,salt,16))，头/载荷分别加密（nonce 各 +1）
//   - unsafe-raw：明文记录（无 salt/加密，仅调试/特殊部署）
// default（PSK 派生 profile：salt 散布/填充混插/记录尺寸节律）[-] 未移植。
// UDP 帧（PacketFrameWriter）写单记录，与 v4 包语义一致。

import std.collection.ArrayList
import std.time.DateTime
import std.sync.Mutex

import mutsumi_base.common.crypto.{AEAD, AES, GCM, cryptoRand, snellKDF}
import mutsumi_base.common.io
import mutsumi_base.common.net

public let V6ModeDefault: Int64 = 0
public let V6ModeUnshaped: Int64 = 1
public let V6ModeUnsafeRaw: Int64 = 2

let v6SaltSize: Int64 = 16
let v6HeaderPlainSize: Int64 = 7
let v6TagSize: Int64 = 16
let v6MaxPayload: Int64 = 0xffff

public func ParseV6Mode(name: String): (Int64, Option<Exception>) {
    if (name == "" || name == "default") {
        return (V6ModeDefault, None)
    }
    if (name == "unshaped") {
        return (V6ModeUnshaped, None)
    }
    if (name == "unsafe-raw") {
        return (V6ModeUnsafeRaw, None)
    }
    return (V6ModeDefault, Some(Exception("snell v6 unknown mode: ${name}")))
}

public func ValidateV6PSK(psk: Array<Byte>): Option<Exception> {
    if (psk.size < 12 || psk.size > 255) {
        return Some(Exception("snell v6 psk length must be between 12 and 255 bytes"))
    }
    return None
}

// V6Conn：v6 记录层（net.Conn + PacketFrameWriter）。
public class V6Conn <: net.Conn & PacketFrameWriter {
    private let conn: net.Conn
    private let psk: Array<Byte>
    private let mode: Int64
    private let writeMux: Mutex
    private var rAead: Option<AEAD> = None
    private let rNonce: Array<Byte> = Array<Byte>(12, repeat: 0)
    private var rSaltDone: Bool = false
    private var pending: Array<Byte> = Array<Byte>(0, repeat: 0)
    private var poff: Int64 = 0
    private var wAead: Option<AEAD> = None
    private var wSalt: Array<Byte> = Array<Byte>(0, repeat: 0)
    private let wNonce: Array<Byte> = Array<Byte>(12, repeat: 0)
    private var wSaltSent: Bool = false
    private let profile: Option<V6Profile>
    private var rSeq: UInt32 = 0
    private var wSeq: UInt32 = 0
    private var wChunkSize: Int64 = 0
    private var wLastWriteSec: Int64 = 0

    public init(conn: net.Conn, psk: Array<Byte>, mode: Int64) {
        this.conn = conn
        this.psk = psk
        this.mode = mode
        this.writeMux = Mutex()
        if (mode == V6ModeDefault) {
            this.profile = Some(V6Profile(psk))
        } else {
            this.profile = None
        }
    }

    func nowSec(): Int64 {
        return DateTime.now().toUnixTimeStamp().toSeconds()
    }

    // payloadLimitFor：shaped 发送节律（idle 重置按秒）。
    func payloadLimitFor(): Int64 {
        let now = nowSec()
        let p = profile.getOrThrow()
        if (wLastWriteSec == 0 || now - wLastWriteSec > p.idleResetSec) {
            wChunkSize = p.chunkInitial
        }
        if (wChunkSize == 0) {
            wChunkSize = p.chunkInitial
        }
        var limit = p.ChunkPayloadLimit(wSeq, wChunkSize)
        if (wSeq == 0) {
            limit = min64(limit, p.firstRecordCap)
        }
        wChunkSize = p.NextChunkSize(wChunkSize)
        wLastWriteSec = now
        return max64(1, min64(limit, v6MaxPayload))
    }

    // appendShapedRecord：按 profile 生成单条 shaped 记录并追加到 out。
    func appendShapedRecord(out: ArrayList<Byte>, payload: Array<Byte>): Unit {
        let p = profile.getOrThrow()
        let prefixLen = p.RecordPrefixLen(wSeq)
        var saltBlockLen: Int64 = 0
        var saltPrefixLen: Int64 = 0
        if (!wSaltSent) {
            saltBlockLen = p.saltBlockLen
            saltPrefixLen = saltBlockLen - v6SaltSize
        }
        let padLen = p.PaddingLen(wSeq, payload.size, prefixLen, saltPrefixLen, saltBlockLen)
        var payloadCipherLen: Int64 = 0
        if (payload.size > 0) {
            payloadCipherLen = payload.size + v6TagSize
        }
        let total = saltBlockLen + prefixLen + v6HeaderPlainSize + v6TagSize + padLen +
            payloadCipherLen
        let record = Array<Byte>(total, repeat: 0)
        var off: Int64 = 0
        if (saltBlockLen > 0) {
            let block = record[0..saltBlockLen]
            p.FillPadding(0xffffffff, block)
            p.WriteSaltBlock(wSalt, block)
            wSaltSent = true
        }
        off = saltBlockLen
        let prefix = record[off..(off + prefixLen)]
        p.FillPadding(wSeq, prefix)
        off += prefixLen

        let headerPlain = Array<Byte>(v6HeaderPlainSize, repeat: 0)
        headerPlain[0] = 4
        headerPlain[3] = UInt8((UInt32(padLen) >> 8) & 0xff)
        headerPlain[4] = UInt8(UInt32(padLen) & 0xff)
        headerPlain[5] = UInt8((UInt32(payload.size) >> 8) & 0xff)
        headerPlain[6] = UInt8(UInt32(payload.size) & 0xff)
        let aead = wAead.getOrThrow()
        let headerCipher = aead.Seal(wNonce, headerPlain, prefix)
        incNonceV4(wNonce)
        record[off..(off + headerCipher.size)] = headerCipher[0..headerCipher.size]
        off += v6HeaderPlainSize + v6TagSize

        let padding = record[off..(off + padLen)]
        p.FillPadding(wSeq, padding)
        off += padLen

        if (payload.size > 0) {
            let region = Array<Byte>(payloadCipherLen, repeat: 0)
            region[0..payload.size] = payload[0..payload.size]
            let sealed0 = aead.Seal(wNonce, region[0..payload.size], padding)
            incNonceV4(wNonce)
            region[0..sealed0.size] = sealed0[0..sealed0.size]
            p.MixPaddingPayload(wSeq, padding, region)
            record[off..(off + region.size)] = region[0..region.size]
        }
        wSeq += 1
        for (b in record) {
            out.add(b)
        }
    }

    // shapedReadRecord：default 记录读取（salt 块/前缀 AAD/padding 混插）。
    func shapedReadRecord(): (Array<Byte>, Option<Exception>) {
        let p = profile.getOrThrow()
        if (!rSaltDone) {
            let block = Array<Byte>(p.saltBlockLen, repeat: 0)
            let (_, e) = io.ReadFull(conn, block, 0, block.size)
            if (e.isSome()) {
                return (Array<Byte>(0, repeat: 0), e)
            }
            let salt = p.ExtractSalt(block)
            rAead = Some(GCM(AES(snellKDF(psk, salt, 16))))
            rSaltDone = true
        }
        let aead = rAead.getOrThrow()
        let prefixLen = p.RecordPrefixLen(rSeq)
        let head = Array<Byte>(prefixLen + v6HeaderPlainSize + v6TagSize, repeat: 0)
        let (_, he) = io.ReadFull(conn, head, 0, head.size)
        if (he.isSome()) {
            return (Array<Byte>(0, repeat: 0), he)
        }
        let prefix = Array<Byte>(prefixLen, repeat: 0)
        prefix[0..prefixLen] = head[0..prefixLen]
        let headerCipher = Array<Byte>(v6HeaderPlainSize + v6TagSize, repeat: 0)
        headerCipher[0..headerCipher.size] = head[prefixLen..head.size]
        let (header, oe) = aead.Open(rNonce, headerCipher, prefix)
        incNonceV4(rNonce)
        if (oe.isSome() || header.size < v6HeaderPlainSize || header[0] != 4) {
            if (oe.isSome()) {
                return (Array<Byte>(0, repeat: 0), oe)
            }
            return (Array<Byte>(0, repeat: 0), Some(Exception("snell v6 invalid record header")))
        }
        let padLen = Int64(header[3]) << 8 | Int64(header[4])
        let len = Int64(header[5]) << 8 | Int64(header[6])
        let seq = rSeq
        rSeq += 1
        if (len == 0) {
            if (padLen > 0) {
                let discard = Array<Byte>(padLen, repeat: 0)
                let (_, de) = io.ReadFull(conn, discard, 0, padLen)
                if (de.isSome()) {
                    return (Array<Byte>(0, repeat: 0), de)
                }
            }
            return (Array<Byte>(0, repeat: 0), Some(io.EOFException()))
        }
        let body = Array<Byte>(padLen + len + v6TagSize, repeat: 0)
        let (_, be) = io.ReadFull(conn, body, 0, body.size)
        if (be.isSome()) {
            return (Array<Byte>(0, repeat: 0), be)
        }
        let padding = Array<Byte>(padLen, repeat: 0)
        padding[0..padLen] = body[0..padLen]
        let payloadCipher = Array<Byte>(len + v6TagSize, repeat: 0)
        payloadCipher[0..payloadCipher.size] = body[padLen..body.size]
        p.MixPaddingPayload(seq, padding, payloadCipher)
        let (payload, oe2) = aead.Open(rNonce, payloadCipher, padding)
        incNonceV4(rNonce)
        return (payload, oe2)
    }

    func initReader(): Option<Exception> {
        if (mode == V6ModeUnshaped && !rSaltDone) {
            let salt = Array<Byte>(v6SaltSize, repeat: 0)
            let (_, e) = io.ReadFull(conn, salt, 0, v6SaltSize)
            if (e.isSome()) {
                return e
            }
            rAead = Some(GCM(AES(snellKDF(psk, salt, 16))))
            rSaltDone = true
        }
        return None
    }

    // readRecord：返回 payload；payloadLen=0 映射 EOF。
    func readRecord(): (Array<Byte>, Option<Exception>) {
        if (mode == V6ModeDefault) {
            return shapedReadRecord()
        }
        if (mode == V6ModeUnsafeRaw) {
            let hdr = Array<Byte>(v6HeaderPlainSize, repeat: 0)
            let (_, he) = io.ReadFull(conn, hdr, 0, v6HeaderPlainSize)
            if (he.isSome()) {
                return (Array<Byte>(0, repeat: 0), he)
            }
            if (hdr[0] != 4 || hdr[1] != 0 || hdr[2] != 0) {
                return (Array<Byte>(0, repeat: 0), Some(Exception("snell v6 invalid record header")))
            }
            let padLen = Int64(hdr[3]) << 8 | Int64(hdr[4])
            let len = Int64(hdr[5]) << 8 | Int64(hdr[6])
            if (padLen != 0) {
                return (Array<Byte>(0, repeat: 0), Some(Exception("snell v6 unexpected padding")))
            }
            if (len == 0) {
                return (Array<Byte>(0, repeat: 0), Some(io.EOFException()))
            }
            let payload = Array<Byte>(len, repeat: 0)
            let (_, pe) = io.ReadFull(conn, payload, 0, len)
            return (payload, pe)
        }
        let re = initReader()
        if (re.isSome()) {
            return (Array<Byte>(0, repeat: 0), re)
        }
        let aead = rAead.getOrThrow()
        let hdrCipher = Array<Byte>(v6HeaderPlainSize + v6TagSize, repeat: 0)
        let (_, he) = io.ReadFull(conn, hdrCipher, 0, hdrCipher.size)
        if (he.isSome()) {
            return (Array<Byte>(0, repeat: 0), he)
        }
        let (hdr, oe) = aead.Open(rNonce, hdrCipher, Array<Byte>(0, repeat: 0))
        incNonceV4(rNonce)
        if (oe.isSome()) {
            return (Array<Byte>(0, repeat: 0), oe)
        }
        if (hdr.size < 7 || hdr[0] != 4 || hdr[1] != 0 || hdr[2] != 0) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("snell v6 invalid record header")))
        }
        let padLen = Int64(hdr[3]) << 8 | Int64(hdr[4])
        let len = Int64(hdr[5]) << 8 | Int64(hdr[6])
        if (padLen != 0) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("snell v6 unexpected padding")))
        }
        if (len == 0) {
            return (Array<Byte>(0, repeat: 0), Some(io.EOFException()))
        }
        let payCipher = Array<Byte>(len + v6TagSize, repeat: 0)
        let (_, pe) = io.ReadFull(conn, payCipher, 0, payCipher.size)
        if (pe.isSome()) {
            return (Array<Byte>(0, repeat: 0), pe)
        }
        let (payload, oe2) = aead.Open(rNonce, payCipher, Array<Byte>(0, repeat: 0))
        incNonceV4(rNonce)
        return (payload, oe2)
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (poff < pending.size) {
            let avail = pending.size - poff
            let n = if (length < avail) { length } else { avail }
            b[offset..(offset + n)] = pending[poff..(poff + n)]
            poff += n
            if (poff == pending.size) {
                poff = 0
                pending = Array<Byte>(0, repeat: 0)
            }
            return (n, None)
        }
        let (payload, e) = readRecord()
        if (e.isSome()) {
            return (0, e)
        }
        let n = if (length < payload.size) { length } else { payload.size }
        b[offset..(offset + n)] = payload[0..n]
        if (n < payload.size) {
            pending = payload
            poff = n
        }
        return (n, None)
    }

    func ensureWriter(): Option<Exception> {
        if (wSaltSent) {
            return None
        }
        if (mode == V6ModeUnshaped || mode == V6ModeDefault) {
            let salt = cryptoRand(v6SaltSize)
            wAead = Some(GCM(AES(snellKDF(psk, salt, 16))))
            wSalt = salt
        }
        return None
    }

    // buildRecords：把 payloads 编码为一条连续字节串（含首 salt）。
    func buildRecords(payloads: Array<Array<Byte>>): Array<Byte> {
        let out = ArrayList<Byte>()
        if (mode == V6ModeUnshaped && !wSaltSent) {
            for (b in wSalt) {
                out.add(b)
            }
            wSaltSent = true
        }
        for (payload in payloads) {
            let header = Array<Byte>(7, repeat: 0)
            header[0] = 4
            header[5] = UInt8((UInt32(payload.size) >> 8) & 0xff)
            header[6] = UInt8(UInt32(payload.size) & 0xff)
            if (mode == V6ModeUnsafeRaw) {
                for (b in header) {
                    out.add(b)
                }
                for (b in payload) {
                    out.add(b)
                }
                continue
            }
            let aead = wAead.getOrThrow()
            let hdrCipher = aead.Seal(wNonce, header, Array<Byte>(0, repeat: 0))
            incNonceV4(wNonce)
            for (b in hdrCipher) {
                out.add(b)
            }
            if (payload.size > 0) {
                let payCipher = aead.Seal(wNonce, payload, Array<Byte>(0, repeat: 0))
                incNonceV4(wNonce)
                for (b in payCipher) {
                    out.add(b)
                }
            }
        }
        return out.toArray()
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        writeMux.lock()
        try {
            let we = ensureWriter()
            if (we.isSome()) {
                return (0, we)
            }
            if (mode == V6ModeDefault) {
                let out = ArrayList<Byte>()
                if (length == 0) {
                    let _ = payloadLimitFor()
                    appendShapedRecord(out, Array<Byte>(0, repeat: 0))
                } else {
                    var off = offset
                    let end = offset + length
                    while (off < end) {
                        let lim = payloadLimitFor()
                        var n = end - off
                        if (n > lim) {
                            n = lim
                        }
                        let part = Array<Byte>(n, repeat: 0)
                        part[0..n] = b[off..(off + n)]
                        appendShapedRecord(out, part)
                        off += n
                    }
                }
                let data = out.toArray()
                let (_, e) = writeAllObfs(conn, data)
                if (e.isSome()) {
                    return (0, e)
                }
                return (length, None)
            }
            if (length == 0) {
                let zero = Array<Array<Byte>>(1, repeat: Array<Byte>(0, repeat: 0))
                let out = buildRecords(zero)
                let (_, e) = writeAllObfs(conn, out)
                if (e.isSome()) {
                    return (0, e)
                }
                return (0, None)
            }
            let payloads = ArrayList<Array<Byte>>()
            var off = offset
            let end = offset + length
            while (off < end) {
                var n = end - off
                if (n > v6MaxPayload) {
                    n = v6MaxPayload
                }
                let part = Array<Byte>(n, repeat: 0)
                part[0..n] = b[off..(off + n)]
                payloads.add(part)
                off += n
            }
            let out = buildRecords(payloads.toArray())
            let (_, e) = writeAllObfs(conn, out)
            if (e.isSome()) {
                return (0, e)
            }
            return (length, None)
        } finally {
            writeMux.unlock()
        }
    }

    public func WritePacketFrame(b: Array<Byte>): (Int64, Option<Exception>) {
        writeMux.lock()
        try {
            let we = ensureWriter()
            if (we.isSome()) {
                return (0, we)
            }
            if (mode == V6ModeDefault) {
                let _ = payloadLimitFor()
                let out = ArrayList<Byte>()
                appendShapedRecord(out, b)
                let data = out.toArray()
                let (_, e) = writeAllObfs(conn, data)
                if (e.isSome()) {
                    return (0, e)
                }
                return (b.size, None)
            }
            let one = Array<Array<Byte>>(1, repeat: b)
            let out = buildRecords(one)
            let (_, e) = writeAllObfs(conn, out)
            if (e.isSome()) {
                return (0, e)
            }
            return (b.size, None)
        } finally {
            writeMux.unlock()
        }
    }

    public func Close(): Unit {
        conn.Close()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        conn.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        conn.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        conn.SetWriteDeadline(t)
    }
}

func writeAllObfs(conn: net.Conn, b: Array<Byte>): (Int64, Option<Exception>) {
    var off: Int64 = 0
    while (off < b.size) {
        let (n, e) = conn.Write(b, off, b.size - off)
        if (e.isSome()) {
            return (off, e)
        }
        if (n <= 0) {
            return (off, Some(Exception("snell v6 short write")))
        }
        off += n
    }
    return (b.size, None)
}

// StreamConnV6：v6 请求/回复层（与 v4 相同 Snell 外壳，记录层用 V6Conn）。
public func StreamConnV6(conn: net.Conn, psk: Array<Byte>, mode: Int64): Snell {
    return Snell(V6Conn(conn, psk, mode), false)
}

public func ServerStreamConnV6(conn: net.Conn, psk: Array<Byte>, mode: Int64): Snell {
    return Snell(V6Conn(conn, psk, mode), true)
}
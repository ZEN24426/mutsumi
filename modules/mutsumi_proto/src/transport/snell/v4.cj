package mutsumi_proto.transport.snell

// 对照 mihomo transport/snell/v4.go：Snell v4 记录层。
// 帧格式（salt 仅首帧）：[salt16?][Seal(nonce, 7B header)][padding?][Seal(nonce, payload)]
//   header = [4][0][0][padLen BE16][payloadLen BE16]
// 首帧携带 0x100..0x1FF 初始 padding（比特计数伪装）；payloadLimit 按时间/上帧节奏增长。
// 差异：zero chunk（payloadLen=0 且无 padding）按 EOF 处理（上游 ErrZeroChunk 由上层转义）。

import std.sync.Mutex
import std.time.DateTime

import mutsumi_base.common.crypto.{AES, AEAD, GCM, cryptoRand, snellKDF}
import mutsumi_base.common.io
import mutsumi_base.common.net

let v4SaltSize: Int64 = 16
let v4NonceSize: Int64 = 12
let v4HeaderPlainSize: Int64 = 7
let v4HeaderCipherSize: Int64 = v4HeaderPlainSize + 16
let v4FrameSize: Int64 = 1460
let v4InitialPaddingMin: Int64 = 0x100
let v4InitialPaddingSpan: Int64 = 0x100

func nowMs(): Int64 {
    return DateTime.now().toUnixTimeStamp().toMilliseconds()
}

func incNonceV4(nonce: Array<Byte>): Unit {
    for (i in 0..nonce.size) {
        nonce[i] = UInt8((UInt32(nonce[i]) + 1) & 0xff)
        if (nonce[i] != 0) {
            return
        }
    }
}

func beU16(b: Array<Byte>, off: Int64): Int64 {
    return (Int64(b[off]) << 8) | Int64(b[off + 1])
}

func putBeU16(b: Array<Byte>, off: Int64, v: Int64): Unit {
    b[off] = UInt8((UInt32(v) >> 8) & 0xff)
    b[off + 1] = UInt8(UInt32(v) & 0xff)
}

// cryptoRandomInt：均匀取 [0,max)。
func cryptoRandomInt(max: Int64): Int64 {
    if (max <= 0) {
        return 0
    }
    var v: UInt64 = 0
    let b = cryptoRand(8)
    for (i in 0..8) {
        v = (v << 8) | UInt64(b[i])
    }
    return Int64(v % UInt64(max))
}

func randomUnitFloat64(): Float64 {
    var v: UInt64 = 0
    let b = cryptoRand(8)
    for (i in 0..8) {
        v = (v << 8) | UInt64(b[i])
    }
    return Float64(v >> 11) / 9007199254740992.0 // 2^53
}

func countPayloadOnes(payloadCipher: Array<Byte>): Int64 {
    let limit = payloadCipher.size - (payloadCipher.size % 4)
    var ones: Int64 = 0
    for (i in 0..limit) {
        let x = UInt32(payloadCipher[i])
        // popcount 8 位
        var y = x
        y = y - ((y >> 1) & 0x55555555)
        y = (y & 0x33333333) + ((y >> 2) & 0x33333333)
        y = (y + (y >> 4)) & 0x0F0F0F0F
        ones += Int64((y * 0x01010101) >> 24)
    }
    return ones
}

func swapPadding(padding: Array<Byte>, payloadCipher: Array<Byte>): Unit {
    var limit = padding.size
    if (payloadCipher.size < limit) {
        limit = payloadCipher.size
    }
    var i: Int64 = 0
    while (i < limit) {
        let t = padding[i]
        padding[i] = payloadCipher[i]
        payloadCipher[i] = t
        i += 2
    }
}

func makeV4RandomPadding(length: Int64): Array<Byte> {
    return cryptoRand(length)
}

func makeV4BitCountPadding(length: Int64, oneBits: Int64): Array<Byte> {
    let totalBits = 8 * length
    if (oneBits < 0 || oneBits > totalBits) {
        throw IllegalArgumentException("snell v4 invalid padding bit count")
    }
    let bitset = Array<Byte>(totalBits, repeat: 0)
    for (i in 0..oneBits) {
        bitset[i] = 1
    }
    var i = totalBits - 1
    while (i > 0) {
        let j = cryptoRandomInt(i + 1)
        let t = bitset[i]
        bitset[i] = bitset[j]
        bitset[j] = t
        i -= 1
    }
    let padding = Array<Byte>(length, repeat: 0)
    for (idx in 0..totalBits) {
        if (bitset[idx] == 1) {
            padding[idx / 8] |= UInt8(1 << UInt32(idx % 8))
        }
    }
    return padding
}

func makeV4Padding(payloadCipher: Array<Byte>, paddingLength: Int64): Array<Byte> {
    if (paddingLength <= 0) {
        return Array<Byte>(0, repeat: 0)
    }
    let payloadOnes = countPayloadOnes(payloadCipher)
    let payloadZeros = 8 * Int64(payloadCipher.size) - payloadOnes
    if (payloadZeros <= 0) {
        return makeV4RandomPadding(paddingLength)
    }
    let ratio = Float64(payloadOnes) / Float64(payloadZeros)
    if (ratio <= 0.5 || ratio >= 1.6) {
        return makeV4RandomPadding(paddingLength)
    }
    var targetRatioBase = 1.6
    if (payloadZeros < payloadOnes) {
        targetRatioBase = 0.4
    }
    let targetRatio = targetRatioBase + randomUnitFloat64() / 10.0
    let totalBits = Float64(8 * (paddingLength + Int64(payloadCipher.size)))
    let targetOnes = Int64(totalBits * (targetRatio / (targetRatio + 1.0)) - Float64(payloadOnes))
    if (targetOnes < 0 || targetOnes > 8 * paddingLength) {
        return makeV4RandomPadding(paddingLength)
    }
    return makeV4BitCountPadding(paddingLength, targetOnes)
}

// v4Reader：按帧读取并解密；帧内余量缓存。
class v4Reader {
    private let reader: io.Reader
    private let aead: AEAD
    private let nonce: Array<Byte>
    private var buf: Option<Array<Byte>>
    private var offset: Int64

    init(reader: io.Reader, aead: AEAD) {
        this.reader = reader
        this.aead = aead
        this.nonce = Array<Byte>(aead.NonceSize(), repeat: 0)
        this.buf = None
        this.offset = 0
    }

    func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (let Some(data) <- buf) {
            let avail = data.size - this.offset
            let n = if (length < avail) { length } else { avail }
            b[offset..(offset + n)] = data[this.offset..(this.offset + n)]
            this.offset += n
            if (this.offset == data.size) {
                this.buf = None
            }
            return (n, None)
        }
        let (payload, err) = readFrame()
        if (err.isSome()) {
            return (0, err)
        }
        let n = if (length < payload.size) { length } else { payload.size }
        b[offset..(offset + n)] = payload[0..n]
        if (n < payload.size) {
            this.offset = n
            this.buf = Some(payload)
        }
        return (n, None)
    }

    private func readFrame(): (Array<Byte>, Option<Exception>) {
        let headerCipher = Array<Byte>(v4HeaderCipherSize, repeat: 0)
        let (_, herr) = io.ReadFull(reader, headerCipher, 0, headerCipher.size)
        if (herr.isSome()) {
            return (Array<Byte>(0, repeat: 0), herr)
        }
        let (header, oerr) = aead.Open(nonce, headerCipher, Array<Byte>(0, repeat: 0))
        incNonceV4(nonce)
        if (oerr.isSome()) {
            return (Array<Byte>(0, repeat: 0), oerr)
        }
        if (header.size != v4HeaderPlainSize || header[0] != 4) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("snell v4 invalid frame header")))
        }
        let paddingLength = beU16(header, 3)
        let payloadLength = beU16(header, 5)
        if (payloadLength == 0) {
            if (paddingLength != 0) {
                return (Array<Byte>(0, repeat: 0),
                    Some(Exception("snell v4 zero chunk with padding")))
            }
            // 半关闭零块 → EOF
            return (Array<Byte>(0, repeat: 0), Some(io.EOFException()))
        }
        if (payloadLength > maxLength || paddingLength > maxLength) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("snell v4 frame too large")))
        }
        let payloadCipherLength = payloadLength + aead.Overhead()
        let frame = Array<Byte>(paddingLength + payloadCipherLength, repeat: 0)
        let (_, ferr) = io.ReadFull(reader, frame, 0, frame.size)
        if (ferr.isSome()) {
            return (Array<Byte>(0, repeat: 0), ferr)
        }
        if (paddingLength > 0) {
            let padding = frame[0..paddingLength]
            let payloadCipher = frame[paddingLength..frame.size]
            swapPadding(padding, payloadCipher)
            for (i in 0..padding.size) {
                frame[i] = padding[i]
            }
            for (i in 0..payloadCipher.size) {
                frame[paddingLength + i] = payloadCipher[i]
            }
        }
        let payloadCipher = frame[paddingLength..frame.size]
        let (payload, perr) = aead.Open(nonce, payloadCipher, Array<Byte>(0, repeat: 0))
        incNonceV4(nonce)
        if (perr.isSome()) {
            return (Array<Byte>(0, repeat: 0), perr)
        }
        return (payload, None)
    }
}

// v4Writer：首帧盐 + 加密帧；初始/帧 padding 与 payloadLimit 节奏。
class v4Writer {
    private let w: io.Writer
    private let aead: AEAD
    private let nonce: Array<Byte>
    private let salt: Array<Byte>
    private var saltSent: Bool
    private let initialPaddingLength: Int64
    private var payloadLimit: Int64
    private var lastWrite: Option<Int64>
    private let mux: Mutex

    init(w: io.Writer, psk: Array<Byte>) {
        this.w = w
        this.salt = cryptoRand(v4SaltSize)
        this.aead = GCM(AES(snellKDF(psk, salt, 16)))
        this.nonce = Array<Byte>(v4NonceSize, repeat: 0)
        this.saltSent = false
        this.initialPaddingLength = v4InitialPaddingMin + cryptoRandomInt(v4InitialPaddingSpan)
        this.payloadLimit = 0
        this.lastWrite = None
        this.mux = Mutex()
    }

    func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        mux.lock()
        try {
            return writeLocked(b, offset, length)
        } finally {
            mux.unlock()
        }
    }

    func writeLocked(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length == 0) {
            let err = writeFrame(Array<Byte>(0, repeat: 0), 0)
            if (err.isSome()) {
                return (0, err)
            }
            return (0, None)
        }
        var written: Int64 = 0
        while (written < length) {
            var limit = nextPayloadLimit()
            if (limit <= 0 || limit > maxLength) {
                limit = maxLength
            }
            var end = written + limit
            if (end > length) {
                end = length
            }
            let chunk = Array<Byte>(end - written, repeat: 0)
            chunk[0..(end - written)] = b[(offset + written)..(offset + end)]
            let paddingLength = nextFramePaddingLength(chunk.size)
            let err = writeFrame(chunk, paddingLength)
            if (err.isSome()) {
                return (written, err)
            }
            written = end
        }
        return (written, None)
    }

    // writePacketFrame：UDP 帧直写（带首帧 padding 与 payloadLimit 无关的帧封装）。
    func writePacketFrame(payload: Array<Byte>): (Int64, Option<Exception>) {
        mux.lock()
        try {
            if (payload.size > maxLength) {
                return (0, Some(Exception("snell v4 frame too large")))
            }
            let paddingLength = nextFramePaddingLength(payload.size)
            let err = writeFrame(payload, paddingLength)
            if (err.isSome()) {
                return (0, err)
            }
            return (Int64(payload.size), None)
        } finally {
            mux.unlock()
        }
    }

    private func nextPayloadLimit(): Int64 {
        let now = nowMs()
        var limit: Int64
        match (lastWrite) {
            case None =>
                limit = v4FrameSize - 55 - initialPaddingLength
            case Some(last) =>
                if (now - last > 30000) {
                    limit = v4FrameSize - 39
                } else {
                    limit = payloadLimit
                }
        }
        lastWrite = Some(now)
        if (limit <= maxLength - 1) {
            var next = limit + v4FrameSize - 39
            if (next > maxLength) {
                next = maxLength
            }
            payloadLimit = next
        } else {
            payloadLimit = maxLength
        }
        return limit
    }

    private func nextFramePaddingLength(payloadLength: Int64): Int64 {
        if (saltSent || payloadLength == 0) {
            return 0
        }
        return initialPaddingLength
    }

    func writeFrame(payload: Array<Byte>, paddingLength: Int64): Option<Exception> {
        if (payload.size > maxLength || paddingLength > maxLength) {
            return Some(Exception("snell v4 frame too large"))
        }
        if (payload.size == 0 && paddingLength != 0) {
            return Some(Exception("snell v4 zero chunk with padding"))
        }
        let header = Array<Byte>(v4HeaderPlainSize, repeat: 0)
        header[0] = 4
        putBeU16(header, 3, paddingLength)
        putBeU16(header, 5, Int64(payload.size))
        let headerCipher = aead.Seal(nonce, header, Array<Byte>(0, repeat: 0))
        incNonceV4(nonce)
        var payloadCipher = Array<Byte>(0, repeat: 0)
        if (payload.size > 0) {
            payloadCipher = aead.Seal(nonce, payload, Array<Byte>(0, repeat: 0))
            incNonceV4(nonce)
        }
        var frameLen = headerCipher.size + paddingLength + payloadCipher.size
        if (!saltSent) {
            frameLen += v4SaltSize
        }
        let frame = Array<Byte>(frameLen, repeat: 0)
        var off: Int64 = 0
        if (!saltSent) {
            frame[0..v4SaltSize] = salt[0..v4SaltSize]
            off = v4SaltSize
            saltSent = true
        }
        frame[off..(off + headerCipher.size)] = headerCipher[0..headerCipher.size]
        off += headerCipher.size
        if (paddingLength > 0) {
            let padding = makeV4Padding(payloadCipher, paddingLength)
            swapPadding(padding, payloadCipher)
            frame[off..(off + paddingLength)] = padding[0..paddingLength]
            off += paddingLength
        }
        if (payloadCipher.size > 0) {
            frame[off..(off + payloadCipher.size)] = payloadCipher[0..payloadCipher.size]
        }
        let (_, err) = w.Write(frame, 0, frame.size)
        return err
    }
}

// V4Conn：v4 记录层 Conn（PacketFrameWriter 支持 UDP 帧直写）。
public class V4Conn <: net.Conn & PacketFrameWriter {
    private let conn: net.Conn
    private let psk: Array<Byte>
    private var r: Option<v4Reader>
    private var w: Option<v4Writer>

    init(conn: net.Conn, psk: Array<Byte>) {
        this.conn = conn
        this.psk = psk
        this.r = None
        this.w = None
    }

    private func initReader(): Option<Exception> {
        let salt = Array<Byte>(v4SaltSize, repeat: 0)
        let (_, err) = io.ReadFull(conn, salt, 0, salt.size)
        if (err.isSome()) {
            return err
        }
        let aead = GCM(AES(snellKDF(psk, salt, 16)))
        r = Some(v4Reader(conn, aead))
        return None
    }

    private func initWriter(): Option<Exception> {
        w = Some(v4Writer(conn, psk))
        return None
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (r.isNone()) {
            let err = initReader()
            if (err.isSome()) {
                return (0, err)
            }
        }
        return r.getOrThrow().Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (w.isNone()) {
            let err = initWriter()
            if (err.isSome()) {
                return (0, err)
            }
        }
        return w.getOrThrow().Write(b, offset, length)
    }

    public func WritePacketFrame(b: Array<Byte>): (Int64, Option<Exception>) {
        if (b.size > maxLength) {
            return (0, Some(Exception("snell v4 frame too large")))
        }
        if (w.isNone()) {
            let err = initWriter()
            if (err.isSome()) {
                return (0, err)
            }
        }
        return w.getOrThrow().writePacketFrame(b)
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
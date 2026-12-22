package mutsumi_proto.transport.vmess

// 对照 mihomo transport/vmess/conn.go。
// 差异：
//   - sendRequest/recvResponse 的确定性部分拆纯函数（buildRequestBody/
//     sealLegacyHeader），rand/timestamp 由 newConnEx 注入（默认 cryptoRand/
//     当前时间），便于官方向量对拍；
//   - Go io.ReadFull(vc.Conn, ...) → mutsumi_base.common.io.ReadFull（同契约）；
//   - AEAD 响应头两段 GCM Open 复用本包 kdf 与 common.crypto.GCM；
//   - timestamp 用 Unix 秒（Go time.Time.Unix()）。

import std.collection.ArrayList

import std.time.DateTime

import mutsumi_base.common.crypto.*
import mutsumi_base.common.io
import mutsumi_base.common.md5.MD5
import mutsumi_base.common.net

// Conn wrapper a net.Conn with vmess protocol
public class VmessConn <: net.Conn {
    private let conn: net.Conn
    private let reader: io.Reader
    private let writer: io.Writer
    private let id: ID
    private let dst: DstAddr
    private let reqBodyIV: Array<Byte>
    private let reqBodyKey: Array<Byte>
    private let respBodyIV: Array<Byte>
    private let respBodyKey: Array<Byte>
    private let respV: Byte
    private let security: Byte
    private let isAead: Bool
    private let timestamp: Int64
    private var received: Bool

    init(conn: net.Conn, reader: io.Reader, writer: io.Writer, id: ID, dst: DstAddr,
        reqBodyIV: Array<Byte>, reqBodyKey: Array<Byte>, respBodyIV: Array<Byte>,
        respBodyKey: Array<Byte>, respV: Byte, security: Byte, isAead: Bool, timestamp: Int64) {
        this.conn = conn
        this.reader = reader
        this.writer = writer
        this.id = id
        this.dst = dst
        this.reqBodyIV = reqBodyIV
        this.reqBodyKey = reqBodyKey
        this.respBodyIV = respBodyIV
        this.respBodyKey = respBodyKey
        this.respV = respV
        this.security = security
        this.isAead = isAead
        this.timestamp = timestamp
        this.received = false
    }

    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return writer.Write(buffer, offset, length)
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (received) {
            return reader.Read(buffer, offset, length)
        }
        let err = recvResponse()
        if (err.isSome()) {
            return (0, err)
        }
        received = true
        return reader.Read(buffer, offset, length)
    }

    // net.Conn 转发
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

    // internal（包级 newConnEx 需调用；private 类成员对包级函数不可见）
    func sendRequest(): Option<Exception> {
        let p = Int64(cryptoRand(1)[0]) % 16
        let padding = cryptoRand(p)
        let command = if (dst.UDP) { CommandUDP } else { CommandTCP }
        let body = buildRequestBody(reqBodyIV, reqBodyKey, respV, security, command,
            dst.Port, dst.AddrType, dst.Addr, p, padding)
        if (isAead) {
            let out = sealVMessAEADHeader(id.CmdKey, body, timestamp,
                cryptoRand(4), cryptoRand(8))
            let (_, err) = conn.Write(out, 0, out.size)
            return err
        }
        let out = sealLegacyHeader(id.UUID.bytes, id.CmdKey, body, timestamp)
        let (_, err) = conn.Write(out, 0, out.size)
        return err
    }

    private func recvResponse(): Option<Exception> {
        var buf = Array<Byte>(0, repeat: 0)
        if (!isAead) {
            let stream = CFB(AES(respBodyKey), respBodyIV, decrypt: true)
            buf = Array<Byte>(4, repeat: 0)
            let (_, err) = io.ReadFull(conn, buf, 0, 4)
            if (err.isSome()) {
                return err
            }
            stream.XORKeyStream(buf, buf)
        } else {
            let lenKey = sliceOf(kdf(respBodyKey, [kdfSaltConstAEADRespHeaderLenKey.toArray()]), 0, 16)
            let lenIV = sliceOf(kdf(respBodyIV, [kdfSaltConstAEADRespHeaderLenIV.toArray()]), 0, 12)
            let lenAEAD = GCM(AES(lenKey))
            let encLen = Array<Byte>(18, repeat: 0)
            let (_, err) = io.ReadFull(conn, encLen, 0, 18)
            if (err.isSome()) {
                return err
            }
            let (lenPlain, oerr) = lenAEAD.Open(lenIV, encLen, Array<Byte>(0, repeat: 0))
            if (oerr.isSome()) {
                return Some(oerr.getOrThrow())
            }
            let respLen = Int64(lenPlain[0]) << 8 | Int64(lenPlain[1])

            let payKey = sliceOf(kdf(respBodyKey, [kdfSaltConstAEADRespHeaderPayloadKey.toArray()]), 0, 16)
            let payIV = sliceOf(kdf(respBodyIV, [kdfSaltConstAEADRespHeaderPayloadIV.toArray()]), 0, 12)
            let payAEAD = GCM(AES(payKey))
            let encPay = Array<Byte>(respLen + 16, repeat: 0)
            let (_, err2) = io.ReadFull(conn, encPay, 0, respLen + 16)
            if (err2.isSome()) {
                return err2
            }
            let (plain, oerr2) = payAEAD.Open(payIV, encPay, Array<Byte>(0, repeat: 0))
            if (oerr2.isSome()) {
                return Some(oerr2.getOrThrow())
            }
            buf = plain
            if (buf.size < 4) {
                return Some(Exception("unexpected buffer length"))
            }
        }

        if (buf[0] != respV) {
            return Some(Exception("unexpected response header"))
        }
        if (buf[2] != 0) {
            return Some(Exception("dynamic port is not supported now"))
        }
        return None
    }
}

// buildRequestBody：请求体明文 + fnv1a 校验
//（Ver IV Key V Opt P Sec Reserve Cmd Port AddrType Addr [padding] FNV1a32）。
public func buildRequestBody(reqBodyIV: Array<Byte>, reqBodyKey: Array<Byte>, respV: Byte,
    security: Byte, command: Byte, port: UInt16, addrType: Byte, addr: Array<Byte>,
    p: Int64, padding: Array<Byte>, omitAddr!: Bool = false,
    option!: Byte = OptionChunkStream): Array<Byte> {
    let out = ArrayList<Byte>()
    out.add(Version)
    for (b in reqBodyIV) {
        out.add(b)
    }
    for (b in reqBodyKey) {
        out.add(b)
    }
    out.add(respV)
    out.add(option)
    out.add(UInt8(((p << 4) | Int64(security)) & 0xff))
    out.add(0)
    out.add(command)
    if (!omitAddr) {
        out.add(UInt8((UInt32(port) >> 8) & 0xff))
        out.add(UInt8(UInt32(port) & 0xff))
        out.add(addrType)
        for (b in addr) {
            out.add(b)
        }
    }
    for (b in padding) {
        out.add(b)
    }
    let body = out.toArray()
    let fnv = fnv1a32(body)
    let withFnv = ArrayList<Byte>()
    for (b in body) {
        withFnv.add(b)
    }
    withFnv.add(UInt8((fnv >> 24) & 0xff))
    withFnv.add(UInt8((fnv >> 16) & 0xff))
    withFnv.add(UInt8((fnv >> 8) & 0xff))
    withFnv.add(UInt8(fnv & 0xff))
    return withFnv.toArray()
}

// sealLegacyHeader：hmac-md5(uuid, BE64(ts)) || AES-CFB(cmdKey, hashTimestamp(ts))(body)。
public func sealLegacyHeader(uuidBytes: Array<Byte>, cmdKey: Array<Byte>, body: Array<Byte>,
    timestamp: Int64): Array<Byte> {
    let ts = Array<Byte>(8, repeat: 0)
    putBE64(ts, 0, UInt64(timestamp))
    let hmacPart = hmacMD5(uuidBytes, ts)
    let stream = CFB(AES(cmdKey), hashTimestamp(timestamp))
    let enc = Array<Byte>(body.size, repeat: 0)
    stream.XORKeyStream(enc, body)
    let out = ArrayList<Byte>()
    for (b in hmacPart) {
        out.add(b)
    }
    for (b in enc) {
        out.add(b)
    }
    return out.toArray()
}

// hashTimestamp：md5(BE64(ts) 重复 4 次)。
public func hashTimestamp(t: Int64): Array<Byte> {
    let h = MD5()
    let ts = Array<Byte>(8, repeat: 0)
    putBE64(ts, 0, UInt64(t))
    for (_ in 0..4) {
        h.write(ts)
    }
    return h.finish()
}

// newConn return a Conn instance（随机材料与时间戳内部生成）。
public func newConn(conn: net.Conn, id: ID, dst: DstAddr, security: Byte,
    isAead: Bool): (net.Conn, Option<Exception>) {
    return newConnEx(conn, id, dst, security, isAead)
}

// newConnEx：randSource（33 字节）/timestamp（Unix 秒）可注入，None/负值时
// 内部取 cryptoRand/当前时间。
public func newConnEx(conn: net.Conn, id: ID, dst: DstAddr, security: Byte, isAead: Bool,
    randSource!: Option<Array<Byte>> = None, timestamp!: Int64 = -1): (net.Conn, Option<Exception>) {
    let randBytes = randSource ?? cryptoRand(33)
    let ts = if (timestamp >= 0) { timestamp } else { DateTime.now().toUnixTimeStamp().toSeconds() }

    let reqBodyIV = sliceOf(randBytes, 0, 16)
    let reqBodyKey = sliceOf(randBytes, 16, 32)
    let respV = randBytes[32]

    var respBodyKey: Array<Byte>
    var respBodyIV: Array<Byte>
    if (isAead) {
        let bk = SHA256()
        bk.write(reqBodyKey)
        respBodyKey = sliceOf(bk.finish(), 0, 16)
        let bi = SHA256()
        bi.write(reqBodyIV)
        respBodyIV = sliceOf(bi.finish(), 0, 16)
    } else {
        let bk = MD5()
        bk.write(reqBodyKey)
        respBodyKey = bk.finish()
        let bi = MD5()
        bi.write(reqBodyIV)
        respBodyIV = bi.finish()
    }

    var reader: io.Reader
    var writer: io.Writer
    // 注意：Cangjie match 的 case 标识符是绑定模式（永真），let 常量不可作
    // 常量模式——security 分派必须用 if-else 显式比较。
    if (security == SecurityNone) {
        reader = ChunkReader(conn)
        writer = ChunkWriter(conn)
    } else if (security == SecurityAES128GCM) {
        writer = AeadWriter(conn, GCM(AES(reqBodyKey)), reqBodyIV)
        reader = AeadReader(conn, GCM(AES(respBodyKey)), respBodyIV)
    } else if (security == SecurityCHACHA20POLY1305) {
        let wk = chachaKeyFrom(reqBodyKey)
        writer = AeadWriter(conn, ChaCha20Poly1305(wk), reqBodyIV)
        let rk = chachaKeyFrom(respBodyKey)
        reader = AeadReader(conn, ChaCha20Poly1305(rk), respBodyIV)
    } else {
        return (conn, Some(Exception("unknown security: ${security}")))
    }

    let c = VmessConn(conn, reader, writer, id, dst, reqBodyIV, reqBodyKey, respBodyIV,
        respBodyKey, respV, security, isAead, ts)
    let err = c.sendRequest()
    if (err.isSome()) {
        return (conn, err)
    }
    return (c, None)
}

// chachaKeyFrom：md5(key) || md5(md5(key)[0..16]) 拼 32 字节 chacha20poly1305 key。
public func chachaKeyFrom(key: Array<Byte>): Array<Byte> {
    let t1 = MD5()
    t1.write(key)
    let first = t1.finish()
    let t2 = MD5()
    t2.write(sliceOf(first, 0, 16))
    let out = Array<Byte>(32, repeat: 0)
    for (i in 0..16) {
        out[i] = first[i]
        out[16 + i] = t2.finish()[i]
    }
    return out
}

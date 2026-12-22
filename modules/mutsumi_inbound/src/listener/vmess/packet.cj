package mutsumi_inbound.listener.vmess

// 对齐 sing-vmess service.go 的 rawServerConn/serverConn/serverPacketConn（批 38）。
//
// 实现要点（对照上游）：
//   - serverConn.Read = 解密请求流（reader）；Write 惰性 writeResponse：
//     首写先写 AEAD 响应头（kdf(respBodyKey, AEADRespHeader*) 两段 GCM，
//     38 字节）再构建响应 writer
//   - 响应头明文 [responseHeader, option, 0, 0]（4 字节）
//   - 响应 body：respBodyKey=SHA256(reqBodyKey)[:16]、
//     respBodyIV=SHA256(reqBodyIV)[:16]（与客户端 recvResponse 对偶）
//   - UDP Packet.WriteBack → serverConn.Write（一个 chunk = 一个 UDP 包，
//     目标固定为请求头 destination，addr 参数忽略——上游 serverPacketConn 同）
//
// 差异（[-]）：
//   - legacy（非 AEAD）响应头路径不移植（alterID/legacy 协议全系 [-]）
//   - Go FrontHeadroom/ReadWaiter 缓冲池钩子省略（直接 net.Conn 实现）

import std.collection.ArrayList
import std.sync.Mutex

import mutsumi_base.common.crypto.*
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_contract.constant
import mutsumi_proto.transport.vmess

// 本包内 slice 拷贝 helper（transport/vmess 的 sliceOf 是包私有）。
func vSliceOf(src: Array<Byte>, from: Int64, to: Int64): Array<Byte> {
    let out = Array<Byte>(to - from, repeat: 0)
    for (i in 0..(to - from)) {
        out[i] = src[from + i]
    }
    return out
}

// VmessServerConn：vmess TCP/UDP 服务端连接（writeResponse 惰性 + 响应流构建）。
public class VmessServerConn <: net.Conn {
    private let inner: net.Conn
    private let reader: io.Reader
    private let reqBodyKey: Array<Byte> // 16
    private let reqBodyIV: Array<Byte>  // 16
    private let responseHeader: Byte
    private let option: Byte
    private let security: Byte
    private var respWriter: Option<io.Writer>
    private let writeMu: Mutex

    init(inner!: net.Conn, reader!: io.Reader, reqBodyKey!: Array<Byte>,
        reqBodyIV!: Array<Byte>, responseHeader!: Byte, option!: Byte, security!: Byte) {
        this.inner = inner
        this.reader = reader
        this.reqBodyKey = reqBodyKey
        this.reqBodyIV = reqBodyIV
        this.responseHeader = responseHeader
        this.option = option
        this.security = security
        this.respWriter = None
        this.writeMu = Mutex()
    }

    public func Read(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.reader.Read(buffer, offset, length)
    }

    // Write：首写前 writeResponse（响应头 + 响应 writer），随后转发响应流。
    public func Write(buffer: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        this.writeMu.lock()
        try {
            if (this.respWriter.isNone()) {
                let err = writeResponse()
                if (err.isSome()) {
                    return (0, err)
                }
            }
            return this.respWriter.getOrThrow().Write(buffer, offset, length)
        } finally {
            this.writeMu.unlock()
        }
    }

    public func Close(): Unit {
        this.inner.Close()
    }

    public func LocalAddr(): net.Addr {
        return this.inner.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.inner.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.inner.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.inner.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.inner.SetWriteDeadline(t)
    }

    // writeResponse 对照 Go rawServerConn.writeResponse 非 legacy 分支：
    //   responseKey  = SHA256(reqBodyKey)[:16]
    //   responseNonce= SHA256(reqBodyIV)[:16]
    //   out = GCM(lenKey).Seal(lenNonce, BE16(4)) || GCM(payKey).Seal(payNonce, [respV,option,0,0])
    // （18 + 20 字节；kdf salts 与客户端 recvResponse AEAD 分支一致）
    private func writeResponse(): Option<Exception> {
        let bk = SHA256()
        bk.write(this.reqBodyKey)
        let responseKey = vSliceOf(bk.finish(), 0, 16)
        let bi = SHA256()
        bi.write(this.reqBodyIV)
        let responseNonce = vSliceOf(bi.finish(), 0, 16)

        let out = ArrayList<Byte>()

        let lenKey = vSliceOf(vmess.kdf(responseKey, [vmess.kdfSaltConstAEADRespHeaderLenKey.toArray()]), 0, 16)
        let lenNonce = vSliceOf(vmess.kdf(responseNonce, [vmess.kdfSaltConstAEADRespHeaderLenIV.toArray()]), 0, 12)
        let lenPlain = Array<Byte>(2, repeat: 0)
        lenPlain[0] = 0
        lenPlain[1] = 4
        let encLen = GCM(AES(lenKey)).Seal(lenNonce, lenPlain, Array<Byte>(0, repeat: 0))
        for (b in encLen) {
            out.add(b)
        }

        let payKey = vSliceOf(vmess.kdf(responseKey, [vmess.kdfSaltConstAEADRespHeaderPayloadKey.toArray()]), 0, 16)
        let payNonce = vSliceOf(vmess.kdf(responseNonce, [vmess.kdfSaltConstAEADRespHeaderPayloadIV.toArray()]), 0, 12)
        let payload = Array<Byte>(4, repeat: 0)
        payload[0] = this.responseHeader
        payload[1] = this.option
        let encPay = GCM(AES(payKey)).Seal(payNonce, payload, Array<Byte>(0, repeat: 0))
        for (b in encPay) {
            out.add(b)
        }

        let bytes = out.toArray()
        let (_, werr) = this.inner.Write(bytes, 0, bytes.size)
        if (werr.isSome()) {
            return werr
        }

        // 响应 body writer（CreateWriter 服务端对偶；option&4 → 长度 masking）
        let respMask: Option<Shake128> = if ((this.option & vmess.OptionChunkMasking) != 0) {
            Some(Shake128(responseNonce))
        } else {
            None
        }
        let writer: io.Writer = if (this.security == vmess.SecurityNone) {
            if ((this.option & vmess.OptionChunkStream) != 0) {
                vmess.ChunkWriter(this.inner)
            } else {
                this.inner
            }
        } else if (this.security == vmess.SecurityAES128GCM) {
            vmess.AeadWriter(this.inner, GCM(AES(responseKey)), responseNonce, masker: respMask)
        } else if (this.security == vmess.SecurityCHACHA20POLY1305) {
            vmess.AeadWriter(this.inner, ChaCha20Poly1305(vmess.chachaKeyFrom(responseKey)), responseNonce,
                masker: respMask)
        } else {
            return Some(Exception("vmess server: unexpected security ${this.security}"))
        }
        this.respWriter = Some(writer)
        return None
    }
}

// Packet：vmess UDP 入站包（tunnel.HandleUDPPacket 载荷）。
// WriteBack 经 VmessServerConn 写响应方向 chunk（一个 chunk = 一个 UDP 包）。
class Packet <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let conn: VmessServerConn
    private let rAddr: net.Addr
    private let inAddr: net.Addr
    private let payload: Array<Byte>

    init(conn!: VmessServerConn, rAddr!: net.Addr, inAddr!: net.Addr, payload!: Array<Byte>) {
        this.conn = conn
        this.rAddr = rAddr
        this.inAddr = inAddr
        this.payload = payload
    }

    public func Data(): Array<Byte> {
        return this.payload
    }

    // WriteBack：addr 参数忽略（目标固定为请求头 destination——上游 serverPacketConn.WriteTo 同）。
    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        return this.conn.Write(b, 0, b.size)
    }

    // LocalAddr：UDP 包的来源（SNAT 键：CustomAddr(connID)）。
    public func LocalAddr(): net.Addr {
        return this.rAddr
    }

    public func Drop(): Unit {
    }

    public func InAddr(): net.Addr {
        return this.inAddr
    }
}

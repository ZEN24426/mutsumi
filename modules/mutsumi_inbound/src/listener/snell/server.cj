package mutsumi_inbound.listener.snell

// 对齐 mihomo listener/snell/server.go（v1–v6；restls/jls/mux 扩展 [-]，
// shadow-tls 自批 154-G 起接线：listener 层包装 + v3 用户名进 additions）。
// clientID（上游 #3460 的 userkey）已落地：TCP 与 UDP 都按 len+bytes 读进 WithInUser。
// 认证：PSK 由记录层 AEAD 隐式校验（错误 psk 解密失败即断开）。
// TCP：version/cmd/clientID → hostLen/host/port → CommandTunnel → tunnel。
// UDP：CommandUDP → CommandTunnel → 帧循环 ParseUDPRequest → tunnel + WritePacketResponse。

import std.collection.ArrayList
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.context
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_base.common.utils
import mutsumi_contract.constant
import mutsumi_inbound.listener.config as LC
import mutsumi_inbound.listener.shadowtls as stlsListener
import mutsumi_log.log
import mutsumi_proto.transport.simpleobfs as obfs
import mutsumi_proto.transport.snell as T
import mutsumi_proto.transport.socks5

public class Listener {
    let mux: Mutex
    var closed: Bool = false
    let config: LC.SnellServer
    let listeners: ArrayList<net.Listener>
    let psk: Array<Byte>
    let version: Int64
    let v6mode: Int64
    let obfsMode: String
    let obfsHost: String

    init(config: LC.SnellServer, psk: Array<Byte>, version: Int64, v6mode: Int64) {
        this.mux = Mutex()
        this.config = config
        this.listeners = ArrayList<net.Listener>()
        this.psk = psk
        this.version = version
        this.v6mode = v6mode
        this.obfsMode = config.ObfsMode
        this.obfsHost = config.ObfsHost
    }

    public func Close(): Unit {
        mux.lock()
        this.closed = true
        mux.unlock()
        for (l in this.listeners) {
            try {
                l.Close()
            } catch (_: Exception) {
                ()
            }
        }
    }

    public func AddressList(): Array<net.Addr> {
        let out = ArrayList<net.Addr>()
        for (l in this.listeners) {
            out.add(l.Addr())
        }
        return out.toArray()
    }

    public func Config(): String {
        return "snell{listen=${this.config.Listen},version=${this.version},udp=${this.config.Udp}}"
    }
}

// New：对照上游 snell.New（v1–v5）。
public func New(config: LC.SnellServer, lc: constant.InboundListenConfig,
    tunnel: constant.Tunnel, additions: Array<inbound.Addition>): (Option<Listener>, Option<Exception>) {
    // 校验次序与文案对齐上游 tip：版本归一化（0 → v4）→ 版本/mode → psk → obfs → v6 专项。
    var version = config.Version
    if (version == 0) {
        version = T.Version4
    }
    if (version >= T.Version1 && version <= T.Version5 && config.Mode != "") {
        return (None, Some(Exception("snell inbound mode is only supported on version 6")))
    }
    if (version < T.Version1 || version > T.Version6) {
        return (None, Some(Exception("snell inbound version ${version} is not supported")))
    }
    if (config.Psk == "") {
        return (None, Some(Exception("snell inbound requires psk")))
    }
    if (config.ObfsMode != "" && config.ObfsMode != "http" && config.ObfsMode != "tls") {
        return (None, Some(Exception("snell inbound obfs mode error: ${config.ObfsMode}")))
    }
    var v6mode = T.V6ModeDefault
    if (version == T.Version6) {
        // 上游把 ValidateV6PSK / ParseV6Mode 的错误包成 "snell inbound %w"。
        let pe = T.ValidateV6PSK(config.Psk.toArray())
        if (pe.isSome()) {
            return (None, Some(Exception("snell inbound ${pe.getOrThrow().message}")))
        }
        if (config.ObfsMode != "") {
            return (None, Some(Exception("snell inbound version 6 does not support obfs mode ${config.ObfsMode}")))
        }
        let (mode, me) = T.ParseV6Mode(config.Mode)
        if (me.isSome()) {
            return (None, Some(Exception("snell inbound ${me.getOrThrow().message}")))
        }
        v6mode = mode
    }
    var adds = additions
    if (adds.size == 0) {
        adds = [inbound.WithInName("DEFAULT-SNELL"), inbound.WithSpecialRules("")]
    }
    let finalAdds = adds
    // shadow-tls Builder（对照 snell/server.go:75-97：互斥列表里只有
    // shadow-tls/res-tls/jls，后两者 [-] 未移植，互斥校验无对应）
    var shadowBuilder: Option<stlsListener.Builder> = None
    if (config.ShadowTLS.Enable) {
        let (b, berr) = stlsListener.New(config.ShadowTLS, tunnel)
        if (berr.isSome()) {
            return (None, berr)
        }
        shadowBuilder = b
    }
    let sl = Listener(config, config.Psk.toArray(), version, v6mode)
    for (addr in config.Listen.split(",")) {
        var l: net.Listener = try {
            lc.Listen(context.Background(), "tcp", addr)
        } catch (e: Exception) {
            sl.Close()
            return (None, Some(e))
        }
        // 对照 snell/server.go:120-122：shadow-tls 包在监听器链最外层
        match (shadowBuilder) {
            case Some(sb) =>
                l = sb.NewListener(l)
            case None =>
                ()
        }
        sl.listeners.add(l)
        // spawn 的 lambda 不能捕获可变变量（对照 shadowsocks/server.cj 的 acceptL）
        let acceptL = l
        spawn {
            while (true) {
                let conn: net.Conn
                try {
                    conn = acceptL.Accept()
                } catch (e: Exception) {
                    if (sl.closed) {
                        break
                    }
                    continue
                }
                spawn {
                    handleConn(sl, conn, tunnel, finalAdds)
                }
            }
        }
    }
    if (sl.listeners.size == 0) {
        return (None, Some(Exception("snell: empty listen address")))
    }
    return (Some(sl), None)
}

// buildTarget：host + port → socks5 地址（IP 优先，否则域名）。
func buildTarget(host: String, port: UInt16): Option<socks5.Addr> {
    let ipOpt = netip.ParseAddr(host)
    if (ipOpt.isSome()) {
        let ip = ipOpt.getOrThrow()
        let out = ArrayList<Byte>()
        if (ip.Is4()) {
            out.add(socks5.AtypIPv4)
            for (b in ip.As4()) {
                out.add(b)
            }
        } else {
            out.add(socks5.AtypIPv6)
            for (b in ip.As16()) {
                out.add(b)
            }
        }
        out.add(UInt8(Int64(port >> 8)))
        out.add(UInt8(Int64(port & 0xFF)))
        return Some(socks5.Addr(out.toArray()))
    }
    if (host.size == 0 || host.size > 255) {
        return None
    }
    let out = ArrayList<Byte>()
    out.add(socks5.AtypDomainName)
    out.add(UInt8(host.size))
    for (b in host.toArray()) {
        out.add(b)
    }
    out.add(UInt8(Int64(port >> 8)))
    out.add(UInt8(Int64(port & 0xFF)))
    return Some(socks5.Addr(out.toArray()))
}

// SnellPacket：UDP 入站包（WriteBack 以 snell 响应格式写回同一条 TCP 流）。
class SnellPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let stream: net.Conn
    private let writeMu: Mutex
    private let localAddr: net.Addr
    private var payload: Array<Byte>
    private let dstAddr: Option<net.Addr>

    init(stream: net.Conn, writeMu: Mutex, localAddr: net.Addr,
        payload: Array<Byte>, dstAddr: Option<net.Addr>) {
        this.stream = stream
        this.writeMu = writeMu
        this.localAddr = localAddr
        this.payload = payload
        this.dstAddr = dstAddr
    }

    public func Data(): Array<Byte> {
        return payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        writeMu.lock()
        try {
            let (_, werr) = T.WritePacketResponse(stream, addr, b)
            return (Int64(b.size), werr)
        } finally {
            writeMu.unlock()
        }
    }

    public func LocalAddr(): net.Addr {
        return localAddr
    }

    public func InAddr(): net.Addr {
        return stream.LocalAddr()
    }

    public func Drop(): Unit {
        payload = Array<Byte>(0, repeat: 0)
    }
}

func handleConn(l: Listener, rawConn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): Unit {
    // 对照 snell/server.go:167-172：v3 握手带回的用户名进 additions
    // （jls.UserFromConn 覆盖分支 [-] 未移植）
    var adds = additions
    let (stlsUser, loaded) = stlsListener.UserFromConn(rawConn)
    if (loaded) {
        let out = ArrayList<inbound.Addition>(additions)
        out.add(inbound.WithInUser(stlsUser))
        adds = out.toArray()
    }
    var conn = rawConn
    if (l.obfsMode == "http") {
        conn = obfs.HTTPObfsServer(rawConn)
    } else if (l.obfsMode == "tls") {
        conn = obfs.TLSObfsServer(rawConn)
    }
    var stream: T.Snell
    try {
        if (l.version >= T.Version6) {
            stream = T.ServerStreamConnV6(conn, l.psk, l.v6mode)
        } else {
            stream = T.ServerStreamConn(conn, l.psk, l.version)
        }
    } catch (_: Exception) {
        conn.Close()
        return
    }
    try {
        handleRequest(l, stream, tunnel, adds)
    } catch (_: Exception) {
        ()
    }
    try {
        stream.Close()
    } catch (_: Exception) {
        ()
    }
}

func handleRequest(l: Listener, stream: T.Snell, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): Unit {
    let one = Array<Byte>(1, repeat: 0)
    let (_, verr) = io.ReadFull(stream, one, 0, 1)
    if (verr.isSome() || one[0] != UInt8(T.Version1)) {
        return
    }
    let (_, cerr) = io.ReadFull(stream, one, 0, 1)
    if (cerr.isSome()) {
        return
    }
    let command = one[0]
    // clientID：len + bytes（登录名）
    let (_, iderr) = io.ReadFull(stream, one, 0, 1)
    if (iderr.isSome()) {
        return
    }
    let idLen = Int64(one[0])
    var clientID = ""
    if (idLen > 0) {
        let idBuf = Array<Byte>(idLen, repeat: 0)
        let (_, ierr) = io.ReadFull(stream, idBuf, 0, idLen)
        if (ierr.isSome()) {
            return
        }
        clientID = String.fromUtf8(idBuf)
    }

    var adds = ArrayList<inbound.Addition>(additions)
    if (clientID != "") {
        adds.add(inbound.WithInUser(clientID))
    }
    let finalAdds = adds.toArray()

    if (command == T.CommandPing) {
        let pong = Array<Byte>(1, repeat: 0)
        pong[0] = T.CommandPong
        let _ = stream.Write(pong, 0, 1)
        return
    }
    if (command == T.CommandUDP) {
        if (!l.config.Udp) {
            return
        }
        let ok = Array<Byte>(1, repeat: 0)
        ok[0] = T.CommandTunnel
        let (_, werr) = stream.Write(ok, 0, 1)
        if (werr.isSome()) {
            return
        }
        let writeMu = Mutex()
        let connID = utils.NewUUIDV4().toString()
        let localAddr = net.NewCustomAddr(constant.Type.SNELL.toString(), connID, stream.RemoteAddr())
        while (true) {
            let buf = Array<Byte>(T.maxLength, repeat: 0)
            let (n, rerr) = stream.Read(buf, 0, buf.size)
            if (rerr.isSome() || n <= 0) {
                break
            }
            let (reqOpt, perr) = T.ParseUDPRequest(buf[0..n])
            if (perr.isSome()) {
                break
            }
            let req = reqOpt.getOrThrow()
            var dstAddr: Option<net.Addr> = None
            if (let Some(ua) <- req.Target.UDPAddr()) {
                dstAddr = Some(ua)
            }
            let pkt = SnellPacket(stream, writeMu, localAddr, req.Payload, dstAddr)
            let (p, metadata) = inbound.NewPacket(req.Target, pkt, constant.Type.SNELL, finalAdds)
            tunnel.HandleUDPPacket(p, metadata)
        }
        return
    }
    if (command == T.CommandConnect || command == T.CommandConnectV2) {
        // hostLen + host + port
        let (_, hlerr) = io.ReadFull(stream, one, 0, 1)
        if (hlerr.isSome()) {
            return
        }
        let hostLen = Int64(one[0])
        let hostBuf = Array<Byte>(hostLen, repeat: 0)
        let (_, herr) = io.ReadFull(stream, hostBuf, 0, hostLen)
        if (herr.isSome()) {
            return
        }
        let portBuf = Array<Byte>(2, repeat: 0)
        let (_, perr) = io.ReadFull(stream, portBuf, 0, 2)
        if (perr.isSome()) {
            return
        }
        let port = UInt16((UInt32(portBuf[0]) << 8) | UInt32(portBuf[1]))
        let targetOpt = buildTarget(String.fromUtf8(hostBuf), port)
        if (targetOpt.isNone()) {
            return
        }
        let ok = Array<Byte>(1, repeat: 0)
        ok[0] = T.CommandTunnel
        let (_, werr) = stream.Write(ok, 0, 1)
        if (werr.isSome()) {
            return
        }
        // Snell 记录层有状态（头解密即推进 nonce），tunnel 用 SetReadDeadline 终止
        // 未完成的嗅探 peek 会把 body 读到一半截断，整条流错位。用 DeadlineConn
        // 包装，让底层读继续跑完（对齐上游 cb807392）。
        let (c2, metadata) = inbound.NewSocket(targetOpt.getOrThrow(),
            net.NewDeadlineConn(stream), constant.Type.SNELL, finalAdds)
        tunnel.HandleTCPConn(c2, metadata)
        return
    }
    // 未知命令：关闭
}
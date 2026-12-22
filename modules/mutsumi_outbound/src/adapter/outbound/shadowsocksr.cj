package mutsumi_outbound.adapter.outbound

// 对照 mihomo adapter/outbound/shadowsocksr.go。
// 当前阶段：plain/空 obfs + origin 协议 + 流密码（aes-*-cfb/ctr、rc4-md5、chacha20-ietf 等，
// 复用 shadowsocks StreamCipher）。obfs/protocol 插件后续批次补齐。

import std.collection.ArrayList

import mutsumi_base.common.context
import mutsumi_base.common.crypto.cryptoRand
import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_core.component.dialer
import mutsumi_contract.constant
import mutsumi_proto.transport.shadowsocks as ss
import mutsumi_proto.transport.shadowsocksr as ssr

public class ShadowSocksROption {
    @Tag[",squash"]
    public var Basic: BasicOption = BasicOption()
    @Tag["name"]
    public var Name: String = ""
    @Tag["server"]
    public var Server: String = ""
    @Tag["port"]
    public var Port: Int64 = 0
    @Tag["password"]
    public var Password: String = ""
    @Tag["cipher"]
    public var Cipher: String = ""
    @Tag["obfs,omitempty"]
    public var Obfs: String = ""
    @Tag["obfs-param,omitempty"]
    public var ObfsParam: String = ""
    @Tag["protocol,omitempty"]
    public var Protocol: String = ""
    @Tag["protocol-param,omitempty"]
    public var ProtocolParam: String = ""
    @Tag["udp,omitempty"]
    public var UDP: Bool = false

    public init() {
    }
}

class SsrUdpConn <: net.PacketConn {
    private let inner: net.PacketConn
    private let cipher: ss.StreamCipher
    private let serverAddr: net.UDPAddr
    private let rawProto: Bool

    init(inner: net.PacketConn, cipher: ss.StreamCipher, serverAddr: net.UDPAddr,
        rawProto: Bool) {
        this.inner = inner
        this.cipher = cipher
        this.serverAddr = serverAddr
        this.rawProto = rawProto
    }

    public func ReadFrom(b: Array<Byte>, offset: Int64, length: Int64): (Int64, net.Addr, Option<Exception>) {
        let tmp = Array<Byte>(65535, repeat: 0)
        let (n, _, e) = inner.ReadFrom(tmp, 0, tmp.size)
        if (e.isSome() || n <= 0) {
            return (0, this.LocalAddr(), e)
        }
        let ivSize = cipher.IVSize()
        if (n <= ivSize) {
            return (0, this.LocalAddr(), Some(Exception("ssr udp: short packet")))
        }
        let iv = Array<Byte>(ivSize, repeat: 0)
        for (i in 0..ivSize) { iv[i] = tmp[i] }
        let ct = Array<Byte>(n - ivSize, repeat: 0)
        for (i in 0..ct.size) { ct[i] = tmp[ivSize + i] }
        let pt = Array<Byte>(ct.size, repeat: 0)
        cipher.Decrypter(iv).XORKeyStream(pt, ct)
        let (target, pe) = ss.ParseSocksTarget(pt)
        if (pe.isSome()) {
            return (0, this.LocalAddr(), pe)
        }
        let payload = target.Rest
        let m = if (length < Int64(payload.size)) { length } else { Int64(payload.size) }
        for (i in 0..m) { b[offset + i] = payload[i] }
        let ip = if (let Some(a) <- netip.AddrFromSlice(target.Addr)) { a } else { netip.Addr() }
        return (m, net.UDPAddr(ip, target.Port), None)
    }

    public func WriteTo(b: Array<Byte>, offset: Int64, length: Int64, addr: net.Addr): (Int64, Option<Exception>) {
        let (atyp, abytes, port) = udpAddrToTarget(addr)
        if (atyp == 0) {
            return (0, Some(Exception("ssr udp: invalid target address")))
        }
        let header = ss.WriteSocksTarget(atyp, abytes, port)
        let plainLen = Int64(header.size) + length
        let plain = Array<Byte>(plainLen, repeat: 0)
        for (i in 0..header.size) { plain[i] = header[i] }
        for (i in 0..length) { plain[header.size + i] = b[offset + i] }
        let ivSize = cipher.IVSize()
        let iv = cryptoRand(ivSize)
        let ct = Array<Byte>(plainLen, repeat: 0)
        cipher.Encrypter(iv).XORKeyStream(ct, plain)
        let out = Array<Byte>(ivSize + plainLen, repeat: 0)
        for (i in 0..ivSize) { out[i] = iv[i] }
        for (i in 0..plainLen) { out[ivSize + i] = ct[i] }
        let (_, we) = inner.WriteTo(out, 0, out.size, serverAddr)
        if (we.isSome()) { return (0, we) }
        return (length, None)
    }

    public func LocalAddr(): net.Addr {
        return inner.LocalAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        inner.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        inner.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        inner.SetWriteDeadline(t)
    }

    public func Close(): Unit {
        inner.Close()
    }
}

public class ShadowSocksR <: Base {
    private let option: ShadowSocksROption
    private let dialerV: constant.Dialer
    private let streamCipher: Option<ss.StreamCipher>
    var obfs: Option<ssr.Obfs> = None
    var coreKey: Array<Byte> = Array<Byte>(0, repeat: 0)
    var protoName: String = "origin"

    init(baseOpt: BaseOption, option: ShadowSocksROption, dOpts: Array<dialer.DialOption>,
        streamCipher: Option<ss.StreamCipher>) {
        super(baseOpt)
        this.option = option
        this.dialerV = option.Basic.NewDialer(dOpts)
        this.streamCipher = streamCipher
    }

    public func DialContext(ctx: context.Context, metadata: constant.Metadata): constant.Conn {
        let c: net.Conn = try {
            dialerV.DialContext(ctx, "tcp", addrV)
        } catch (e: Exception) {
            throw Exception("${addrV} connect error: ${e.message}")
        }
        let cipher = streamCipher.getOrThrow()
        let oc = obfs.getOrThrow().Wrap(c, option.Server, option.Port, option.ObfsParam,
            cipher.IVSize(), coreKey)
        let cc = ssr.CipherConn(oc, cipher)
        let iv = cc.PrepareOutIV()
        let (pcOpt, perr) = ssr.NewProtocolConn(protoName, cc, iv, coreKey, option.ProtocolParam)
        if (perr.isSome()) {
            safeConnClose(cc, perr)
            throw perr.getOrThrow()
        }
        let pc = pcOpt.getOrThrow()
        let addr = serializesSocksAddr(metadata)
        let (_, we) = pc.Write(addr, 0, addr.size)
        if (we.isSome()) {
            safeConnClose(pc, we)
            throw we.getOrThrow()
        }
        return NewConn(pc, this)
    }

    public func ListenPacketContext(ctx: context.Context,
        metadata: constant.Metadata): constant.PacketConn {
        if (!option.UDP) {
            throw Exception("shadowsocksr: udp is not enabled")
        }
        if (protoName != "origin" && protoName != "auth_sha1_v4") {
            throw Exception("shadowsocksr: udp for protocol ${protoName} is not implemented yet")
        }
        let rerr = ResolveUDP(ctx, metadata)
        if (rerr.isSome()) {
            throw rerr.getOrThrow()
        }
        let (serverAddr, serr) = resolveUDPAddr(ctx, "udp", addrV, constant.ParseDNSPrefer(
            option.Basic.IPVersion))
        if (serr.isSome()) {
            throw serr.getOrThrow()
        }
        let inner = try {
            dialerV.ListenPacket(ctx, "udp", "", netip.AddrPortFrom(serverAddr.IP, serverAddr.Port))
        } catch (e: Exception) {
            throw Exception("${addrV} udp connect error: ${e.message}")
        }
        let pc = SsrUdpConn(inner, streamCipher.getOrThrow(), serverAddr, true)
        return NewPacketConn(pc, this)
    }

    public func ProxyInfo(): constant.ProxyInfo {
        let info = super.ProxyInfo()
        info.DialerProxy = option.Basic.DialerProxy
        return info
    }
}

public func NewShadowSocksR(option: ShadowSocksROption): (ShadowSocksR, Option<Exception>) {
    if (option.Server == "" || option.Port <= 0 || option.Port > 0xffff) {
        let bad = BaseOption()
        bad.Name = option.Name
        return (ShadowSocksR(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0)), None),
            Some(Exception("shadowsocksr ${option.Name} requires a valid server and port")))
    }
    let obfsName = if (option.Obfs == "") { "plain" } else { option.Obfs }
    let obfsOpt = ssr.NewObfs(obfsName)
    if (obfsOpt.isNone()) {
        let bad = BaseOption()
        bad.Name = option.Name
        return (ShadowSocksR(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0)), None),
            Some(Exception("shadowsocksr: obfs ${obfsName} is not implemented yet")))
    }
    let proto = if (option.Protocol == "") { "origin" } else { option.Protocol.replace("_compatible", "") }
    if (proto != "origin" && proto != "auth_sha1_v4" && proto != "auth_aes128_md5" && proto != "auth_aes128_sha1") {
        let bad = BaseOption()
        bad.Name = option.Name
        return (ShadowSocksR(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0)), None),
            Some(Exception("shadowsocksr: protocol ${proto} is not implemented yet")))
    }
    let cipherName = if (option.Cipher == "" || option.Cipher == "none") { "dummy" } else { option.Cipher }
    if (cipherName == "dummy") {
        let bad = BaseOption()
        bad.Name = option.Name
        return (ShadowSocksR(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0)), None),
            Some(Exception("shadowsocksr: dummy cipher is not implemented yet")))
    }
    let (ciph, cerr) = ss.PickCipher(cipherName, Array<Byte>(0, repeat: 0), option.Password)
    if (cerr.isSome()) {
        let bad = BaseOption()
        bad.Name = option.Name
        return (ShadowSocksR(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0)), None), cerr)
    }
    var streamOpt: Option<ss.StreamCipher> = None
    var coreKey = Array<Byte>(0, repeat: 0)
    match (ciph as ss.CoreStreamCipher) {
        case Some(cs) =>
            streamOpt = Some(cs.StreamC)
            coreKey = cs.Key
        case None =>
            let bad = BaseOption()
            bad.Name = option.Name
            return (ShadowSocksR(bad, option, Array<dialer.DialOption>(0, repeat: dialer.WithRoutingMark(0)), None),
                Some(Exception("shadowsocksr: AEAD ciphers are not supported")))
    }
    let opt = BaseOption()
    opt.Name = option.Name
    opt.Addr = net.JoinHostPort(option.Server, option.Port.toString())
    opt.Type = constant.AdapterType.ShadowsocksR
    opt.ProviderName = option.Basic.ProviderName
    opt.UDP = option.UDP
    opt.TFO = option.Basic.TFO
    opt.MPTCP = option.Basic.MPTCP
    opt.Interface = option.Basic.Interface
    opt.RoutingMark = option.Basic.RoutingMark
    opt.Prefer = constant.ParseDNSPrefer(option.Basic.IPVersion)
    let dOpts = Base(opt).DialOptions()
    let client = ShadowSocksR(opt, option, dOpts, streamOpt)
    client.obfs = obfsOpt
    client.coreKey = coreKey
    client.protoName = proto
    return (client, None)
}
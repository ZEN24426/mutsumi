package mutsumi_inbound.listener.vmess

// vmess CommandMux（XUDP）入站：sing-vmess HandleMuxConnection 的 UDP 子集。
// 帧（解密后流）：
//   [frameLen BE16][sid BE16][status 1][option 1]
//   +（frameLen>4）[network 1][port BE16][atyp][addr][gid?]
//   +（option&1）[dataLen BE16][data]
// 响应：[frameLen=5+addrLen][sid][KEEP][DATA][network=2][port BE16][atyp][addr]
//   [dataLen BE16][data]（addrport 为 vmess 端口先行序）。

import std.collection.HashMap
import std.sync.Mutex

import mutsumi_inbound.adapter.inbound
import mutsumi_base.common.io
import mutsumi_base.common.net
import mutsumi_base.common.utils
import mutsumi_contract.constant
import mutsumi_proto.transport.socks5

let xuStatusNew: Byte = 1
let xuStatusKeep: Byte = 2
let xuStatusEnd: Byte = 3
let xuStatusKeepAlive: Byte = 4
let xuNetworkUDP: Byte = 2

class XUDPSessionState {
    let targets = HashMap<UInt16, Array<Byte>>()
    let writeMu = Mutex()
}

func xuAtypLen(atyp: Byte, sect: Array<Byte>, off: Int64): Int64 {
    if (atyp == 1) {
        return 4
    }
    if (atyp == 3) {
        if (off >= sect.size) {
            return -1
        }
        return Int64(sect[off])
    }
    if (atyp == 4) {
        return 16
    }
    return -1
}

// xuParseFrameAddr：sect = [network][port BE16][atyp][addr…] → socks5 addrport 字节。
func xuParseFrameAddr(sect: Array<Byte>): (Option<Array<Byte>>, Option<Exception>) {
    if (sect.size < 4) {
        return (None, Some(Exception("vmess xudp: short frame addr")))
    }
    let port = UInt16(Int64(sect[1]) << 8 | Int64(sect[2]))
    let atyp = sect[3]
    let alen = xuAtypLen(atyp, sect, 4)
    if (alen < 0 || 4 + alen > sect.size) {
        return (None, Some(Exception("vmess xudp: bad frame addr")))
    }
    let addrBytes = Array<Byte>(alen, repeat: 0)
    addrBytes[0..alen] = sect[4..(4 + alen)]
    var sa: Byte = 1
    if (atyp == 2) {
        sa = 3
    } else if (atyp == 3) {
        sa = 4
    }
    return (Some(xuSocksTarget(sa, addrBytes, port)), None)
}

func xuSocksTarget(atyp: Byte, addr: Array<Byte>, port: UInt16): Array<Byte> {
    let out = Array<Byte>(1 + addr.size + 2, repeat: 0)
    out[0] = atyp
    out[1..(1 + addr.size)] = addr[0..addr.size]
    let po = 1 + addr.size
    out[po] = UInt8((UInt32(port) >> 8) & 0xff)
    out[po + 1] = UInt8(UInt32(port) & 0xff)
    return out
}

func xuSerializeAddrPort(addr: net.Addr, fallback: Array<Byte>): Array<Byte> {
    if (let Some(ua) <- (addr as net.UDPAddr)) {
        if (ua.IP.IsValid() && ua.IP.Is4()) {
            let out = Array<Byte>(7, repeat: 0)
            out[0] = UInt8((UInt32(ua.Port) >> 8) & 0xff)
            out[1] = UInt8(UInt32(ua.Port) & 0xff)
            out[2] = 1
            out[3..7] = ua.IP.AsSlice()
            return out
        }
        if (ua.IP.IsValid()) {
            let out = Array<Byte>(19, repeat: 0)
            out[0] = UInt8((UInt32(ua.Port) >> 8) & 0xff)
            out[1] = UInt8(UInt32(ua.Port) & 0xff)
            out[2] = 4
            out[3..19] = ua.IP.AsSlice()
            return out
        }
    }
    return fallback
}

class XUDPPacket <: constant.UDPPacket & constant.UDPPacketInAddr {
    private let conn: net.Conn
    private let state: XUDPSessionState
    private let sid: UInt16
    private let target: Array<Byte>
    private let rAddr: net.Addr
    private let inAddr: net.Addr
    private let payload: Array<Byte>

    init(conn: net.Conn, state: XUDPSessionState, sid: UInt16, target: Array<Byte>,
        rAddr: net.Addr, inAddr: net.Addr, payload: Array<Byte>) {
        this.conn = conn
        this.state = state
        this.sid = sid
        this.target = target
        this.rAddr = rAddr
        this.inAddr = inAddr
        this.payload = payload
    }

    public func Data(): Array<Byte> {
        return payload
    }

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        let ap = xuSerializeAddrPort(addr, target)
        let frameLen = 5 + ap.size
        let out = Array<Byte>(2 + frameLen + 2 + b.size, repeat: 0)
        out[0] = UInt8((UInt32(frameLen) >> 8) & 0xff)
        out[1] = UInt8(UInt32(frameLen) & 0xff)
        out[2] = UInt8((UInt32(sid) >> 8) & 0xff)
        out[3] = UInt8(UInt32(sid) & 0xff)
        out[4] = xuStatusKeep
        out[5] = 1 // option data
        out[6] = xuNetworkUDP
        out[7..(7 + ap.size)] = ap[0..ap.size]
        let lo = 7 + ap.size
        out[lo] = UInt8((UInt32(b.size) >> 8) & 0xff)
        out[lo + 1] = UInt8(UInt32(b.size) & 0xff)
        out[(lo + 2)..out.size] = b[0..b.size]
        this.state.writeMu.lock()
        try {
            let (_, err) = this.conn.Write(out, 0, out.size)
            if (err.isSome()) {
                return (0, err)
            }
            return (b.size, None)
        } finally {
            this.state.writeMu.unlock()
        }
    }

    public func LocalAddr(): net.Addr {
        return rAddr
    }

    public func InAddr(): net.Addr {
        return inAddr
    }

    public func Drop(): Unit {
    }
}

// handleXUDPConn：CommandMux 帧循环 → 每包 HandleUDPPacket（XUDPPacket 回包）。
func handleXUDPConn(conn: net.Conn, tunnel: constant.Tunnel,
    additions: Array<inbound.Addition>): (Bool, Option<Exception>) {
    let state = XUDPSessionState()
    let inAddr = conn.LocalAddr()
    let remoteAddr = conn.RemoteAddr()
    let snatAddr = net.NewCustomAddr(constant.Type.VMESS.toString(),
        utils.NewUUIDV4().toString(), remoteAddr)
    while (true) {
        let h = Array<Byte>(6, repeat: 0)
        let (_, he) = io.ReadFull(conn, h, 0, 6)
        if (he.isSome()) {
            return (true, None)
        }
        let frameLen = Int64(h[0]) << 8 | Int64(h[1])
        let sid = UInt16(Int64(h[2]) << 8 | Int64(h[3]))
        let status = h[4]
        let option = h[5]
        var sect: Array<Byte> = Array<Byte>(0, repeat: 0)
        if (frameLen > 4) {
            sect = Array<Byte>(frameLen - 4, repeat: 0)
            let (_, se) = io.ReadFull(conn, sect, 0, frameLen - 4)
            if (se.isSome()) {
                return (true, None)
            }
        }
        var target: Array<Byte> = Array<Byte>(0, repeat: 0)
        if (frameLen > 4) {
            let (tOpt, terr) = xuParseFrameAddr(sect)
            if (terr.isSome()) {
                return (true, terr)
            }
            target = tOpt.getOrThrow()
        }
        if (status == xuStatusNew || status == xuStatusKeep) {
            if (target.size > 0) {
                state.targets.add(sid, target)
            } else if (let Some(t) <- state.targets.get(sid)) {
                target = t
            }
        }
        if (status == xuStatusEnd) {
            state.targets.remove(sid)
            continue
        }
        if (status == xuStatusKeepAlive) {
            continue
        }
        if ((option & 2) == 2) {
            state.targets.remove(sid)
            continue
        }
        if ((option & 1) != 1) {
            continue
        }
        let lb = Array<Byte>(2, repeat: 0)
        let (_, le) = io.ReadFull(conn, lb, 0, 2)
        if (le.isSome()) {
            return (true, None)
        }
        let dlen = Int64(lb[0]) << 8 | Int64(lb[1])
        if (dlen == 0) {
            continue
        }
        let payload = Array<Byte>(dlen, repeat: 0)
        let (_, pe) = io.ReadFull(conn, payload, 0, dlen)
        if (pe.isSome()) {
            return (true, None)
        }
        if (target.size == 0) {
            continue
        }
        let pkt = XUDPPacket(conn, state, sid, target, snatAddr, inAddr, payload)
        let (_, metadata) = inbound.NewPacket(socks5.Addr(target), pkt,
            constant.Type.VMESS, additions)
        tunnel.HandleUDPPacket(pkt, metadata)
    }
    return (true, None)
}
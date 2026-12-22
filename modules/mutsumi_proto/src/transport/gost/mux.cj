package mutsumi_proto.transport.gost

// 对照 mihomo transport/gost/relay.go + websocket.go 里的 muxConn /
// smux.DefaultConfig()+KeepAliveDisabled 段。
// 差异：上游每次都新建 smux.Session（一条连接一个会话、一条流），故 mux 在此
//   只是"给连接套上 smux 帧"，不提供跨连接共享；本端沿用同一形态。
//   会话实现取 transport/smux 的 xtaci v1 子集：Version=1、NOP keepalive 由
//   OpenGostMux 的 keepAliveDisabled 决定发不发、
//   帧头 [ver][cmd][len LE16][sid LE32]——与 metacubex/smux（gost 所用 fork）一致。

import mutsumi_base.common.net
import mutsumi_proto.transport.smux

// GostMuxConn：上游 muxConn——Close 先关流再关会话。
public class GostMuxConn <: net.Conn {
    private let st: smux.XSmuxStream
    private let sess: smux.XSmuxSession

    init(st: smux.XSmuxStream, sess: smux.XSmuxSession) {
        this.st = st
        this.sess = sess
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.st.Read(b, offset, length)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        return this.st.Write(b, offset, length)
    }

    public func Close(): Unit {
        this.st.Close()
        this.sess.Close()
    }

    public func LocalAddr(): net.Addr {
        return this.st.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return this.st.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
        this.st.SetDeadline(t)
    }

    public func SetReadDeadline(t: Int64): Unit {
        this.st.SetReadDeadline(t)
    }

    public func SetWriteDeadline(t: Int64): Unit {
        this.st.SetWriteDeadline(t)
    }
}

// OpenGostMux：smux.Client + OpenStream（失败时关会话，与上游一致）。
// keepAliveDisabled 对应上游 Option.MuxKeepAliveDisabled / smux.DefaultConfig()：
//   gost-relay 的非 WS 分支与 WS 分支默认**都发** NOP keepalive（false）；
//   shadowsocks 的 gost-plugin 分支传 true（上游 adapter/outbound/shadowsocks.go）。
public func OpenGostMux(conn: net.Conn, keepAliveDisabled!: Bool = false): (net.Conn, Option<Exception>) {
    let sess = if (keepAliveDisabled) {
        smux.NewXSmuxClient(conn)
    } else {
        smux.NewXSmuxClientKeepAlive(conn)
    }
    let (stOpt, e) = sess.OpenStream()
    if (e.isSome()) {
        sess.Close()
        return (conn, e)
    }
    return (GostMuxConn(stOpt.getOrThrow(), sess), None)
}

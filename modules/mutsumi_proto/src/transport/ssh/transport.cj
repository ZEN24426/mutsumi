package mutsumi_proto.transport.ssh

// SSH-2.0 客户端传输（对照 x/crypto/ssh 的客户端子集）：
//   kex curve25519-sha256 / curve25519-sha256@libssh.org
//   cipher aes128-gcm@openssh.com / aes256-gcm@openssh.com
//   auth password；channel direct-tcpip。
// 主机密钥签名**无条件**校验（挂账 #205，对齐 x/crypto/ssh 的 verifySignature 先于 HostKey
// 回调）；`HostKey` 配置是叠在验签之后的密钥 pin，不是替代品。

import std.collection.{ArrayList, HashMap}
import std.sync.{ConditionID, MultiConditionMonitor, Mutex}
import std.time.DateTime

import mutsumi_base.common.crypto.{AES, GCM, cryptoRand, x25519Keypair, x25519Shared}
import mutsumi_base.common.io
import mutsumi_base.common.net

func writeAll(conn: net.Conn, b: Array<Byte>, off: Int64, len: Int64): (Int64, Option<Exception>) {
    var o = off
    let end = off + len
    while (o < end) {
        let (n, e) = conn.Write(b, o, end - o)
        if (e.isSome()) { return (0, e) }
        if (n <= 0) { return (0, Some(Exception("ssh: short write"))) }
        o += n
    }
    return (len, None)
}

func bytesEqual(a: Array<Byte>, b: Array<Byte>): Bool {
    if (a.size != b.size) { return false }
    for (i in 0..a.size) { if (a[i] != b[i]) { return false } }
    return true
}

func listContains(list: String, item: String): Bool {
    for (x in list.split(",")) {
        if (x == item) { return true }
    }
    return false
}

let sshMaxPacket: Int64 = 35000
let sshLocalWindow: Int64 = 1024 * 1024
let sshLocalMaxPacket: Int64 = 32768
let sshReaderTimeoutMs: Int64 = 30000

let msgDisconnect: UInt8 = 1
let msgIgnore: UInt8 = 2
let msgUnimplemented: UInt8 = 3
let msgDebug: UInt8 = 4
let msgServiceRequest: UInt8 = 5
let msgServiceAccept: UInt8 = 6
let msgKexInit: UInt8 = 20
let msgNewKeys: UInt8 = 21
let msgKexEcdhInit: UInt8 = 30
let msgKexEcdhReply: UInt8 = 31
let msgUserAuthRequest: UInt8 = 50
let msgUserAuthFailure: UInt8 = 51
let msgUserAuthSuccess: UInt8 = 52
let msgUserAuthBanner: UInt8 = 53
let msgGlobalRequest: UInt8 = 80
let msgRequestFailure: UInt8 = 82
let msgChannelOpen: UInt8 = 90
let msgChannelOpenConfirmation: UInt8 = 91
let msgChannelOpenFailure: UInt8 = 92
let msgChannelWindowAdjust: UInt8 = 93
let msgChannelData: UInt8 = 94
let msgChannelExtendedData: UInt8 = 95
let msgChannelEof: UInt8 = 96
let msgChannelClose: UInt8 = 97
let msgChannelRequest: UInt8 = 98
let msgChannelSuccess: UInt8 = 99
let msgChannelFailure: UInt8 = 100

func putU32(out: ArrayList<Byte>, v: Int64): Unit {
    out.add(UInt8((v >> 24) & 0xff))
    out.add(UInt8((v >> 16) & 0xff))
    out.add(UInt8((v >> 8) & 0xff))
    out.add(UInt8(v & 0xff))
}

func getU32(b: Array<Byte>, off: Int64): Int64 {
    return (Int64(b[off]) << 24) | (Int64(b[off + 1]) << 16) |
        (Int64(b[off + 2]) << 8) | Int64(b[off + 3])
}

// #218：本类此前的每个读取都不核剩余长度 ⇒ 畸形包直接把越界异常抛进调用方（握手线程被打挂、
// 会话半死），而 str() 更是**先按线上 n 分配**再逐字节读——n 全由对端给，最大 2^32-1，
// 等于让服务端替攻击者分配 4GB。同包 key.cj 的 KeyCursor 从一开始就是"越界即失败"，
// 两套口径的根因在这。现改成本类内不越界、只置粘滞错误位：读不动时 off 不推进、返回零值，
// 由调用点在解析收尾处判定（handshake 返 Exception、recvLoop 走 failSession，
// 与 recvPacket 报错同一条路径）。判定权留在收尾处，是为了不在每个读取点复制一遍错误分支。
// 形状照抄本仓已有的三把同类尺（component/tls/msgs13.cj 的 bad、geodata 与 echparser 的
// Option 口径）⇒ 全仓四个字节游标自此同一套语义，"越界即抛"只剩这一处历史遗留。
// public 是给 verify 面 199A 的落点（与批 195 放出 VerifyHostKey 同因）：内部类在面里不可见
// ⇒ 边界行为就只能靠真服务端配对才测得到（那是挂账 #216 的前置，本批不预先依赖）。
public class Cursor {
    let data: Array<Byte>
    var off: Int64 = 0
    var over: Bool = false

    public init(data: Array<Byte>) {
        this.data = data
    }

    // 需要 n 字节。不足则只记账：不推进 off、不分配，调用方用 overflowed() 收尾判定。
    func want(n: Int64): Bool {
        if (n < 0 || off + n > data.size) {
            over = true
            return false
        }
        return true
    }

    public func remaining(): Int64 {
        return data.size - off
    }

    public func overflowed(): Bool {
        return over
    }

    public func u8(): UInt8 {
        if (!want(1)) { return 0 }
        let v = data[off]
        off += 1
        return v
    }

    public func u32(): Int64 {
        // -1 与 KeyCursor 同哨兵：getU32 的合法值域是 0..2^32-1，取不到 -1
        if (!want(4)) { return -1 }
        let v = getU32(data, off)
        off += 4
        return v
    }

    public func str(): Array<Byte> {
        let n = u32()
        if (!want(n)) { return Array<Byte>(0, repeat: 0) }
        let out = Array<Byte>(n, repeat: 0)
        for (i in 0..n) { out[i] = data[off + i] }
        off += n
        return out
    }

    public func strText(): String {
        return String.fromUtf8(str())
    }

    public func rest(): Array<Byte> {
        if (over) { return Array<Byte>(0, repeat: 0) }
        let out = Array<Byte>(data.size - off, repeat: 0)
        for (i in 0..out.size) { out[i] = data[off + i] }
        off = data.size
        return out
    }
}

func nameList(items: Array<String>): Array<Byte> {
    return sshString(String.join(items, delimiter: ","))
}

public class SshChannel <: net.Conn {
    let sess: SshClient
    let sid: Int64
    var remoteId: Int64 = -1
    var remoteWindow: Int64 = 0
    var remoteMax: Int64 = 32768
    var localWindow: Int64 = sshLocalWindow
    var consumed: Int64 = 0
    let mon: MultiConditionMonitor = MultiConditionMonitor()
    let cid: ConditionID
    var pending: ArrayList<Byte> = ArrayList<Byte>()
    var pendingOff: Int64 = 0
    var confirmed: Bool = false
    var closed: Bool = false
    var eof: Bool = false
    var openErr: Option<Exception> = None

    init(sess: SshClient, sid: Int64) {
        this.sess = sess
        this.sid = sid
        this.mon.lock()
        this.cid = this.mon.newCondition()
        this.mon.unlock()
    }

    func notify(): Unit {
        mon.notifyAll(cid)
    }

    func confirm(rid: Int64, win: Int64, maxpkt: Int64): Unit {
        mon.lock()
        remoteId = rid
        remoteWindow = win
        remoteMax = if (maxpkt > 0) { maxpkt } else { 32768 }
        confirmed = true
        mon.notifyAll(cid)
        mon.unlock()
    }

    func fail(reason: String): Unit {
        mon.lock()
        openErr = Some(Exception("ssh channel open failed: ${reason}"))
        closed = true
        mon.notifyAll(cid)
        mon.unlock()
    }

    func addWindow(n: Int64): Unit {
        mon.lock()
        remoteWindow += n
        mon.notifyAll(cid)
        mon.unlock()
    }

    func addData(data: Array<Byte>): Unit {
        mon.lock()
        for (b in data) { pending.add(b) }
        mon.notifyAll(cid)
        mon.unlock()
    }

    func markEof(): Unit {
        mon.lock()
        eof = true
        mon.notifyAll(cid)
        mon.unlock()
    }

    func markClosed(): Unit {
        mon.lock()
        closed = true
        mon.notifyAll(cid)
        mon.unlock()
    }

    func waitOpen(timeoutMs: Int64): Option<Exception> {
        mon.lock()
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + timeoutMs
        try {
            while (!confirmed && openErr.isNone() && !closed) {
                let remain = deadline - DateTime.now().toUnixTimeStamp().toMilliseconds()
                if (remain <= 0) {
                    return Some(Exception("ssh channel open timeout"))
                }
                mon.wait(cid, timeout: Duration.millisecond * remain)
            }
        } finally {
            mon.unlock()
        }
        if (let Some(e) <- openErr) { return Some(e) }
        if (!confirmed) { return Some(Exception("ssh channel closed before open")) }
        return None
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        var adjust: Int64 = 0
        var result: Int64 = 0
        var err: Option<Exception> = None
        mon.lock()
        let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + sshReaderTimeoutMs
        while (pendingOff >= pending.size && !closed && !eof) {
            let remain = deadline - DateTime.now().toUnixTimeStamp().toMilliseconds()
            if (remain <= 0) {
                err = Some(net.NetTimeoutException("ssh channel read timeout"))
                break
            }
            mon.wait(cid, timeout: Duration.millisecond * remain)
        }
        if (err.isNone()) {
            if (pendingOff < pending.size) {
                let avail = pending.size - pendingOff
                let n = if (length < avail) { length } else { avail }
                for (i in 0..n) { b[offset + i] = pending[pendingOff + i] }
                pendingOff += n
                consumed += n
                result = n
                if (consumed >= localWindow / 2) {
                    adjust = consumed
                    consumed = 0
                }
            } else {
                result = 0
            }
        }
        mon.unlock()
        if (adjust > 0) {
            sess.SendWindowAdjust(this, adjust)
        }
        return (result, err)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        var off: Int64 = 0
        while (off < length) {
            mon.lock()
            let deadline = DateTime.now().toUnixTimeStamp().toMilliseconds() + sshReaderTimeoutMs
            while (remoteWindow <= 0 && !closed) {
                let remain = deadline - DateTime.now().toUnixTimeStamp().toMilliseconds()
                if (remain <= 0) {
                    mon.unlock()
                    return (off, Some(net.NetTimeoutException("ssh channel write timeout")))
                }
                mon.wait(cid, timeout: Duration.millisecond * remain)
            }
            if (closed) {
                mon.unlock()
                return (off, Some(Exception("ssh channel closed")))
            }
            var take = length - off
            if (take > remoteWindow) { take = remoteWindow }
            if (take > remoteMax) { take = remoteMax }
            if (take <= 0) {
                mon.unlock()
                continue
            }
            remoteWindow -= take
            mon.unlock()
            let e = sess.SendChannelData(this, b, offset + off, take)
            if (e.isSome()) {
                return (off, e)
            }
            off += take
        }
        return (length, None)
    }

    public func Close(): Unit {
        mon.lock()
        let already = closed
        closed = true
        mon.notifyAll(cid)
        mon.unlock()
        if (!already) {
            sess.SendChannelClose(this)
        }
    }

    public func LocalAddr(): net.Addr {
        return sess.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return sess.RemoteAddr()
    }

    public func SetDeadline(t: Int64): Unit {
    }

    public func SetReadDeadline(t: Int64): Unit {
    }

    public func SetWriteDeadline(t: Int64): Unit {
    }
}

// 挂账 #176 补牙 seam（批 194，工单 stage/SSH-197.md §9b）：会话生命周期三格只吃这三个操作，
// 抽成引用基类后 `ssh.cj` 的会话槽可被面侧注入假会话（`AtomicOptionReference` 的 T <: Object
// 约束拒收 interface——`provider.cj:69-72` 的 StrategyNode 装箱就是同一堵墙的既有绕法）。
// 本类只声明，不含实现：生产路径始终是下面的 SshClient。
// 通道返回 `Option<net.Conn>` 而非 `Option<SshChannel>`：`SshChannel.init` 是包内可见，
// 面侧假会话造不出后者 ⇒ 成功路径整格没有落点（坑 638）；`outbound/ssh.cj` 的 `dialOnce` 是全仓唯一调用者，
// 而它下一步就交给 `NewConn(c: net.Conn, ...)`，放宽不丢任何信息。
public abstract class SshSession {
    public func IsClosed(): Bool
    public func Close(): Unit
    public func OpenDirectTcpip(host: String, port: Int64): (Option<net.Conn>, Option<Exception>)
}

public class SshClient <: SshSession {
    let conn: net.Conn
    let user: String
    let password: String
    let keyPubBlob: Option<Array<Byte>>
    let keySeed: Option<Array<Byte>>
    let hostKeys: Array<Array<Byte>>
    let hostKeyAlgs: Array<String>
    var sessionId: Array<Byte> = Array<Byte>(0, repeat: 0)
    let writeMux: Mutex = Mutex()
    let sessionMon: MultiConditionMonitor = MultiConditionMonitor()
    let sessionCid: ConditionID
    let channels: HashMap<Int64, SshChannel> = HashMap<Int64, SshChannel>()
    let channelLock: Mutex = Mutex()
    var nextSid: Int64 = 0
    var outCipher: Option<GCM> = None
    var inCipher: Option<GCM> = None
    var outIV: Array<Byte> = Array<Byte>(12, repeat: 0)
    var inIV: Array<Byte> = Array<Byte>(12, repeat: 0)
    var closed: Bool = false

    init(conn: net.Conn, user: String, password: String,
        keyPubBlob!: Option<Array<Byte>> = None<Array<Byte>>,
        keySeed!: Option<Array<Byte>> = None<Array<Byte>>,
        hostKeys!: Array<Array<Byte>> = Array<Array<Byte>>(0, repeat: Array<Byte>(0, repeat: 0)),
        hostKeyAlgs!: Array<String> = Array<String>(0, repeat: "")) {
        this.conn = conn
        this.user = user
        this.password = password
        this.keyPubBlob = keyPubBlob
        this.keySeed = keySeed
        this.hostKeys = hostKeys
        this.hostKeyAlgs = hostKeyAlgs
        this.sessionMon.lock()
        this.sessionCid = this.sessionMon.newCondition()
        this.sessionMon.unlock()
    }

    public func LocalAddr(): net.Addr {
        return conn.LocalAddr()
    }

    public func RemoteAddr(): net.Addr {
        return conn.RemoteAddr()
    }

    // ==== 低层包 ====

    func sendPacket(payload: Array<Byte>): Option<Exception> {
        writeMux.lock()
        try {
            if (let Some(g) <- outCipher) {
                var pad = 16 - ((1 + payload.size) % 16)
                if (pad < 4) { pad += 16 }
                let plain = Array<Byte>(1 + payload.size + pad, repeat: 0)
                plain[0] = UInt8(pad)
                for (i in 0..payload.size) { plain[1 + i] = payload[i] }
                randomFill(plain, 1 + payload.size, pad)
                let prefix = Array<Byte>(4, repeat: 0)
                let len = plain.size
                prefix[0] = UInt8((len >> 24) & 0xff)
                prefix[1] = UInt8((len >> 16) & 0xff)
                prefix[2] = UInt8((len >> 8) & 0xff)
                prefix[3] = UInt8(len & 0xff)
                let sealed = g.Seal(outIV, plain, prefix)
                bumpIV(outIV)
                let h1 = unsafe { acquireArrayRawData(prefix) }
                let h2 = unsafe { acquireArrayRawData(sealed) }
                let _ = conn.Write(prefix, 0, 4)
                let (_, we) = writeAll(conn, sealed, 0, sealed.size)
                unsafe {
                    releaseArrayRawData(h2)
                    releaseArrayRawData(h1)
                }
                return we
            }
            var pad = 8 - ((4 + 1 + payload.size) % 8)
            if (pad < 4) { pad += 8 }
            let out = Array<Byte>(4 + 1 + payload.size + pad, repeat: 0)
            let blen = 1 + payload.size + pad
            out[0] = UInt8((blen >> 24) & 0xff)
            out[1] = UInt8((blen >> 16) & 0xff)
            out[2] = UInt8((blen >> 8) & 0xff)
            out[3] = UInt8(blen & 0xff)
            out[4] = UInt8(pad)
            for (i in 0..payload.size) { out[5 + i] = payload[i] }
            randomFill(out, 5 + payload.size, pad)
            let (_, we) = writeAll(conn, out, 0, out.size)
            return we
        } finally {
            writeMux.unlock()
        }
    }

    func recvPacket(): (Array<Byte>, Option<Exception>) {
        let prefix = Array<Byte>(4, repeat: 0)
        let (_, pe) = io.ReadFull(conn, prefix, 0, 4)
        if (pe.isSome()) { return (Array<Byte>(0, repeat: 0), pe) }
        let len = getU32(prefix, 0)
        if (len <= 0 || len > sshMaxPacket) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("ssh packet length invalid: ${len}")))
        }
        if (let Some(g) <- inCipher) {
            let ct = Array<Byte>(len + 16, repeat: 0)
            let (_, ce) = io.ReadFull(conn, ct, 0, ct.size)
            if (ce.isSome()) { return (Array<Byte>(0, repeat: 0), ce) }
            let (plain, oe) = g.Open(inIV, ct, prefix)
            bumpIV(inIV)
            if (oe.isSome()) { return (Array<Byte>(0, repeat: 0), oe) }
            if (plain.size < 1) {
                return (Array<Byte>(0, repeat: 0), Some(Exception("ssh empty packet")))
            }
            let pad = Int64(plain[0])
            if (pad < 4 || pad + 1 > plain.size) {
                return (Array<Byte>(0, repeat: 0), Some(Exception("ssh bad padding")))
            }
            let plen = plain.size - 1 - pad
            let out = Array<Byte>(plen, repeat: 0)
            for (i in 0..plen) { out[i] = plain[1 + i] }
            return (out, None)
        }
        let body = Array<Byte>(len, repeat: 0)
        let (_, be) = io.ReadFull(conn, body, 0, len)
        if (be.isSome()) { return (Array<Byte>(0, repeat: 0), be) }
        let pad = Int64(body[0])
        let plen = len - 1 - pad
        if (plen < 0) {
            return (Array<Byte>(0, repeat: 0), Some(Exception("ssh bad plain padding")))
        }
        let out = Array<Byte>(plen, repeat: 0)
        for (i in 0..plen) { out[i] = body[1 + i] }
        return (out, None)
    }

    func bumpIV(iv: Array<Byte>): Unit {
        var i: Int64 = 11
        while (i >= 4) {
            iv[i] = UInt8((UInt32(iv[i]) + 1) & 0xff)
            if (iv[i] != 0) { return }
            i -= 1
        }
    }

    // ==== 握手 ====

    public static func Connect(conn: net.Conn, user: String, password: String,
        keyPubBlob!: Option<Array<Byte>> = None<Array<Byte>>,
        keySeed!: Option<Array<Byte>> = None<Array<Byte>>,
        hostKeys!: Array<Array<Byte>> = Array<Array<Byte>>(0, repeat: Array<Byte>(0, repeat: 0)),
        hostKeyAlgs!: Array<String> = Array<String>(0, repeat: "")): (Option<SshSession>, Option<Exception>) {
        let c = SshClient(conn, user, password, keyPubBlob: keyPubBlob, keySeed: keySeed,
            hostKeys: hostKeys, hostKeyAlgs: hostKeyAlgs)
        let e = c.handshake()
        if (e.isSome()) {
            try { conn.Close() } catch (_: Exception) {}
            return (None, e)
        }
        spawn { c.recvLoop() }
        return (Some(c), None)
    }

    func handshake(): Option<Exception> {
        let vc = "SSH-2.0-MiaoMeng_1.0"
        let banner = (vc + "\r\n").toArray()
        let (_, we) = writeAll(conn, banner, 0, banner.size)
        if (we.isSome()) { return we }
        var vs = ""
        var lines = 0
        while (lines < 50) {
            let lineOpt = readLine()
            if (lineOpt.isNone()) { return Some(Exception("ssh: banner read failed")) }
            let line = lineOpt.getOrThrow()
            if (line.startsWith("SSH-")) {
                vs = line
                break
            }
            lines += 1
        }
        if (vs == "") { return Some(Exception("ssh: no banner")) }

        // KEXINIT
        let cookie = Array<Byte>(16, repeat: 0)
        randomFill(cookie, 0, 16)
        let iC = ArrayList<Byte>()
        iC.add(msgKexInit)
        for (b in cookie) { iC.add(b) }
        let kexAlgs = nameList(["curve25519-sha256", "curve25519-sha256@libssh.org"])
        let hostAlgList = if (hostKeyAlgs.size > 0) {
            hostKeyAlgs
        } else {
            ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
        }
        let hostAlgs = nameList(hostAlgList)
        let ciphers = nameList(["aes128-gcm@openssh.com", "aes256-gcm@openssh.com"])
        let macs = nameList(["hmac-sha2-256"])
        let comps = nameList(["none"])
        let langs = nameList(Array<String>(0, repeat: ""))
        for (part in [kexAlgs, hostAlgs, ciphers, ciphers, macs, macs, comps, comps, langs, langs]) {
            for (b in part) { iC.add(b) }
        }
        iC.add(0) // first_kex_packet_follows = false
        putU32(iC, 0)
        let icBytes = iC.toArray()
        let iCe = sendPacket(icBytes)
        if (iCe.isSome()) { return iCe }

        // 读对端 KEXINIT（可能先收到其它消息）
        var iS: Array<Byte> = Array<Byte>(0, repeat: 0)
        while (true) {
            let (pkt, re) = recvPacket()
            if (re.isSome()) { return re }
            if (pkt.size > 0 && pkt[0] == msgKexInit) {
                iS = pkt
                break
            }
        }
        let cur = Cursor(iS)
        let _ = cur.u8()
        for (i in 0..16) { let _ = cur.u8() }
        let serverKex = cur.strText()
        let serverHost = cur.strText()
        let serverC2S = cur.strText()
        let serverS2C = cur.strText()
        // #218：四个列表读越界 ⇒ 后面的算法协商全在拿截断串比对，必须在此判掉
        if (cur.overflowed()) {
            return Some(Exception("ssh: malformed KEXINIT"))
        }
        if (!listContains(serverKex, "curve25519-sha256") &&
            !listContains(serverKex, "curve25519-sha256@libssh.org")) {
            return Some(Exception("ssh: server kex not supported: ${serverKex}"))
        }
        var cipherName = ""
        if (listContains(serverC2S, "aes128-gcm@openssh.com") &&
            listContains(serverS2C, "aes128-gcm@openssh.com")) {
            cipherName = "aes128-gcm@openssh.com"
        } else if (listContains(serverC2S, "aes256-gcm@openssh.com") &&
            listContains(serverS2C, "aes256-gcm@openssh.com")) {
            cipherName = "aes256-gcm@openssh.com"
        } else {
            return Some(Exception("ssh: server cipher not supported: ${serverC2S}"))
        }
        let _ = serverHost

        // ECDH
        let kpOpt = x25519Keypair()
        if (kpOpt.isNone()) { return Some(Exception("ssh: x25519 keygen failed")) }
        let (priv, pub) = kpOpt.getOrThrow()
        let initMsg = ArrayList<Byte>()
        initMsg.add(msgKexEcdhInit)
        for (b in sshString(pub)) { initMsg.add(b) }
        let ie = sendPacket(initMsg.toArray())
        if (ie.isSome()) { return ie }
        var reply: Array<Byte> = Array<Byte>(0, repeat: 0)
        while (true) {
            let (pkt, re) = recvPacket()
            if (re.isSome()) { return re }
            if (pkt.size > 0 && pkt[0] == msgKexEcdhReply) {
                reply = pkt
                break
            }
        }
        let rc = Cursor(reply)
        let _ = rc.u8()
        let hostKey = rc.str()
        let qs = rc.str()
        let sigBlob = rc.str()
        // #218：host key / qs / 签名任一段被截断 ⇒ 既不能拿残缺 qs 去算共享密钥（会静默
        //   走出一条错的会话密钥），更不能把残缺 sigBlob 交给验签（那是 #205 的对偶方向）
        if (rc.overflowed()) {
            return Some(Exception("ssh: malformed KEX_ECDH_REPLY"))
        }
        let sharedOpt = x25519Shared(priv, qs)
        if (sharedOpt.isNone()) { return Some(Exception("ssh: x25519 derive failed")) }
        let shared = sharedOpt.getOrThrow()
        let kMp = sshMpint(shared)
        let h = sha256Parts([
            sshString(vc.toArray()), sshString(vs.toArray()), sshString(icBytes), sshString(iS),
            sshString(hostKey), sshString(pub), sshString(qs), kMp
        ])
        // #205：H 一算出来就先验签名，且**无条件**——x/crypto/ssh 的 verifySignature 排在
        // HostKey 回调之前，配不配 InsecureIgnoreHostKey 都验；此前这里把签名解析完就丢，
        // 于是 hostKeys 只比"服务端是否恰好返回同一张密钥"，换密钥的 MITM 畅通无阻。
        let verifyErr = VerifyHostKey(hostKey, sigBlob, h)
        if (verifyErr.isSome()) { return verifyErr }
        if (hostKeys.size > 0) {
            var matched = false
            for (hk in hostKeys) {
                if (bytesEqual(hk, hostKey)) {
                    matched = true
                    break
                }
            }
            if (!matched) {
                return Some(Exception("ssh: host key mismatch"))
            }
        }
        let sessionId = h
        this.sessionId = sessionId
        let keyLen: Int64 = if (cipherName == "aes256-gcm@openssh.com") { 32 } else { 16 }
        let ivC = deriveKey(kMp, h, UInt8(65), sessionId, 12)  // A
        let ivS = deriveKey(kMp, h, UInt8(66), sessionId, 12)  // B
        let keyC = deriveKey(kMp, h, UInt8(67), sessionId, keyLen) // C
        let keyS = deriveKey(kMp, h, UInt8(68), sessionId, keyLen) // D
        // NEWKEYS 本身用旧密钥；发出后再启用新发送密钥，收到后再启用新接收密钥。
        let nk = Array<Byte>(1, { _ => msgNewKeys })
        let nke = sendPacket(nk)
        if (nke.isSome()) { return nke }
        outCipher = Some(GCM(AES(keyC)))
        outIV = ivC
        while (true) {
            let (pkt, re) = recvPacket()
            if (re.isSome()) { return re }
            if (pkt.size > 0 && pkt[0] == msgNewKeys) {
                break
            }
        }
        inCipher = Some(GCM(AES(keyS)))
        inIV = ivS

        // userauth
        let sr = ArrayList<Byte>()
        sr.add(msgServiceRequest)
        for (b in sshString("ssh-userauth")) { sr.add(b) }
        let sre = sendPacket(sr.toArray())
        if (sre.isSome()) { return sre }
        while (true) {
            let (pkt, re) = recvPacket()
            if (re.isSome()) { return re }
            if (pkt.size > 0 && (pkt[0] == msgServiceAccept || pkt[0] == msgKexInit)) {
                if (pkt[0] == msgServiceAccept) { break }
                // ext-info 等：忽略并继续
            }
        }
        let ar = ArrayList<Byte>()
        ar.add(msgUserAuthRequest)
        for (b in sshString(user)) { ar.add(b) }
        for (b in sshString("ssh-connection")) { ar.add(b) }
        var authMode = "password"
        if (let Some(pubBlob) <- keyPubBlob) {
            if (let Some(seed) <- keySeed) {
                authMode = "publickey"
                for (b in sshString("publickey")) { ar.add(b) }
                ar.add(1)
                for (b in sshString("ssh-ed25519")) { ar.add(b) }
                for (b in sshString(pubBlob)) { ar.add(b) }
                let signed = ArrayList<Byte>()
                for (b in sshString(sessionId)) { signed.add(b) }
                for (b in ar) { signed.add(b) }
                let sigOpt = Ed25519Sign(seed, signed.toArray())
                if (sigOpt.isNone()) {
                    return Some(Exception("ssh: ed25519 signing failed"))
                }
                let sigBlob = ArrayList<Byte>()
                for (b in sshString("ssh-ed25519")) { sigBlob.add(b) }
                for (b in sshString(sigOpt.getOrThrow())) { sigBlob.add(b) }
                for (b in sshString(sigBlob.toArray())) { ar.add(b) }
            }
        }
        if (authMode == "password") {
            for (b in sshString("password")) { ar.add(b) }
            ar.add(0)
            for (b in sshString(password)) { ar.add(b) }
        }
        let are = sendPacket(ar.toArray())
        if (are.isSome()) { return are }
        while (true) {
            let (pkt, re) = recvPacket()
            if (re.isSome()) { return re }
            if (pkt.size == 0) { continue }
            if (pkt[0] == msgUserAuthSuccess) {
                return None
            }
            if (pkt[0] == msgUserAuthFailure) {
                return Some(Exception("ssh: authentication failed (${authMode})"))
            }
            if (pkt[0] == msgUserAuthBanner) {
                continue
            }
        }
        return Some(Exception("ssh: authentication loop exited"))
    }

    func readLine(): Option<String> {
        let buf = ArrayList<Byte>()
        while (buf.size < 1024) {
            let one = Array<Byte>(1, repeat: 0)
            let (n, e) = conn.Read(one, 0, 1)
            if (e.isSome() || n <= 0) { return None }
            if (one[0] == 10) { break }
            if (one[0] != 13) { buf.add(one[0]) }
        }
        return Some(String.fromUtf8(buf.toArray()))
    }

    // ==== 会话与通道 ====

    public override func OpenDirectTcpip(host: String, port: Int64): (Option<net.Conn>, Option<Exception>) {
        channelLock.lock()
        let sid = nextSid
        nextSid += 2
        channelLock.unlock()
        let ch = SshChannel(this, sid)
        channelLock.lock()
        channels.add(sid, ch)
        channelLock.unlock()
        let req = ArrayList<Byte>()
        req.add(msgChannelOpen)
        for (b in sshString("direct-tcpip")) { req.add(b) }
        putU32(req, sid)
        putU32(req, sshLocalWindow)
        putU32(req, sshLocalMaxPacket)
        for (b in sshString(host)) { req.add(b) }
        putU32(req, port)
        for (b in sshString("127.0.0.1")) { req.add(b) }
        putU32(req, 0)
        let e = sendPacket(req.toArray())
        if (e.isSome()) {
            channelLock.lock()
            let _ = channels.remove(sid)
            channelLock.unlock()
            return (None, e)
        }
        let we = ch.waitOpen(15000)
        if (we.isSome()) {
            channelLock.lock()
            let _ = channels.remove(sid)
            channelLock.unlock()
            return (None, we)
        }
        return (Some(ch), None)
    }

    func SendChannelData(ch: SshChannel, b: Array<Byte>, off: Int64, len: Int64): Option<Exception> {
        let out = ArrayList<Byte>()
        out.add(msgChannelData)
        putU32(out, ch.remoteId)
        let n = UInt32(len)
        out.add(UInt8((n >> 24) & 0xff))
        out.add(UInt8((n >> 16) & 0xff))
        out.add(UInt8((n >> 8) & 0xff))
        out.add(UInt8(n & 0xff))
        for (i in 0..len) { out.add(b[off + i]) }
        return sendPacket(out.toArray())
    }

    func SendChannelClose(ch: SshChannel): Unit {
        if (ch.remoteId < 0) { return }
        let out = ArrayList<Byte>()
        out.add(msgChannelClose)
        putU32(out, ch.remoteId)
        let _ = sendPacket(out.toArray())
    }

    func SendWindowAdjust(ch: SshChannel, bytes: Int64): Unit {
        if (ch.remoteId < 0) { return }
        let out = ArrayList<Byte>()
        out.add(msgChannelWindowAdjust)
        putU32(out, ch.remoteId)
        putU32(out, bytes)
        let _ = sendPacket(out.toArray())
    }

    // #218：解析越界的收尾走这一条，语义与 recvPacket 报错完全一致（摘全部通道 + 置 closed +
    //   唤醒等待者）。改之前越界是抛异常 ⇒ recvLoop 这条线程直接死掉，通道不摘、closed 不置，
    //   调用方永远等在 waitOpen / Read 上——比"报错"严重得多，这正是挂账 #218 的实际后果。
    func failSession(): Unit {
        channelLock.lock()
        for ((_, ch) in channels) { ch.markClosed() }
        channelLock.unlock()
        sessionMon.lock()
        closed = true
        sessionMon.notifyAll(sessionCid)
        sessionMon.unlock()
    }

    func recvLoop(): Unit {
        let chans = channels
        while (true) {
            let (pkt, e) = recvPacket()
            if (e.isSome() || pkt.size == 0) {
                failSession()
                return
            }
            let msg = pkt[0]
            let c = Cursor(pkt)
            let _ = c.u8()
            if (msg == msgChannelOpenConfirmation) {
                let sid = c.u32()
                let rid = c.u32()
                let win = c.u32()
                let maxpkt = c.u32()
                let chOpt = getChannel(sid)
                if (let Some(ch) <- chOpt) { ch.confirm(rid, win, maxpkt) }
            } else if (msg == msgChannelOpenFailure) {
                let sid = c.u32()
                let _reason = c.u32()
                let desc = c.strText()
                if (let Some(ch) <- getChannel(sid)) { ch.fail(desc) }
            } else if (msg == msgChannelWindowAdjust) {
                let sid = c.u32()
                let add = c.u32()
                if (let Some(ch) <- getChannel(sid)) { ch.addWindow(add) }
            } else if (msg == msgChannelData || msg == msgChannelExtendedData) {
                let sid = c.u32()
                if (msg == msgChannelExtendedData) { let _ = c.u32() }
                let data = c.str()
                if (let Some(ch) <- getChannel(sid)) { ch.addData(data) }
            } else if (msg == msgChannelEof) {
                let sid = c.u32()
                if (let Some(ch) <- getChannel(sid)) { ch.markEof() }
            } else if (msg == msgChannelClose) {
                let sid = c.u32()
                if (let Some(ch) <- getChannel(sid)) {
                    ch.markClosed()
                    SendChannelClose(ch)
                    channelLock.lock()
                    let _ = channels.remove(sid)
                    channelLock.unlock()
                }
            } else if (msg == msgChannelRequest) {
                let sid = c.u32()
                let _ = c.strText()
                let wantReply = c.u8()
                if (wantReply != 0) {
                    let out = ArrayList<Byte>()
                    out.add(msgChannelFailure)
                    putU32(out, sid)
                    let _ = sendPacket(out.toArray())
                }
            } else if (msg == msgGlobalRequest) {
                let _ = c.strText()
                let wantReply = c.u8()
                if (wantReply != 0) {
                    let _ = sendPacket(Array<Byte>(1, { _ => msgRequestFailure }))
                }
            } else if (msg == msgDisconnect) {
                channelLock.lock()
                for ((_, ch) in chans) { ch.markClosed() }
                channelLock.unlock()
                return
            }
            // #218：判定只放在分支链尾一处，是因为上面的每个读取都已越界安全（want 不推进 off、
            //   返回哨兵值）⇒ 越界时 sid 读成 -1，getChannel 拿不到通道，残缺值不会落到会话上；
            //   随后按协议错误终止，与 recvPacket 报错同一条路径。
            if (c.overflowed()) {
                failSession()
                return
            }
        }
    }

    func getChannel(sid: Int64): Option<SshChannel> {
        channelLock.lock()
        try {
            return channels.get(sid)
        } finally {
            channelLock.unlock()
        }
    }

    public override func IsClosed(): Bool {
        sessionMon.lock()
        try { return closed } finally { sessionMon.unlock() }
    }

    public override func Close(): Unit {
        sessionMon.lock()
        closed = true
        sessionMon.notifyAll(sessionCid)
        sessionMon.unlock()
        channelLock.lock()
        let copy = ArrayList<SshChannel>()
        for ((_, ch) in channels) { copy.add(ch) }
        channelLock.unlock()
        for (ch in copy) { ch.markClosed() }
        try { conn.Close() } catch (_: Exception) {}
    }
}

func randomFill(arr: Array<Byte>, off: Int64, len: Int64): Unit {
    try {
        let r = cryptoRand(len)
        for (i in 0..len) { arr[off + i] = r[i] }
    } catch (_: Exception) {
        var x = UInt64(DateTime.now().toUnixTimeStamp().toMilliseconds()) | 1
        for (i in 0..len) {
            x = x * 6364136223846793005 + 1442695040888963407
            arr[off + i] = UInt8((x >> 33) & 0xff)
        }
    }
}
// DNS 报文装配与解析（对应 miekg msg.go 的 Msg 级代码与 ztypes.go 的
// TypeToRR 注册表）。
//
// 与 Go 版的关键差异（均已在消费面核实）：
//   * Go 的 MsgHdr 嵌入结构已平铺进 Msg（mihomo 无任何 MsgHdr 直接使用）。
//   * Id()：Go 用 crypto/rand；Cangjie 标准库无硬件熵源（仓库 uuid.cj 同
//     现状），用 std.random。
//   * TypeToRR 值签名为 (RR_Header) -> RR：工厂闭包内以具体类型写入头部，
//     对应 Go UnpackRRWithHeader 的 *rr.Header() = h（Cangjie 接口无 prop
//     写入能力，探针实证 prop 只读、var 成员与其同名冲突）。mihomo 仅对
//     TypeToRR 做存在性判定（dns/util.go disable-qtype 校验）。仅注册本
//     移植实现的 36 类；RFC3597 作为未知类型回退，不入表（与 Go 一致）。
//   * Unpack/PackRR 等以 DnsException 异常代替 Go 的 (x, error) 双返回值。
//   * unpackRRslice 出错时异常向上传播、部分结果丢弃（Go 多数错误路径亦
//     将 dst 置 nil）。
//   * SetEdns0 的 Go 参数名 do 为 Cangjie 关键字，更名 doBit。
//
// 预期内的前向引用：OPT/SVCB/HTTPS 在 edns.cj/svcb.cj（同 package 后续
// 文件）定义，IsEdns0/SetEdns0/TypeToRR/toString 引用它们，待 edns.cj 与
// svcb.cj 完成后消除。

package mutsumi_base.common.dnsmsg

import std.collection.{ArrayList, HashMap, HashSet}
import std.random.Random

// ---------------------------------------------------------------------------
// wire 头部位标志（对应 Go types.go 的 _QR 等）
// ---------------------------------------------------------------------------

const _QR: UInt16 = 0x8000 // query/response (response=1)
const _AA: UInt16 = 0x0400 // authoritative
const _TC: UInt16 = 0x0200 // truncated
const _RD: UInt16 = 0x0100 // recursion desired
const _RA: UInt16 = 0x0080 // recursion available
const _Z: UInt16 = 0x0040 // Z
const _AD: UInt16 = 0x0020 // authenticated data
const _CD: UInt16 = 0x0010 // checking disabled

// Id 返回 16 位随机数作为报文 ID。
// Go 用 crypto/rand（加密安全）；Cangjie 标准库无硬件熵源，用 std.random
// （与仓库 uuid.cj 的既有决策一致）。
public func Id(): UInt16 {
    let r = Random()
    return UInt16(r.nextUInt64() & 0xFFFF)
}

// ---------------------------------------------------------------------------
// TypeToRR 注册表（对应 Go ztypes.go）
// ---------------------------------------------------------------------------

// TypeToRR 是各 RR 类型构造器注册表。值签名为 (RR_Header) -> RR：
// 工厂闭包内用具体类型写入头部（Go 的 *rr.Header() = h 无法经 Cangjie
// 接口表达，故并入工厂）。mihomo 仅做存在性判定。
public let TypeToRR: HashMap<UInt16, (RR_Header) -> RR> = buildTypeToRR()

func buildTypeToRR(): HashMap<UInt16, (RR_Header) -> RR> {
    let m = HashMap<UInt16, (RR_Header) -> RR>()
    m.add(TypeA, { h => let r = A(); r.Hdr = h; r })
    m.add(TypeAAAA, { h => let r = AAAA(); r.Hdr = h; r })
    m.add(TypeAFSDB, { h => let r = AFSDB(); r.Hdr = h; r })
    m.add(TypeCAA, { h => let r = CAA(); r.Hdr = h; r })
    m.add(TypeCERT, { h => let r = CERT(); r.Hdr = h; r })
    m.add(TypeCNAME, { h => let r = CNAME(); r.Hdr = h; r })
    m.add(TypeDHCID, { h => let r = DHCID(); r.Hdr = h; r })
    m.add(TypeDNAME, { h => let r = DNAME(); r.Hdr = h; r })
    m.add(TypeDS, { h => let r = DS(); r.Hdr = h; r })
    m.add(TypeHINFO, { h => let r = HINFO(); r.Hdr = h; r })
    m.add(TypeISDN, { h => let r = ISDN(); r.Hdr = h; r })
    m.add(TypeKX, { h => let r = KX(); r.Hdr = h; r })
    m.add(TypeMINFO, { h => let r = MINFO(); r.Hdr = h; r })
    m.add(TypeMX, { h => let r = MX(); r.Hdr = h; r })
    m.add(TypeNAPTR, { h => let r = NAPTR(); r.Hdr = h; r })
    m.add(TypeNS, { h => let r = NS(); r.Hdr = h; r })
    m.add(TypeNSEC, { h => let r = NSEC(); r.Hdr = h; r })
    m.add(TypeNSEC3, { h => let r = NSEC3(); r.Hdr = h; r })
    m.add(TypeNSEC3PARAM, { h => let r = NSEC3PARAM(); r.Hdr = h; r })
    m.add(TypeNULL, { h => let r = NULL(); r.Hdr = h; r })
    m.add(TypeOPENPGPKEY, { h => let r = OPENPGPKEY(); r.Hdr = h; r })
    m.add(TypeOPT, { h => let r = OPT(); r.Hdr = h; r })
    m.add(TypePTR, { h => let r = PTR(); r.Hdr = h; r })
    m.add(TypeRP, { h => let r = RP(); r.Hdr = h; r })
    m.add(TypeRRSIG, { h => let r = RRSIG(); r.Hdr = h; r })
    m.add(TypeRT, { h => let r = RT(); r.Hdr = h; r })
    m.add(TypeSMIMEA, { h => let r = SMIMEA(); r.Hdr = h; r })
    m.add(TypeSPF, { h => let r = SPF(); r.Hdr = h; r })
    m.add(TypeSRV, { h => let r = SRV(); r.Hdr = h; r })
    m.add(TypeSSHFP, { h => let r = SSHFP(); r.Hdr = h; r })
    m.add(TypeSVCB, { h => let r = SVCB(); r.Hdr = h; r })
    m.add(TypeTLSA, { h => let r = TLSA(); r.Hdr = h; r })
    m.add(TypeTXT, { h => let r = TXT(); r.Hdr = h; r })
    m.add(TypeURI, { h => let r = URI(); r.Hdr = h; r })
    m.add(TypeX25, { h => let r = X25(); r.Hdr = h; r })
    m.add(TypeHTTPS, { h => let r = HTTPS(); r.Hdr = h; r })
    return m
}

// ---------------------------------------------------------------------------
// Msg
// ---------------------------------------------------------------------------

// newQuestionList 为类体外工厂：Msg 的字段名 Question 遮蔽同名 struct 类型，
// 类体内无法引用 ArrayList<Question>（与 A/AAAA 类字段遮蔽构造器同理）。
func newQuestionList(): ArrayList<Question> {
    return ArrayList<Question>()
}

// newSingleQuestion 为类体外工厂：构造含单个问题的列表（SetQuestion/
// SetReply 使用；遮蔽原因同 newQuestionList）。
func newSingleQuestion(name: String, qtype: UInt16, qclass: UInt16): ArrayList<Question> {
    let l = ArrayList<Question>()
    l.add(Question(name, qtype, qclass))
    return l
}

// genMsgId 包装顶层 Id()：Msg 的字段名 Id 遮蔽同名函数，类体内无法调用。
func genMsgId(): UInt16 {
    return Id()
}

// Msg 包含 DNS 报文的完整布局（Go 的 MsgHdr 字段已平铺进本类）。
public class Msg {
    public var Id: UInt16 = 0
    public var Response: Bool = false
    public var Opcode: Int64 = 0
    public var Authoritative: Bool = false
    public var Truncated: Bool = false
    public var RecursionDesired: Bool = false
    public var RecursionAvailable: Bool = false
    public var Zero: Bool = false
    public var AuthenticatedData: Bool = false
    public var CheckingDisabled: Bool = false
    public var Rcode: Int64 = 0
    public var Compress: Bool = false // 为 true 时转 wire 采用压缩
    public var Question: ArrayList<Question> = ArrayList<Question>() // Question 段
    public var Answer: ArrayList<RR> = ArrayList<RR>() // Answer 段
    public var Ns: ArrayList<RR> = ArrayList<RR>() // Authority 段
    public var Extra: ArrayList<RR> = ArrayList<RR>() // Additional 段

    public init() {}

    // Pack 把 Msg 转成 wire 格式。Compress 为 true 时输出压缩格式。
    public func Pack(): Array<UInt8> {
        return PackBuffer(Array<UInt8>(0, repeat: 0))
    }

    // PackBuffer 打包 Msg，优先使用给定缓冲 buf；buf 太小时重新分配。
    public func PackBuffer(buf: Array<UInt8>): Array<UInt8> {
        // 消息不可压缩时避免填充压缩表制造垃圾
        if (Compress && isCompressible()) {
            let compression = HashMap<String, UInt16>() // 压缩指针映射
            return packBufferWithCompressionMap(buf, CompressionMap(compression), true)
        }
        return packBufferWithCompressionMap(buf, CompressionMap(), false)
    }

    // packBufferWithCompressionMap 打包 Msg（给定压缩表）。
    func packBufferWithCompressionMap(buf: Array<UInt8>, compression: CompressionMap, compress: Bool): Array<UInt8> {
        if (Rcode < 0 || Rcode > 0xFFF) {
            throw ErrRcode()
        }

        // 有 OPT 时无条件设置扩展 rcode（允许按需重置扩展位）
        if (let Some(opt) <- IsEdns0()) {
            opt.SetExtendedRcode(UInt16(Rcode & 0xFFFF))
        } else if (Rcode > 0xF) {
            // Rcode 是扩展值却没有 OPT，报错
            throw ErrExtendedRcode()
        }

        // 便捷 Msg → wire 头部
        var dh = WireHeader()
        dh.Id = Id
        dh.Bits = UInt16((Opcode << 11) & 0xFFFF) | UInt16(Rcode & 0xF)
        if (Response) {
            dh.Bits |= _QR
        }
        if (Authoritative) {
            dh.Bits |= _AA
        }
        if (Truncated) {
            dh.Bits |= _TC
        }
        if (RecursionDesired) {
            dh.Bits |= _RD
        }
        if (RecursionAvailable) {
            dh.Bits |= _RA
        }
        if (Zero) {
            dh.Bits |= _Z
        }
        if (AuthenticatedData) {
            dh.Bits |= _AD
        }
        if (CheckingDisabled) {
            dh.Bits |= _CD
        }

        dh.Qdcount = UInt16(Question.size & 0xFFFF)
        dh.Ancount = UInt16(Answer.size & 0xFFFF)
        dh.Nscount = UInt16(Ns.size & 0xFFFF)
        dh.Arcount = UInt16(Extra.size & 0xFFFF)

        // 需要非压缩长度：先按非压缩打包再压缩
        var msg = buf
        let uncompressedLen = msgLenWithCompressionMap(None)
        let packLen = uncompressedLen + 1
        if (msg.size < packLen) {
            msg = Array<UInt8>(packLen, repeat: 0)
        }

        // 依次打包：头部，然后各段
        var off: Int64 = 0
        off = packWireHeader(dh, msg, off, compression, compress)
        for (q in Question) {
            off = packQuestion(q, msg, off, compression, compress)
        }
        for (r in Answer) {
            let (_, o) = packRR(r, msg, off, compression, compress)
            off = o
        }
        for (r in Ns) {
            let (_, o) = packRR(r, msg, off, compression, compress)
            off = o
        }
        for (r in Extra) {
            let (_, o) = packRR(r, msg, off, compression, compress)
            off = o
        }
        return msg[0..off]
    }

    // unpack 从 wire 数据填充各段（对应 Go (dns *Msg) unpack）。
    func unpack(dh: WireHeader, msg: Array<UInt8>, off: Int64): Unit {
        // 正好在消息末尾时只返回头部（9.9.9.9 对 REFUSED 就这么干）。
        // 返回前重置各段。
        if (off == msg.size) {
            Question = newQuestionList()
            Answer = ArrayList<RR>()
            Ns = ArrayList<RR>()
            Extra = ArrayList<RR>()
            return
        }

        // Qdcount 等计数不可信（攻击者可控），不能用于预分配
        Question = newQuestionList()
        var o = off
        for (_ in 0..Int64(dh.Qdcount)) {
            let off1 = o
            let (q, o2) = unpackQuestion(msg, o)
            o = o2
            if (off1 == o) {
                // 偏移不再前进，Qdcount 是谎言
                break
            }
            Question.add(q)
        }

        let (answer, oA) = unpackRRslice(Int64(dh.Ancount), msg, o)
        Answer = answer
        o = oA
        let (ns, oN) = unpackRRslice(Int64(dh.Nscount), msg, o)
        Ns = ns
        o = oN
        let (extra, _) = unpackRRslice(Int64(dh.Arcount), msg, o)
        Extra = extra

        // 设置扩展 Rcode
        if (let Some(opt) <- IsEdns0()) {
            Rcode |= opt.ExtendedRcode()
        }
    }

    // Unpack 把 wire 消息解到 Msg 结构。出错抛 DnsException。
    public func Unpack(msg: Array<UInt8>): Unit {
        let (dh, off) = unpackMsgHdr(msg, 0)
        setHdr(dh)
        unpack(dh, msg, off)
    }

    // isCompressible 返回消息是否可能可压缩。
    func isCompressible(): Bool {
        // 只有一个 question 时没有任何可压缩的东西
        return Question.size > 1 || Answer.size > 0 ||
            Ns.size > 0 || Extra.size > 0
    }

    // Len 返回（非）压缩 wire 格式下的消息长度。Compress 为 true 时计入
    // 压缩。比打包后再量尺寸更快。
    public func Len(): Int64 {
        // 不可压缩时避免填充压缩表制造垃圾
        if (Compress && isCompressible()) {
            return msgLenWithCompressionMap(Some(HashSet<String>()))
        }
        return msgLenWithCompressionMap(None)
    }

    func msgLenWithCompressionMap(compression: Option<HashSet<String>>): Int64 {
        var l = headerSize

        for (q in Question) {
            l += q.len(l, compression)
        }
        for (r in Answer) {
            l += r.len(l, compression)
        }
        for (r in Ns) {
            l += r.len(l, compression)
        }
        for (r in Extra) {
            l += r.len(l, compression)
        }

        return l
    }

    // Truncate 确保回复报文能装进请求的缓冲大小（对照 Go msg_truncate.go）。
    // 先检查非压缩长度，装不下则置 Compress=true 再逐段累加 RR 长度，
    // 装满为止。非压缩即可装下时置 Compress=false（调用方自行决定是否压缩）。
    // 丢弃任何记录都会置 TC 位（RFC 2181；无法区分“必需”RR 故一律置位）。
    // size < MinMsgSize 时按 RFC 6891 提升为 MinMsgSize。
    // TSIG 未移植：跳过 Go 的 IsTsig 检查。
    public func Truncate(size: Int64): Unit {
        var sz = size
        if (sz < MinMsgSize) {
            sz = MinMsgSize
        }

        let l = msgLenWithCompressionMap(None) // 非压缩长度
        if (l <= sz) {
            // 不值得为此消息浪费压缩开销
            Compress = false
            return
        }

        Compress = true

        // 弹出 OPT：root 域名长度不受压缩影响，从预算中扣除其长度
        var edns0: Option<OPT> = None
        var i = Extra.size - 1
        while (i >= 0) {
            if (Extra[i].Header().Rrtype == TypeOPT) {
                if (let Some(opt) <- (Extra[i] as OPT)) {
                    Extra.remove(i..(i + 1))
                    edns0 = Some(opt)
                    break
                }
            }
            i -= 1
        }
        match (edns0) {
            case Some(opt) =>
                sz -= Len(opt)
            case None =>
                ()
        }

        let compression = HashSet<String>()

        var ll = headerSize
        for (q in Question) {
            ll += q.len(ll, Some(compression))
        }

        var numAnswer: Int64 = 0
        if (ll < sz) {
            let (nl, na) = truncateLoop(Answer, sz, ll, compression)
            ll = nl
            numAnswer = na
        }

        var numNS: Int64 = 0
        if (ll < sz) {
            let (nl, nn) = truncateLoop(Ns, sz, ll, compression)
            ll = nl
            numNS = nn
        }

        var numExtra: Int64 = 0
        if (ll < sz) {
            let (_, ne) = truncateLoop(Extra, sz, ll, compression)
            numExtra = ne
        }

        // 任何一段被裁剪即置 TC（已置位则保留）
        Truncated = Truncated || Answer.size > numAnswer ||
            Ns.size > numNS || Extra.size > numExtra

        while (Answer.size > numAnswer) {
            Answer.remove((Answer.size - 1)..Answer.size)
        }
        while (Ns.size > numNS) {
            Ns.remove((Ns.size - 1)..Ns.size)
        }
        while (Extra.size > numExtra) {
            Extra.remove((Extra.size - 1)..Extra.size)
        }

        match (edns0) {
            case Some(opt) =>
                // OPT 放回 Additional 段末尾
                Extra.add(opt)
            case None =>
                ()
        }
    }

    // Copy 返回 Msg 的深拷贝。
    public func Copy(): Msg {
        return CopyTo(Msg())
    }

    // CopyTo 深拷贝内容到给定 Msg 并返回之。
    public func CopyTo(r1: Msg): Msg {
        r1.Id = Id
        r1.Response = Response
        r1.Opcode = Opcode
        r1.Authoritative = Authoritative
        r1.Truncated = Truncated
        r1.RecursionDesired = RecursionDesired
        r1.RecursionAvailable = RecursionAvailable
        r1.Zero = Zero
        r1.AuthenticatedData = AuthenticatedData
        r1.CheckingDisabled = CheckingDisabled
        r1.Rcode = Rcode
        r1.Compress = Compress

        // Question 是 struct（值语义），浅拷贝即可
        for (q in Question) {
            r1.Question.add(q)
        }

        for (r in Answer) {
            r1.Answer.add(r.copy())
        }

        for (r in Ns) {
            r1.Ns.add(r.copy())
        }

        for (r in Extra) {
            r1.Extra.add(r.copy())
        }

        return r1
    }

    // IsEdns0 检查 Additional 段是否含 EDNS0 (OPT) 记录。
    // RFC 6891 6.1.1 允许 OPT 出现在 additional 段任意位置，但通常在
    // 末尾，故从后向前找。
    public func IsEdns0(): Option<OPT> {
        var i = Extra.size - 1
        while (i >= 0) {
            if (Extra[i].Header().Rrtype == TypeOPT) {
                if (let Some(opt) <- (Extra[i] as OPT)) {
                    return Some(opt)
                }
            }
            i -= 1
        }
        return None
    }

    // SetEdns0 追加 EDNS0 OPT RR。TSIG 应始终是消息最后一条记录。
    // Go 参数名 do 为 Cangjie 关键字，此处更名 doBit。
    public func SetEdns0(udpsize: UInt16, doBit: Bool): Msg {
        let e = OPT()
        e.Hdr.Name = "."
        e.Hdr.Rrtype = TypeOPT
        e.SetUDPSize(udpsize)
        if (doBit) {
            e.SetDo()
        }
        Extra.add(e)
        return this
    }

    // SetQuestion 创建带一个问题的查询消息：设置 Question 段、生成 Id、
    // 置 RecursionDesired（Go defaults.go SetQuestion）。
    public func SetQuestion(z: String, t: UInt16): Msg {
        Id = genMsgId()
        RecursionDesired = true
        Question = newSingleQuestion(z, t, ClassINET)
        return this
    }

    // SetReply 创建对 request 的应答（Go defaults.go SetReply）。
    public func SetReply(request: Msg): Msg {
        Id = request.Id
        Response = true
        Opcode = request.Opcode
        if (Opcode == OpcodeQuery) {
            RecursionDesired = request.RecursionDesired // 复制 RD 位
            CheckingDisabled = request.CheckingDisabled // 复制 CD 位
        }
        Rcode = RcodeSuccess
        if (request.Question.size > 0) {
            Question = newSingleQuestion(request.Question[0].Name, request.Question[0].Qtype, request.Question[0].Qclass)
        }
        return this
    }

    // SetRcode 创建对 request、Rcode 为 rcode 的应答（Go defaults.go SetRcode）。
    public func SetRcode(request: Msg, rcode: Int64): Msg {
        SetReply(request)
        Rcode = rcode
        return this
    }

    // setHdr 用二进制头部数据设置 Msg 各头字段。
    func setHdr(dh: WireHeader): Unit {
        Id = dh.Id
        Response = (dh.Bits & _QR) != 0
        Opcode = Int64(dh.Bits >> 11) & 0xF
        Authoritative = (dh.Bits & _AA) != 0
        Truncated = (dh.Bits & _TC) != 0
        RecursionDesired = (dh.Bits & _RD) != 0
        RecursionAvailable = (dh.Bits & _RA) != 0
        Zero = (dh.Bits & _Z) != 0
        AuthenticatedData = (dh.Bits & _AD) != 0
        CheckingDisabled = (dh.Bits & _CD) != 0
        Rcode = Int64(dh.Bits & 0xF)
    }

    // toString 转成 dig 风格输出（对应 Go MsgHdr.String + Msg.String）。
    public func toString(): String {
        var s = ";; opcode: " + (OpcodeToString.get(Opcode) ?? "") +
            ", status: " + (RcodeToString.get(Rcode) ?? "") +
            ", id: " + Id.toString() + "\n"

        s += ";; flags:"
        if (Response) {
            s += " qr"
        }
        if (Authoritative) {
            s += " aa"
        }
        if (Truncated) {
            s += " tc"
        }
        if (RecursionDesired) {
            s += " rd"
        }
        if (RecursionAvailable) {
            s += " ra"
        }
        if (Zero) {
            s += " z"
        }
        if (AuthenticatedData) {
            s += " ad"
        }
        if (CheckingDisabled) {
            s += " cd"
        }
        s += ";"

        s += " "
        if (Opcode == OpcodeUpdate) {
            s += "ZONE: " + Question.size.toString() + ", "
            s += "PREREQ: " + Answer.size.toString() + ", "
            s += "UPDATE: " + Ns.size.toString() + ", "
            s += "ADDITIONAL: " + Extra.size.toString() + "\n"
        } else {
            s += "QUERY: " + Question.size.toString() + ", "
            s += "ANSWER: " + Answer.size.toString() + ", "
            s += "AUTHORITY: " + Ns.size.toString() + ", "
            s += "ADDITIONAL: " + Extra.size.toString() + "\n"
        }

        let opt = IsEdns0()
        if (opt.isSome()) {
            // OPT PSEUDOSECTION
            s += opt.getOrThrow().toString() + "\n"
        }

        if (Question.size > 0) {
            if (Opcode == OpcodeUpdate) {
                s += "\n;; ZONE SECTION:\n"
            } else {
                s += "\n;; QUESTION SECTION:\n"
            }
            for (r in Question) {
                s += r.toString() + "\n"
            }
        }

        if (Answer.size > 0) {
            if (Opcode == OpcodeUpdate) {
                s += "\n;; PREREQUISITE SECTION:\n"
            } else {
                s += "\n;; ANSWER SECTION:\n"
            }
            for (r in Answer) {
                s += r.toString() + "\n"
            }
        }

        if (Ns.size > 0) {
            if (Opcode == OpcodeUpdate) {
                s += "\n;; UPDATE SECTION:\n"
            } else {
                s += "\n;; AUTHORITY SECTION:\n"
            }
            for (r in Ns) {
                s += r.toString() + "\n"
            }
        }

        if (Extra.size > 0 && (opt.isNone() || Extra.size > 1)) {
            s += "\n;; ADDITIONAL SECTION:\n"
            for (r in Extra) {
                if (r.Header().Rrtype != TypeOPT) {
                    s += r.toString() + "\n"
                }
            }
        }

        return s
    }
}

// ---------------------------------------------------------------------------
// RR 打包/解包（对应 Go msg.go 的 PackRR/packRR/UnpackRR/…）
// ---------------------------------------------------------------------------

// PackRR 把资源记录 rr 打包进 msg[off:]。压缩说明见 PackDomainName。
// 与 Go 一致：成功后回写 rr.Header().Rdlength。
public func PackRR(rr: RR, msg: Array<UInt8>, off: Int64, compression: HashMap<String, Int64>, compress: Bool): Int64 {
    let (headerEnd, off1) = packRR(rr, msg, off, CompressionMap(compression), compress)
    // packRR 不再设置 rr 的 Rdlength 字段，但调用方可能期望有它
    let hdr = rr.Header()
    hdr.Rdlength = UInt16((off1 - headerEnd) & 0xFFFF)
    return off1
}

// packRR 打包单个 RR（头部 + rdata + RDLENGTH 回填）。
// 返回（头部结束偏移, 新偏移）。
func packRR(rr: RR, msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): (Int64, Int64) {
    let headerEnd = packHeader(rr.Header(), msg, off, compression, compress)

    let off1 = rr.pack(msg, headerEnd, compression, compress)

    let rdlength = off1 - headerEnd
    if (Int64(UInt16(rdlength & 0xFFFF)) != rdlength) {
        // 溢出
        throw ErrRdata()
    }

    // RDLENGTH 是头部最后一个字段，在此设置
    msg[headerEnd - 2] = UInt8((rdlength >> 8) & 0xFF)
    msg[headerEnd - 1] = UInt8(rdlength & 0xFF)

    return (headerEnd, off1)
}

// UnpackRR 从 msg[off:] 解出一个 RR。
public func UnpackRR(msg: Array<UInt8>, off: Int64): (RR, Int64) {
    let (h, o, truncmsg) = unpackHeader(msg, off)
    return UnpackRRWithHeader(h, truncmsg, o)
}

// UnpackRRWithHeader 在给定 RR_Header 下解出类型特定的数据。
public func UnpackRRWithHeader(h: RR_Header, msg: Array<UInt8>, off: Int64): (RR, Int64) {
    var rr: RR
    if (let Some(mk) <- TypeToRR.get(h.Rrtype)) {
        rr = mk(h)
    } else {
        let r = RFC3597()
        r.Hdr = h
        rr = r
    }

    if (off < 0 || off > msg.size) {
        throw DnsException("bad off")
    }

    let end = off + Int64(h.Rdlength)
    if (end < off || end > msg.size) {
        throw DnsException("bad rdlength")
    }

    if (noRdata(h)) {
        return (rr, off)
    }

    let o = rr.unpack(msg, off)
    if (o != end) {
        throw DnsException("bad rdlength")
    }

    return (rr, o)
}

// unpackRRslice 从 msg[off:] 解出 l 个 RR。
// 与 Go 差异：出错时异常向上传播，部分结果丢弃（Go 多数路径亦置 nil）。
func unpackRRslice(l: Int64, msg: Array<UInt8>, off: Int64): (ArrayList<RR>, Int64) {
    let dst = ArrayList<RR>()
    var o = off
    var i: Int64 = 0
    while (i < l) {
        let off1 = o
        let (r, o2) = UnpackRR(msg, o)
        o = o2
        // 偏移不再前进，l 是谎言
        if (off1 == o) {
            break
        }
        dst.add(r)
        i += 1
    }
    return (dst, o)
}

// noRdata 判断该头部是否没有 rdata。
func noRdata(h: RR_Header): Bool {
    return h.Rdlength == 0
}

// ---------------------------------------------------------------------------
// Question / wire 头部打包解包（Go 中为 Question/Header 的方法）
// ---------------------------------------------------------------------------

// packQuestion 打包 Question（Go 的 Question.pack）。
func packQuestion(q: Question, msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
    var o = packDomainName(q.Name, msg, off, compression, compress)
    o = packUint16(q.Qtype, msg, o)
    o = packUint16(q.Qclass, msg, o)
    return o
}

// unpackQuestion 解包 Question（Go 的 unpackQuestion）。
func unpackQuestion(msg: Array<UInt8>, off: Int64): (Question, Int64) {
    let (name, o) = UnpackDomainName(msg, off)
    if (o == msg.size) {
        return (Question(name, 0, 0), o)
    }
    let (qtype, o2) = unpackUint16(msg, o)
    if (o2 == msg.size) {
        return (Question(name, qtype, 0), o2)
    }
    let (qclass, o3) = unpackUint16(msg, o2)
    return (Question(name, qtype, qclass), o3)
}

// packWireHeader 打包 wire 头部（Go 的 Header.pack；compression 参数仅为
// 签名对齐，头部打包不使用压缩）。
func packWireHeader(dh: WireHeader, msg: Array<UInt8>, off: Int64, compression: CompressionMap, compress: Bool): Int64 {
    var o = packUint16(dh.Id, msg, off)
    o = packUint16(dh.Bits, msg, o)
    o = packUint16(dh.Qdcount, msg, o)
    o = packUint16(dh.Ancount, msg, o)
    o = packUint16(dh.Nscount, msg, o)
    o = packUint16(dh.Arcount, msg, o)
    return o
}

// unpackMsgHdr 解包 wire 头部（Go 的 unpackMsgHdr）。
func unpackMsgHdr(msg: Array<UInt8>, off: Int64): (WireHeader, Int64) {
    var dh = WireHeader()
    var o = off

    let (id, o1) = unpackUint16(msg, o)
    dh.Id = id
    o = o1

    let (bits, o2) = unpackUint16(msg, o)
    dh.Bits = bits
    o = o2

    let (qdcount, o3) = unpackUint16(msg, o)
    dh.Qdcount = qdcount
    o = o3

    let (ancount, o4) = unpackUint16(msg, o)
    dh.Ancount = ancount
    o = o4

    let (nscount, o5) = unpackUint16(msg, o)
    dh.Nscount = nscount
    o = o5

    let (arcount, o6) = unpackUint16(msg, o)
    dh.Arcount = arcount
    o = o6

    return (dh, o)
}

// ---------------------------------------------------------------------------
// 公共便捷入口
// ---------------------------------------------------------------------------

// PackDomainName 把域名 s 打包进 msg[off:]（公共入口，压缩表为外部
// map[string]int；Go msg.go 的 PackDomainName）。
public func PackDomainName(s: String, msg: Array<UInt8>, off: Int64, compression: HashMap<String, Int64>, compress: Bool): Int64 {
    return packDomainName(s, msg, off, CompressionMap(compression), compress)
}

// Copy 返回 RR 的深拷贝（Go msg.go 的 Copy）。
public func Copy(r: RR): RR {
    return r.copy()
}

// Len 返回 RR 非压缩 wire 格式的长度（Go msg.go 的 Len）。
public func Len(r: RR): Int64 {
    return r.len(0, None)
}

// truncateLoop 逐条累加 RR 压缩长度直到装满 size（对照 Go truncateLoop）。
// 返回 (累计长度, 装下的条数)。
func truncateLoop(rrs: ArrayList<RR>, size: Int64, l: Int64, compression: HashSet<String>): (Int64, Int64) {
    var ll = l
    for (i in 0..rrs.size) {
        ll += rrs[i].len(ll, Some(compression))
        if (ll > size) {
            // 返回 size 而非本条之前的累计值，阻止再装入任何记录
            return (size, i)
        }
        if (ll == size) {
            return (ll, i + 1)
        }
    }
    return (ll, rrs.size)
}

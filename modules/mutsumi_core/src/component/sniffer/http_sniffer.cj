package mutsumi_core.component.sniffer

// 对照 mihomo component/sniffer/http_sniffer.go。
// HTTP/1 方法表 + Host 头解析；HTTP/2 client preface（"PRI * HTTP/2.0..."）
// + 9B frame 头 + SETTINGS 约束 + hpack 解码 :authority / host。
// Go 的 errNeedAtLeastData{length} → SniffResult.NeedMore(length)；
// ErrNoClue / errNotHTTP / errHostIsIP 一律映射为 SniffResult.Fail。

import mutsumi_base.common.utils.{IntRanges, NewUInt16RangesFromList, ToLower, SafeFromUtf8}
import mutsumi_base.common.hpack
import mutsumi_base.common.net
import mutsumi_base.common.netip
import mutsumi_contract.constant
import mutsumi_contract.constant.sniffer.{Sniffer, SniffResult}

let errNoClueResult = SniffResult.Fail // ErrNoClue：信息不足，永久放弃

// RFC 9113 §3.4
func h2ClientPreface(): Array<Byte> {
    return "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toArray()
}

// RFC 9113 §4.1
let h2FrameHeaderLen: Int64 = 9

// RFC 9113 §6.2 / §6.10
let h2FrameHeaders: Byte = 0x1
let h2FrameSettings: Byte = 0x4
let h2FrameContinuation: Byte = 0x9

let h2FlagAck: Byte = 0x1
let h2FlagEndHeaders: Byte = 0x4
let h2FlagPadded: Byte = 0x8
let h2FlagPriority: Byte = 0x20

// RFC 9113 §6.5.2 / §4.2
let headerTableSize: UInt32 = 4096
let h2DefaultMaxFrameSize: Int64 = 1 << 14

public class HTTPSniffer <: Sniffer {
    private let base: BaseSniffer

    public init(snifferConfig: SnifferConfig) {
        var ports = snifferConfig.Ports
        if (ports.isEmpty()) {
            ports = NewUInt16RangesFromList(["80"])
        }
        this.base = BaseSniffer(ports, constant.NetWork.TCP)
    }

    public func Protocol(): String {
        return "http"
    }

    public func SupportNetwork(): constant.NetWork {
        return constant.NetWork.TCP
    }

    public func SupportPort(port: UInt16): Bool {
        return this.base.SupportPort(port)
    }

    public func SniffData(b: Array<Byte>): SniffResult {
        let preface = h2ClientPreface()
        if (b.size < preface.size) {
            if (bytesHasPrefix(preface, b)) {
                // 增量推进，失配时可回退 HTTP/1 而不必等完整 preface
                return SniffResult.NeedMore(b.size + 1)
            }
            return sniffHTTP1(b)
        }
        if (bytesHasPrefix(b, preface)) {
            return sniffHTTP2(b)
        }
        return sniffHTTP1(b)
    }
}

// RFC 9110 §9.3 / RFC 5789（PATCH）
let httpMethodStrs: Array<String> = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "PATCH", "TRACE"
]

func isHTTPMethod(method: Array<Byte>): Bool {
    for (m in httpMethodStrs) {
        if (bytesEqualFold(method, m.toArray())) {
            return true
        }
    }
    return false
}

func isHTTPMethodPrefix(prefix: Array<Byte>): Bool {
    for (m in httpMethodStrs) {
        let mb = m.toArray()
        if (prefix.size <= mb.size && bytesEqualFold(prefix, mb[0..prefix.size])) {
            return true
        }
    }
    return false
}

func sniffHTTP1(b: Array<Byte>): SniffResult {
    let (method, _, found) = bytesCut(b, 32 /* space */)
    if (!found) {
        if (isHTTPMethodPrefix(b)) {
            return SniffResult.NeedMore(b.size + 1)
        }
        return SniffResult.Fail // errNotHTTP
    }
    if (!isHTTPMethod(method)) {
        return SniffResult.Fail
    }

    let (req, _, found2) = bytesCutSeq(b, "\r\n".toArray())
    if (!found2) {
        return SniffResult.NeedMore(b.size + 1)
    }
    if (req.size < 14) {
        return errNoClueResult
    }

    let (_, rest, ok1) = bytesCut(req, 32)
    let (uri0, _, ok2) = bytesCut(rest, 32)
    if (!ok1 || !ok2) {
        return errNoClueResult
    }
    var uri = uri0
    if (uri.size == 0) {
        return errNoClueResult
    }

    // RFC 9112 §3.2.1 / §3.2.4
    if (uri[0] == 47 /* '/' */ || uri[0] == 42 /* '*' */) {
        return parseHeaderHostH1(b)
    }
    // RFC 9112 §3.2.2
    let (_, afterScheme, foundScheme) = bytesCutSeq(uri, "://".toArray())
    if (foundScheme) {
        uri = afterScheme
    }
    // RFC 3986 §3.2
    let i = bytesIndexAny(uri, "/?#".toArray())
    if (i >= 0) {
        uri = uri[0..i]
    }
    let (_, afterAt, foundAt) = bytesCut(uri, 64 /* @ */)
    if (foundAt) {
        uri = afterAt
    }

    let r = parseHost(uri)
    match (r) {
        case SniffResult.Host(_) =>
            return r
        case _ =>
            return parseHeaderHostH1(b)
    }
}

func parseHeaderHostH1(b: Array<Byte>): SniffResult {
    var rest = b
    while (true) {
        let (line, tail, found) = bytesCutSeq(rest, "\r\n".toArray())
        if (!found) {
            return SniffResult.NeedMore(b.size + 1)
        }
        if (line.size == 0) {
            return errNoClueResult
        }
        rest = tail
        let (key, val, foundColon) = bytesCut(line, 58 /* : */)
        if (!foundColon || !bytesEqualFold(key, "host".toArray())) { // RFC 9110 §7.2
            continue
        }
        // 完整 Host 字段即足够；等 header 区结束会因无关大字段拖延嗅探
        return parseHost(bytesTrimSpace(val))
    }
    throw IllegalStateException("unreachable")
}

// HostCapture：hpack 回调承载 :authority / host 捕获
// （Cangjie 闭包不可捕获可变局部变量，改以类实例持有状态）。
class HostCapture {
    var authority: String = ""
    var host: String = ""
}

func sniffHTTP2(b: Array<Byte>): SniffResult {
    let preface = h2ClientPreface()
    let total = b.size
    var buf = b[preface.size..b.size]

    // RFC 9113 §8.3.1
    let capture = HostCapture()
    var headerStreamID: UInt32 = 0

    func onHeader(f: hpack.HeaderField): Unit {
        if (f.name == ":authority") {
            capture.authority = f.value
        } else if (f.name == "host") {
            capture.host = f.value
        }
    }
    let decoder = hpack.Decoder(headerTableSize, onHeader)

    while (true) { // RFC 9113 §4.1
        if (buf.size < h2FrameHeaderLen) {
            return SniffResult.NeedMore(total - buf.size + h2FrameHeaderLen)
        }

        let length = (Int64(buf[0]) << 16) | (Int64(buf[1]) << 8) | Int64(buf[2])
        let frameType = buf[3]
        let flags = buf[4]
        let streamID = ((UInt32(buf[5]) << 24) | (UInt32(buf[6]) << 16) | (UInt32(buf[7]) << 8) | UInt32(buf[8])) & 0x7fffffff

        buf = buf[h2FrameHeaderLen..buf.size]
        let payloadOffset = total - buf.size
        if (payloadOffset == preface.size + h2FrameHeaderLen) {
            // client preface 之后必须紧跟非 ACK SETTINGS 帧
            if (frameType != h2FrameSettings || (flags & h2FlagAck) != 0) {
                return errNoClueResult
            }
        }
        if (length > h2DefaultMaxFrameSize) {
            // 嗅探期间不可能收到服务端 SETTINGS，故适用 RFC 默认帧大小上限
            return errNoClueResult
        }
        if (frameType == h2FrameSettings) {
            let ack = (flags & h2FlagAck) != 0
            if (streamID != 0 || (ack && length != 0) || (!ack && length % 6 != 0)) {
                return errNoClueResult
            }
        }
        if (headerStreamID == 0) {
            if (frameType == h2FrameContinuation) {
                return errNoClueResult
            }
            if (frameType == h2FrameHeaders && streamID == 0) {
                return errNoClueResult
            }
        } else if (frameType != h2FrameContinuation || streamID != headerStreamID) {
            // RFC 9113 §4.3：header block 的 CONTINUATION 必须连续且同 stream
            return errNoClueResult
        }

        if (headerStreamID == 0) {
            if (frameType != h2FrameHeaders) {
                if (buf.size < length) {
                    return SniffResult.NeedMore(payloadOffset + length)
                }
                buf = buf[length..buf.size]
                continue
            }
            headerStreamID = streamID
        }

        var fragmentStart: Int64 = 0
        var fragmentEnd: Int64 = length
        if (frameType == h2FrameHeaders) {
            if ((flags & h2FlagPadded) != 0) {
                if (length == 0) {
                    return errNoClueResult
                }
                if (buf.size == 0) {
                    return SniffResult.NeedMore(payloadOffset + 1)
                }
                let padLen = Int64(buf[0])
                if (padLen >= length) {
                    return errNoClueResult
                }
                fragmentStart += 1
                fragmentEnd -= padLen
            }
            if ((flags & h2FlagPriority) != 0) {
                if (fragmentEnd - fragmentStart < 5) {
                    return errNoClueResult
                }
                fragmentStart += 5
            }
        }

        var availableEnd = buf.size
        if (availableEnd > fragmentEnd) {
            availableEnd = fragmentEnd
        }
        if (availableEnd > fragmentStart) {
            let writeErr = decoder.Write(buf[fragmentStart..availableEnd])
            // authority 完整即足以路由；后续字段无法改善结果，不得拖延
            if (capture.authority != "") {
                return parseHost(capture.authority.toArray())
            }
            if (capture.host != "") {
                return parseHost(capture.host.toArray())
            }
            if (writeErr.isSome()) {
                return errNoClueResult
            }
        }
        if ((flags & h2FlagEndHeaders) != 0 && (fragmentStart == fragmentEnd || availableEnd == fragmentEnd)) {
            // HPACK 分片完整（或已知为空）；尾部 padding 不可能含 host
            return errNoClueResult
        }

        if (buf.size < length) {
            var want = payloadOffset + length
            if (availableEnd < fragmentEnd) {
                // 更多 HPACK 字节可能补全 authority，只推进到下一个有用字节
                want = total + 1
                if (buf.size < fragmentStart) {
                    want = payloadOffset + fragmentStart + 1
                }
            }
            return SniffResult.NeedMore(want)
        }
        buf = buf[length..buf.size]
    }
    throw IllegalStateException("unreachable")
}

// parseHost：剥离端口/[ ]/尾点、小写化，拒绝 IP 字面量。
func parseHost(h: Array<Byte>): SniffResult {
    if (h.size == 0) {
        return errNoClueResult
    }
    var hs = SafeFromUtf8(h)

    // RFC 3986 §3.2.3：剥离端口（无端口时保持原样）
    try {
        let hp = net.SplitHostPort(hs)
        hs = hp.Host
    } catch (_: Exception) {
        // 无端口或括号缺失：Go net.SplitHostPort 报错路径，保留原串
    }

    // RFC 3986 §3.2.2：剥除 IPv6 方括号
    if (hs.startsWith("[") && hs.endsWith("]")) {
        let arr = hs.toArray()
        hs = String.fromUtf8(arr[1..arr.size - 1])
    }

    // 剥除尾点：example.com. -> example.com；统一小写
    hs = ToLower(hs)
    while (hs.endsWith(".")) {
        let arr = hs.toArray()
        hs = String.fromUtf8(arr[0..arr.size - 1])
    }
    if (hs == "") {
        return errNoClueResult
    }

    if (netip.ParseAddr(hs).isSome()) {
        return SniffResult.Fail // errHostIsIP
    }

    return SniffResult.Host(hs)
}
